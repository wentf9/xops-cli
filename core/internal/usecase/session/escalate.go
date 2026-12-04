package session

import (
	"context"
	"errors"
	"io"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sesspriv"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

// PrivilegeExecRequest 重导出远端提权执行（sudo/su/doas 及节点持久化 PrivilegePolicy）用例的强类型输入。
type PrivilegeExecRequest = sessapi.PrivilegeExecRequest

// privExecAttempt 保存单次提权执行尝试的阶段标记与结果，随 privpass.Execute 泛型返回确保与最终错误严格一致。
type privExecAttempt struct {
	outcome         execution.ExecutionOutcome
	enteredPool     bool
	enteredLease    bool
	escalatorCalled bool
}

// privExecCtx 聚合单次提权执行各阶段共享的非借用只读上下文（严禁存放 //xops:borrowed 句柄或 SecretBox）。
type privExecCtx struct {
	req          PrivilegeExecRequest
	resolved     sesspriv.ResolvedPrivilegePlan
	targetHop    plan.HopSpec
	nodeID       string
	decision     sessplan.TTYDecision
	streamPort   ports.PrivilegedStreamPort
	emitter      *sessplan.OperationEmitter
	authBinding  security.OperationBinding
	spillPlan    sesspriv.ResolvedSpillPlan
	spillCap     *sesspriv.SpillCaptureBuffer
	spillResult  *RemoteSpillResult
	onStartedRan bool
}

// ExecPrivileged 执行远端提权命令（支持具体 sudo/su/doas 与节点 PrivilegePolicy 含 method=auto 求解）：
// 经 CommandTexts 黑名单校验与 security.CanonicalScopeEscalated 复核提权作用域，
// 强制 gate.WithAuthorized[security.CapExecute]（恒满足 effRisk >= RiskDangerous）包裹 pool.WithLease，
// 并在获得授权后将 method=auto 求解为具体三态 ports.PrivilegeMethod，经作用域借用透传提权口令（0 明文消费）。
func (s *Service) ExecPrivileged(ctx context.Context, req PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	defer sessplan.CloseStream(req.OperationStream)
	resolved, err := s.resolvePrivilegeCall(ctx, req)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_privilege_request", err), err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err), err
	}
	gateReq, err := sesspriv.BuildPrivilegedExecGateReq(s.cfg.Gate.Policy(), req, resolved, targetHop, nodeID)
	if err != nil {
		code := "invalid_binding"
		if errors.Is(err, ErrEscalationScopeChanged) {
			code = "scope_escalated"
		}
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, code, err), err
	}
	out, entered, gateErr := runAuthorized[security.CapExecute](ctx, s, req.Plan.PlanDigest(), nodeID, "exec_privileged", gateReq, req.OperationStream, true,
		func(authCtx context.Context, _ security.OperationBinding, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return s.runAuthorizedPrivilege(authCtx, req, resolved, targetHop, nodeID, emitter)
		})
	if !entered {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "authorization_failed", gateErr), gateErr
	}
	return out, gateErr
}

func (s *Service) resolvePrivilegeCall(ctx context.Context, req PrivilegeExecRequest) (sesspriv.ResolvedPrivilegePlan, error) {
	switch err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); {
	case err != nil:
		return sesspriv.ResolvedPrivilegePlan{}, err
	case s.cfg.Escalator == nil:
		return sesspriv.ResolvedPrivilegePlan{}, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
	}
	return sesspriv.ResolvePrivilegePlan(sesspriv.PrivilegePlanInput{
		Privilege: req.Privilege, Policy: req.Policy, Command: req.Command, TargetUser: req.TargetUser, Timeout: req.Timeout,
		NodeExecution: req.NodeExecution, ExecutionOverride: req.ExecutionOverride, DefaultExecution: s.cfg.DefaultExecution,
		PasswordRef: req.PasswordRef, PromptMode: req.PromptMode, LexicalScope: req.LexicalScope,
		ForwardAgent: req.ForwardAgent, DisallowForwardAgent: s.cfg.DisallowForwardAgent,
		RequestTTY: sessplan.TTYMode(req.RequestTTY), HasStdin: req.Stdin != nil,
		HasVault: s.cfg.Vault != nil, CanInteract: s.cfg.Interaction != nil && s.cfg.Interaction.CanInteract(),
	})
}

// runAuthorizedPrivilege 将取密（Vault/交互 PromptSecret）置于 WithLease 之外，避免 LeaseScope 泄漏与提前拨号，
// 仅在获租后按需执行 method=auto 三态探测与执行超时，并按进入阶段精确区分启动前失败（OutcomeNotStarted）与调用后不确定（OutcomeUnknown）。
func (s *Service) runAuthorizedPrivilege(ctx context.Context, req PrivilegeExecRequest, resolved sesspriv.ResolvedPrivilegePlan, targetHop plan.HopSpec, nodeID string, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
	return s.runAuthorizedPrivilegeWithSpill(ctx, req, resolved, targetHop, nodeID, emitter, sessplan.ZeroVal[security.OperationBinding](), sesspriv.ResolvedSpillPlan{}, nil, nil)
}

func (s *Service) runAuthorizedPrivilegeWithSpill(
	ctx context.Context, req PrivilegeExecRequest, resolved sesspriv.ResolvedPrivilegePlan,
	targetHop plan.HopSpec, nodeID string, emitter *sessplan.OperationEmitter,
	authBinding security.OperationBinding, spillPlan sesspriv.ResolvedSpillPlan,
	spillCap *sesspriv.SpillCaptureBuffer, spillResult *RemoteSpillResult,
) (execution.ExecutionOutcome, error) {
	localInteractive := req.Stdin != nil && s.cfg.Terminal != nil && s.cfg.Terminal.IsInteractive()
	decision := sessplan.ResolveTTYDecision(sessplan.TTYMode(req.RequestTTY), false, resolved.Command.PTY(), localInteractive)
	streamPort, hasStreamPort := s.cfg.Escalator.(ports.PrivilegedStreamPort)
	useRawStream := !spillPlan.Enabled && decision.UseRawTerminal && hasStreamPort
	ec := &privExecCtx{
		req: req, resolved: resolved, targetHop: targetHop, nodeID: nodeID, decision: decision,
		streamPort: streamPort, emitter: emitter, authBinding: authBinding,
		spillPlan: spillPlan, spillCap: spillCap, spillResult: spillResult,
	}
	privSpec := privpass.Spec{
		Sources:            privpass.CredentialSources{RequestRef: req.PasswordRef, PromptMode: req.PromptMode, TargetHop: targetHop},
		NonInteractive:     resolved.NonInteractive,
		AllowLoginFallback: resolved.IsAuto || sesspriv.ConcreteAllowsLoginFallback(resolved.Concrete),
		MethodLabel:        resolved.MethodLabel,
		NodeID:             nodeID,
		Vault:              s.cfg.Vault,
		Interaction:        s.cfg.Interaction,
	}
	execRes := privpass.Execute(ctx, privSpec, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[privExecAttempt] {
		if useRawStream {
			return s.runPrivilegedRawCommandAttempt(ctx, ec, passBox, in)
		}
		return s.attemptPrivilegedExecInPool(ctx, ec, passBox, in)
	})
	if !execRes.ErrFromAttempt {
		return sesspriv.FinalizePrestartPrivilegeOutcome(false, false, nil, sessplan.FirstNonNilErr(execRes.Err, ctx.Err(), ports.ErrClosed))
	}
	if !execRes.Value.escalatorCalled {
		return sesspriv.FinalizePrestartPrivilegeOutcome(execRes.Value.enteredPool, execRes.Value.enteredLease, execRes.Value.outcome, sessplan.FirstNonNilErr(execRes.Err, ctx.Err(), ports.ErrClosed))
	}
	return execRes.Value.outcome, execRes.Err
}

func rawAttemptErr(out execution.ExecutionOutcome, enteredPool, enteredLease bool, err error) privpass.AttemptResult[privExecAttempt] {
	return privpass.AttemptResult[privExecAttempt]{
		Value: privExecAttempt{outcome: out, enteredPool: enteredPool, enteredLease: enteredLease}, Unretryable: true, Err: err,
	}
}

func (s *Service) checkMuxConnUsable() (execution.ExecutionOutcome, error) {
	if s.cfg.Gate.IsHalted() || s.cfg.Pool.IsHalted() {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "gate_halted", gate.ErrGateHalted), gate.ErrGateHalted
	}
	if s.cfg.Pool.IsClosed() {
		return sessplan.NotStartedOutcome(execution.StartPhaseDial, "pool_closed", pool.ErrPoolClosed), pool.ErrPoolClosed
	}
	return nil, nil
}

// runPrivilegedRawCommandAttempt 驱动 Raw-TTY 提权单命令（如 xops exec -t --sudo）：
// 复用原生 ControlMaster DirectTTY 兼容预检与 WithPrivilegedStream(Mode=Command) + RelayPreparedStream。
func (s *Service) runPrivilegedRawCommandAttempt(
	ctx context.Context, ec *privExecCtx,
	//xops:borrowed
	passBox *secret.SecretBox, in privpass.AttemptInput,
) privpass.AttemptResult[privExecAttempt] {
	muxConn, leasePlan, prepErr := sessrt.PreparePrivilegedStreamTransport(ctx, s.cfg.MuxSocket, s.cfg.Env, s.cfg.Interaction, ec.req.Plan, ec.targetHop, ec.req.ForwardAgent, ec.decision.RequestPTY)
	if prepErr != nil {
		return rawAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseDial, "mux_dial_failed", prepErr), true, false, prepErr)
	}
	if muxConn != nil {
		defer func() { _ = muxConn.Close() }()
		if out, hErr := s.checkMuxConnUsable(); hErr != nil {
			return rawAttemptErr(out, true, false, hErr)
		}
		var channels ports.ActiveChannelSnapshotProvider
		if prov, ok := muxConn.(ports.ActiveChannelSnapshotProvider); ok {
			channels = prov
		}
		return s.runPrivilegedRawCommandOnOpener(ctx, muxConn, channels, ec, passBox, in)
	}
	var res privpass.AttemptResult[privExecAttempt]
	var enteredLease bool
	leaseErr := s.cfg.Pool.WithLease(ctx, leasePlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		if out, err := sesspriv.CheckLeaseDirectNativeTTY(leaseCtx, lease, ec.decision.RequestPTY && sesspriv.LeafControlPolicyEnabled(leasePlan)); err != nil {
			res = rawAttemptErr(out, true, true, err)
			return err
		}
		res = s.runPrivilegedRawCommandOnOpener(leaseCtx, lease, lease, ec, passBox, in)
		return res.Err
	})
	if !enteredLease {
		return rawAttemptErr(nil, true, false, leaseErr)
	}
	if res.Err == nil && leaseErr != nil {
		res.Err, res.Unretryable = leaseErr, true
	}
	return res
}

func (s *Service) runPrivilegedRawCommandOnOpener(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	channels ports.ActiveChannelSnapshotProvider,
	ec *privExecCtx,
	//xops:borrowed
	passBox *secret.SecretBox,
	in privpass.AttemptInput,
) privpass.AttemptResult[privExecAttempt] {
	privReq, err := sesspriv.MaterializePrivilegeRequest(ctx, s.cfg.ShellProbe, opener, ec.resolved)
	if err != nil {
		return rawAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_auto_unavailable", err), true, true, err)
	}
	probedMethod := privReq.Method()
	privStreamReq, err := sesspriv.BuildCommandStreamRequest(privReq)
	if err != nil {
		res := rawAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_privilege_stream_request", err), true, true, err)
		res.ProbedMethod = probedMethod
		return res
	}
	termName, ptyOpt, err := sesspriv.PreparePrivilegedStreamPTY(s.cfg.Terminal, s.cfg.Env, ec.req.Term, ec.decision.RequestPTY)
	if err != nil {
		res := rawAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_pty", err), true, true, err)
		res.ProbedMethod = probedMethod
		return res
	}
	sendEnv := sessplan.MergeSessionEnv(sessplan.FilterSendEnv(ec.targetHop, s.cfg.Env), ec.req.ExtraEnv)
	var onStarted func() error
	if ec.req.OnStarted != nil {
		onStarted = func() error { return sesspriv.RunOptionalHookOnce(ec.req.OnStarted, &ec.onStartedRan) }
	}
	rawCfg := sessrt.RawSessionConfig{
		TermName: termName, SendEnv: sendEnv, StderrDst: ec.req.Stderr, Emitter: ec.emitter, WantPTY: ec.decision.RequestPTY,
		ForwardAgent: ec.req.ForwardAgent, EscapeChar: ec.req.EscapeChar.OrElse(option.DefaultEscapeCharSpec()),
		EscapeHelpText: ec.req.EscapeHelpText, HostLabel: ec.nodeID, OnStarted: onStarted,
	}
	runCtx, cancel := sessplan.ApplyOptionalTimeout(ctx, sesspriv.ResolvePrivilegeTimeout(privReq))
	defer cancel()
	out, unretryable, runErr := s.runPrivilegedStreamOnOpener(
		runCtx, opener, channels, ec.streamPort, privStreamReq, passBox, in.LoginFallbackOnly,
		ports.ExecStreams{PTY: ptyOpt, Env: sendEnv, ForwardAgent: ec.req.ForwardAgent}, true, rawCfg, sessionRunSpec{}, ec.emitter,
	)
	return privpass.AttemptResult[privExecAttempt]{
		Value:        privExecAttempt{outcome: out, enteredPool: true, enteredLease: true, escalatorCalled: true},
		ProbedMethod: probedMethod, Unretryable: unretryable, Err: runErr,
	}
}

// attemptPrivilegedExecInPool 驱动非 Raw-TTY 提权命令（含 ExecPrivilegedWithSpill）：
// 先经 PrepareSessionMuxOrPlan 执行被动 ControlMaster 附着与 ForwardAgent 兼容性预检，
// 兼容命中时直接在复用连接上运行（不污染 Pool 缓存），不兼容回退则经 WithoutLeafControlPolicy 剥离末跳 ControlPolicy 直连池租约。
func (s *Service) attemptPrivilegedExecInPool(
	ctx context.Context, ec *privExecCtx,
	//xops:borrowed
	passBox *secret.SecretBox, in privpass.AttemptInput,
) privpass.AttemptResult[privExecAttempt] {
	muxConn, leasePlan, prepErr := s.prepareSessionTransport(ctx, ec.req.Plan, ec.targetHop, ec.req.ForwardAgent)
	if prepErr != nil {
		return rawAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseDial, "mux_dial_failed", prepErr), true, false, prepErr)
	}
	if muxConn != nil {
		defer func() { _ = muxConn.Close() }()
		if out, hErr := s.checkMuxConnUsable(); hErr != nil {
			return rawAttemptErr(out, true, false, hErr)
		}
		return s.runPrivilegedInOpener(ctx, muxConn, muxConn, ec, passBox, in)
	}
	var res privpass.AttemptResult[privExecAttempt]
	var enteredLease bool
	leaseErr := s.cfg.Pool.WithLease(ctx, leasePlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		res = s.runPrivilegedInOpener(leaseCtx, lease, lease, ec, passBox, in)
		return res.Err
	})
	if !enteredLease {
		return rawAttemptErr(nil, true, false, leaseErr)
	}
	if res.Err == nil && leaseErr != nil {
		res.Err, res.Unretryable = leaseErr, true
	}
	return res
}

func (s *Service) runPrivilegedInOpener(
	leaseCtx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	//xops:borrowed
	rfsOpener sesspriv.RemoteFSOpener,
	ec *privExecCtx,
	//xops:borrowed
	passBox *secret.SecretBox,
	in privpass.AttemptInput,
) privpass.AttemptResult[privExecAttempt] {
	attempt := privExecAttempt{enteredPool: true, enteredLease: true}
	privReq, err := sesspriv.MaterializePrivilegeRequest(leaseCtx, s.cfg.ShellProbe, opener, ec.resolved)
	if err != nil {
		attempt.outcome = sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_auto_unavailable", err)
		return privpass.AttemptResult[privExecAttempt]{Value: attempt, Unretryable: true, Err: err}
	}
	probedMethod := privReq.Method()
	var effBox *secret.SecretBox
	if privpass.ShouldUseBoxForMethod(probedMethod, in.LoginFallbackOnly) {
		effBox = passBox
	}
	var unretryable bool
	var rErr error
	if s.cfg.Terminal != nil && ec.req.Stdin != nil {
		var enteredWrap bool
		wrapErr := s.cfg.Terminal.WrapCancelableStdin(leaseCtx, ec.req.Stdin, func(stdin io.Reader) error {
			enteredWrap = true
			return s.execPrivilegedWithStdin(leaseCtx, opener, ec, privReq, effBox, stdin, &attempt, &unretryable)
		})
		if !enteredWrap {
			wErr := sessplan.FirstNonNilErr(wrapErr, leaseCtx.Err(), ports.ErrClosed)
			attempt.outcome = sessplan.NotStartedOutcome(execution.StartPhaseSessionOpen, "cancelable_stdin_failed", wErr)
			return privpass.AttemptResult[privExecAttempt]{Value: attempt, ProbedMethod: probedMethod, Unretryable: true, Err: wErr}
		}
		rErr = wrapErr
	} else {
		rErr = s.execPrivilegedWithStdin(leaseCtx, opener, ec, privReq, effBox, ec.req.Stdin, &attempt, &unretryable)
	}
	willActuallyRetry := sesspriv.WillRetryPrivilegeAttempt(in, unretryable, rErr)
	if attempt.escalatorCalled && ec.spillPlan.Enabled && ec.spillResult != nil && !willActuallyRetry {
		strictVerify := s.cfg.Gate.Profile() != gate.PolicyProfileDirectOperator
		*ec.spillResult = sesspriv.PerformPostExecRemoteSpill(leaseCtx, rfsOpener, ec.authBinding, strictVerify, ec.spillPlan, ec.spillCap)
	}
	return privpass.AttemptResult[privExecAttempt]{Value: attempt, ProbedMethod: probedMethod, Unretryable: unretryable, Err: rErr}
}

func (s *Service) execPrivilegedWithStdin(
	leaseCtx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	ec *privExecCtx,
	privReq ports.PrivilegeRequest,
	//xops:borrowed
	effBox *secret.SecretBox,
	stdin io.Reader,
	attempt *privExecAttempt,
	unretryable *bool,
) error {
	streams, err := sesspriv.BuildPrivilegeStreams(leaseCtx, s.cfg.Terminal, s.cfg.Env, ec.req.Term, sessplan.TTYMode(ec.req.RequestTTY), privReq.Command(), ec.targetHop, stdin, ec.req.Stdout, ec.req.Stderr, ec.emitter)
	if err != nil {
		*unretryable = true
		attempt.outcome = sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_pty", err)
		return err
	}
	streams.Env, streams.ForwardAgent = sessplan.MergeSessionEnv(streams.Env, ec.req.ExtraEnv), ec.req.ForwardAgent
	if err := sesspriv.RunOptionalHookOnce(ec.req.OnStarted, &ec.onStartedRan); err != nil {
		*unretryable = true
		attempt.outcome = sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "on_started_failed", err)
		return err
	}
	runCtx, cancel := sessplan.ApplyOptionalTimeout(leaseCtx, sesspriv.ResolvePrivilegeTimeout(privReq))
	defer cancel()
	attempt.escalatorCalled = true
	out, rErr := s.cfg.Escalator.RunPrivileged(runCtx, opener, privReq, effBox, streams)
	attempt.outcome = sesspriv.ClassifyPrivilegeOutcome(runCtx, out, rErr)
	*unretryable = attempt.outcome.Kind() != execution.OutcomeKindNotStarted
	return rErr
}
