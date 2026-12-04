package session

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sesspriv"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Service) resolveInteractivePrivilege(spec sessionRunSpec) (sesspriv.ResolvedInteractivePrivilege, ports.PrivilegedStreamPort, error) {
	resolved, err := sesspriv.ResolveInteractivePrivilege(sesspriv.InteractivePrivilegeInput{
		Policy:      spec.privilegePolicy,
		TargetUser:  spec.privilegeTargetUser,
		PasswordRef: spec.privilegePasswordRef,
		PromptMode:  spec.promptMode,
		Timeout:     spec.privilegeTimeout,
		HasVault:    s.cfg.Vault != nil,
		CanInteract: s.cfg.Interaction != nil && s.cfg.Interaction.CanInteract(),
	})
	if err != nil || !resolved.Active {
		return resolved, nil, err
	}
	if s.cfg.Escalator == nil {
		return sesspriv.ResolvedInteractivePrivilege{}, nil, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
	}
	streamPort, ok := s.cfg.Escalator.(ports.PrivilegedStreamPort)
	if !ok {
		return sesspriv.ResolvedInteractivePrivilege{}, nil, domi18n.WrapS(ErrPortUnavailable, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privileged_stream"))
	}
	return resolved, streamPort, nil
}

// runPrivilegedInteractiveSession 执行交互式提权 Shell 会话（ADR-020）：
//   - 风险半格恒抬升至 RiskDangerous；
//   - 口令借用置于 pool.WithLease 之外防 LeaseScope 泄漏；
//   - 遇原生 OpenSSH Master（UsesDirectNativeTTY==true）：ControlMaster=auto/autoask 回退直连 pool.WithLease，
//     显式 ControlMaster=yes 或 -S 失败关闭返回 ports.ErrUnsupported；
//   - 预查 termPort.Size() 构造初始 PTYRequest 后调用 WithPrivilegedStream，回调内经 sessrt.RelayPreparedStream 交接。
func (s *Service) runPrivilegedInteractiveSession(
	ctx context.Context,
	spec sessionRunSpec,
	resolved sesspriv.ResolvedInteractivePrivilege,
	streamPort ports.PrivilegedStreamPort,
) (execution.ExecutionOutcome, error) {
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(spec.plan, spec.nodeID)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err), err
	}
	faRes, err := s.resolveSessionForwardAgent(ctx, spec, targetHop, nodeID)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "forward_agent_rejected", err), err
	}
	postLC, err := s.preparePostAuthLocalCommand(ctx, spec)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "local_command_invalid", err), err
	}
	gateReq, err := sesspriv.BuildPrivilegedInteractiveGateReq(spec.plan, targetHop, nodeID, spec.risk, spec.approval, spec.operationStream, faRes.AgentSpec, resolved)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_binding", err), err
	}
	out, entered, gateErr := runAuthorized[security.CapExecute](ctx, s, spec.plan.PlanDigest(), nodeID, "shell_privileged", gateReq, spec.operationStream, true,
		func(authCtx context.Context, _ security.OperationBinding, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return s.runAuthorizedPrivilegedInteractive(authCtx, spec, targetHop, nodeID, faRes.AgentSpec, resolved, streamPort, emitter, postLC)
		})
	if !entered {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "authorization_failed", gateErr), gateErr
	}
	return out, gateErr
}

// privInteractiveAttempt 保存单次交互提权尝试的结果，随 privpass.Execute 泛型返回确保与最终错误严格一致。
type privInteractiveAttempt struct {
	outcome execution.ExecutionOutcome
}

// privInteractiveCtx 聚合交互式提权会话各阶段共享的非借用只读上下文（严禁存放 //xops:borrowed 句柄或 SecretBox）。
type privInteractiveCtx struct {
	spec             sessionRunSpec
	targetHop        plan.HopSpec
	nodeID           string
	forwardAgent     algebraic.Option[inventory.AgentSpec]
	resolved         sesspriv.ResolvedInteractivePrivilege
	streamPort       ports.PrivilegedStreamPort
	emitter          *sessplan.OperationEmitter
	onConnected      func() error
	connectedHookRan bool
}

func interactiveAttemptErr(out execution.ExecutionOutcome, probed ports.PrivilegeMethod, err error) privpass.AttemptResult[privInteractiveAttempt] {
	return privpass.AttemptResult[privInteractiveAttempt]{
		Value: privInteractiveAttempt{outcome: out}, ProbedMethod: probed, Unretryable: true, Err: err,
	}
}

func (s *Service) runAuthorizedPrivilegedInteractive(
	ctx context.Context, spec sessionRunSpec, targetHop plan.HopSpec, nodeID string,
	forwardAgent algebraic.Option[inventory.AgentSpec], resolved sesspriv.ResolvedInteractivePrivilege,
	streamPort ports.PrivilegedStreamPort, emitter *sessplan.OperationEmitter, postLC postAuthLocalCmd,
) (execution.ExecutionOutcome, error) {
	ic := &privInteractiveCtx{
		spec: spec, targetHop: targetHop, nodeID: nodeID, forwardAgent: forwardAgent,
		resolved: resolved, streamPort: streamPort, emitter: emitter,
	}
	if !postLC.active {
		return s.runPrivInteractiveWithPassword(ctx, ic)
	}
	var outcome execution.ExecutionOutcome
	_, lcEntered, gateErr := runAuthorized[security.CapExecute](ctx, s, spec.plan.PlanDigest(), postLC.nodeID, "local_command", postLC.gateReq, nil, false,
		func(lcAuthCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			ic.onConnected = func() error {
				_, rErr := s.runAuthorizedLocalCommand(lcAuthCtx, LocalCommandRequest{ExplicitCLI: true, TunnelDevice: "NONE"}, postLC.plan)
				return rErr
			}
			var runErr error
			outcome, runErr = s.runPrivInteractiveWithPassword(ctx, ic)
			return outcome, runErr
		})
	if !lcEntered {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "local_command_authorization_failed", gateErr), gateErr
	}
	return outcome, gateErr
}

func (s *Service) runPrivInteractiveWithPassword(ctx context.Context, ic *privInteractiveCtx) (execution.ExecutionOutcome, error) {
	privSpec := privpass.Spec{
		Sources:            privpass.CredentialSources{RequestRef: ic.resolved.PasswordRef, PromptMode: ic.resolved.PromptMode, TargetHop: ic.targetHop},
		NonInteractive:     ic.resolved.NonInteractive,
		AllowLoginFallback: ic.resolved.IsAuto || privpass.MethodAllowsLoginFallback(ic.resolved.Method),
		MethodLabel:        ic.resolved.MethodLabel,
		NodeID:             ic.nodeID,
		Vault:              s.cfg.Vault,
		Interaction:        s.cfg.Interaction,
	}
	execRes := privpass.Execute(ctx, privSpec, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[privInteractiveAttempt] {
		return s.dispatchPrivilegedInteractiveTransport(ctx, ic, passBox, in.LoginFallbackOnly)
	})
	if !execRes.ErrFromAttempt {
		return sesspriv.FinalizePrestartPrivilegeOutcome(false, false, nil, sessplan.FirstNonNilErr(execRes.Err, ctx.Err(), ports.ErrClosed))
	}
	return execRes.Value.outcome, execRes.Err
}

func (s *Service) dispatchPrivilegedInteractiveTransport(
	ctx context.Context, ic *privInteractiveCtx,
	//xops:borrowed
	passBox *secret.SecretBox, loginFallbackOnly bool,
) privpass.AttemptResult[privInteractiveAttempt] {
	localInteractive := s.cfg.Terminal != nil && s.cfg.Terminal.IsInteractive()
	decision := sessplan.ResolveTTYDecision(sessplan.TTYMode(ic.spec.requestTTY), true, false, localInteractive)
	muxConn, leasePlan, prepErr := sessrt.PreparePrivilegedStreamTransport(ctx, s.cfg.MuxSocket, s.cfg.Env, s.cfg.Interaction, ic.spec.plan, ic.targetHop, ic.forwardAgent, decision.RequestPTY)
	if prepErr != nil {
		return interactiveAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseDial, "mux_dial_failed", prepErr), ports.PrivilegeMethodInvalid, prepErr)
	}
	if muxConn != nil {
		defer func() { _ = muxConn.Close() }()
		if s.cfg.Gate.IsHalted() || s.cfg.Pool.IsHalted() {
			return interactiveAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "gate_halted", gate.ErrGateHalted), ports.PrivilegeMethodInvalid, gate.ErrGateHalted)
		}
		var channels ports.ActiveChannelSnapshotProvider
		if prov, ok := muxConn.(ports.ActiveChannelSnapshotProvider); ok {
			channels = prov
		}
		return s.runPrivilegedInteractiveOnOpener(ctx, muxConn, channels, ic, decision, passBox, loginFallbackOnly)
	}
	var res privpass.AttemptResult[privInteractiveAttempt]
	var enteredLease bool
	leaseErr := s.cfg.Pool.WithLease(ctx, leasePlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		if out, err := sesspriv.CheckLeaseDirectNativeTTY(leaseCtx, lease, decision.RequestPTY && sesspriv.LeafControlPolicyEnabled(leasePlan)); err != nil {
			res = interactiveAttemptErr(out, ports.PrivilegeMethodInvalid, err)
			return err
		}
		res = s.runPrivilegedInteractiveOnOpener(leaseCtx, lease, lease, ic, decision, passBox, loginFallbackOnly)
		return res.Err
	})
	if !enteredLease {
		return interactiveAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseDial, "lease_failed", leaseErr), ports.PrivilegeMethodInvalid, leaseErr)
	}
	if res.Err == nil && leaseErr != nil {
		res.Err, res.Unretryable = leaseErr, true
	}
	return res
}

func (s *Service) runPrivilegedInteractiveOnOpener(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	channels ports.ActiveChannelSnapshotProvider,
	ic *privInteractiveCtx,
	decision sessplan.TTYDecision,
	//xops:borrowed
	passBox *secret.SecretBox,
	loginFallbackOnly bool,
) privpass.AttemptResult[privInteractiveAttempt] {
	if err := sesspriv.RunOptionalHookOnce(ic.onConnected, &ic.connectedHookRan); err != nil {
		return interactiveAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "local_command_failed", err), ports.PrivilegeMethodInvalid, err)
	}
	privStreamReq, err := sesspriv.MaterializeInteractiveStreamRequest(ctx, s.cfg.ShellProbe, opener, ic.resolved)
	if err != nil {
		return interactiveAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_auto_unavailable", err), ports.PrivilegeMethodInvalid, err)
	}
	probedMethod := privStreamReq.Method()
	termName, ptyOpt, err := sesspriv.PreparePrivilegedStreamPTY(s.cfg.Terminal, s.cfg.Env, ic.spec.term, decision.RequestPTY)
	if err != nil {
		return interactiveAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_pty", err), probedMethod, err)
	}
	sendEnv := sessplan.MergeSessionEnv(sessplan.FilterSendEnv(ic.targetHop, s.cfg.Env), ic.spec.extraEnv)
	rawCfg := sessrt.RawSessionConfig{
		TermName: termName, SendEnv: sendEnv, StderrDst: ic.spec.stderr, Emitter: ic.emitter, WantPTY: decision.RequestPTY,
		ForwardAgent: ic.forwardAgent, EscapeChar: ic.spec.escapeChar.OrElse(option.DefaultEscapeCharSpec()),
		EscapeHelpText: ic.spec.escapeHelpText, HostLabel: ic.nodeID, OnStarted: ic.spec.onStarted,
	}
	out, unretryable, runErr := s.runPrivilegedStreamOnOpener(
		ctx, opener, channels, ic.streamPort, privStreamReq, passBox, loginFallbackOnly,
		ports.ExecStreams{PTY: ptyOpt, Env: sendEnv, ForwardAgent: ic.forwardAgent}, decision.UseRawTerminal, rawCfg, ic.spec, ic.emitter,
	)
	return privpass.AttemptResult[privInteractiveAttempt]{
		Value: privInteractiveAttempt{outcome: out}, ProbedMethod: probedMethod, Unretryable: unretryable, Err: runErr,
	}
}

// runPrivilegedStreamOnOpener 在已建立会话打开器上调用 WithPrivilegedStream 并驱动 sessrt.RelayPreparedAndAwaitExit
// （非原始终端模式下当 Terminal!=nil && stdin!=nil 时经 WrapCancelableStdin 包装标准输入），
// 统一映射 ~. 优雅断连（退出码 255）与启动前/后结果分类，返回 (outcome, unretryable, err)。
func (s *Service) runPrivilegedStreamOnOpener(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	channels ports.ActiveChannelSnapshotProvider,
	streamPort ports.PrivilegedStreamPort,
	privStreamReq ports.PrivilegeStreamRequest,
	//xops:borrowed
	passBox *secret.SecretBox,
	loginFallbackOnly bool,
	streams ports.ExecStreams,
	useRawTerminal bool,
	rawCfg sessrt.RawSessionConfig,
	spec sessionRunSpec,
	emitter *sessplan.OperationEmitter,
) (execution.ExecutionOutcome, bool, error) {
	var effBox *secret.SecretBox
	if privpass.ShouldUseBoxForMethod(privStreamReq.Method(), loginFallbackOnly) {
		effBox = passBox
	}
	var escapedDisconnect, enteredCallback bool
	out, runErr := streamPort.WithPrivilegedStream(ctx, opener, privStreamReq, effBox, streams, func(cbCtx context.Context, stream ports.PrivilegedStreamHandle) error {
		enteredCallback = true
		return sessrt.RelayPreparedAndAwaitExit(cbCtx, channels, stream, s.cfg.Terminal, useRawTerminal, rawCfg, spec.stdin, spec.stdout, spec.stderr, emitter, spec.onStarted, &escapedDisconnect)
	})
	if escapedDisconnect || errors.Is(runErr, sessplan.ErrEscapeDisconnected) {
		escOut, _ := execution.NewOutcomeCompleted(execution.NewExitCode(255), false)
		return escOut, true, nil
	}
	classified := sesspriv.ClassifyPrivilegeOutcome(ctx, out, runErr)
	unretryable := enteredCallback || classified.Kind() != execution.OutcomeKindNotStarted
	return classified, unretryable, runErr
}
