package session

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// PrivilegeExecRequest 描述远端提权执行（sudo/su/doas 及节点持久化 PrivilegePolicy）用例的强类型输入
// （ADR-008 / ADR-011 / ADR-018 / M1-T4）。
// 支持两种入口：
//   - 直接传入具体三态 PrivilegeRequest（优先生效）；
//   - Privilege 留零值并传入 Policy（Node.privilege，支持 none/sudo/su/doas/auto + NonInteractive + su/doas PromptPattern）与 Command。
//
// 提权口令严禁以明文字节传递，仅允许经 Vault PasswordRef 或交互 PromptPassword 在同步闭包内借用传递。
type PrivilegeExecRequest struct {
	Plan                  plan.SealedConnectionPlan
	Privilege             ports.PrivilegeRequest
	Policy                algebraic.Option[inventory.PrivilegePolicy]
	Command               algebraic.Option[execution.CommandPlan]
	TargetUser            algebraic.Option[option.Username]
	Timeout               algebraic.Option[algebraic.Duration]
	NodeExecution         algebraic.Option[execution.LaunchProfile]
	ExecutionOverride     algebraic.Option[execution.LaunchProfile]
	NodeID, Term          string
	PasswordRef           algebraic.Option[secret.Ref]
	PromptPassword        bool
	Paths, RecursivePaths []string
	LexicalScope          algebraic.Option[security.ScopeSnapshot]
	Canonicalize          gate.CanonicalizeFunc
	Stdin                 io.Reader
	Stdout, Stderr        io.Writer
	RequestTTY            RequestTTYMode
	Risk                  algebraic.Option[security.RiskLevel]
	Approval              algebraic.Option[gate.ApprovalSubmission]
	OperationStream       *events.OperationStream
}

// ProbeShellRequest 描述远端 2 阶段默认 Shell 方言与解释器探测用例的强类型输入（P3-T2）。
type ProbeShellRequest struct {
	Plan            plan.SealedConnectionPlan
	NodeID          string
	Timeout         algebraic.Option[algebraic.Duration]
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

type resolvedPrivilegePlan struct {
	concrete       algebraic.Option[ports.PrivilegeRequest]
	isAuto         bool
	methodLabel    string
	cmd            execution.CommandPlan
	targetUser     algebraic.Option[option.Username]
	timeout        algebraic.Option[algebraic.Duration]
	promptPattern  algebraic.Option[string]
	nonInteractive bool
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
	gateReq, err := sessplan.BuildPrivilegeGateRequest(sessplan.PrivilegeGateInput{
		Policy: s.cfg.Gate.Policy(), Plan: req.Plan, Privilege: resolved.concrete.OrElse(sessplan.ZeroVal[ports.PrivilegeRequest]()),
		MethodLabel: resolved.methodLabel, Command: resolved.cmd, TargetUser: resolved.targetUser, NonInteractive: resolved.nonInteractive,
		PasswordRef: req.PasswordRef, PromptPassword: req.PromptPassword, PromptPattern: resolved.promptPattern, PrivilegeTimeout: resolved.timeout,
		TargetHop: targetHop, NodeID: nodeID, Paths: req.Paths, RecursivePaths: req.RecursivePaths,
		LexicalScope: req.LexicalScope, Risk: req.Risk, Canonicalize: req.Canonicalize, Approval: req.Approval, Stream: req.OperationStream,
	})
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

func (s *Service) resolvePrivilegeCall(ctx context.Context, req PrivilegeExecRequest) (resolvedPrivilegePlan, error) {
	switch err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); {
	case err != nil:
		return resolvedPrivilegePlan{}, err
	case s.cfg.Escalator == nil:
		return resolvedPrivilegePlan{}, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
	}
	resolved, err := s.buildResolvedPrivilegePlan(req)
	if err != nil {
		return resolvedPrivilegePlan{}, err
	}
	if err := sessplan.ValidatePrivilegeOuterDialect(resolved.cmd.Profile().Dialect()); err != nil {
		return resolvedPrivilegePlan{}, err
	}
	if err := sessplan.ValidateScriptTTY(resolved.cmd, sessplan.TTYMode(req.RequestTTY)); err != nil {
		return resolvedPrivilegePlan{}, err
	}
	if lex, ok := req.LexicalScope.Get(); ok && !lex.IsValid() {
		return resolvedPrivilegePlan{}, domi18n.WrapSentinel(ErrEscalationScopeChanged, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LexicalScope")))
	}
	if err := s.validatePrivilegeSecretSource(req, resolved.nonInteractive); err != nil {
		return resolvedPrivilegePlan{}, err
	}
	return resolved, nil
}

func (s *Service) buildResolvedPrivilegePlan(req PrivilegeExecRequest) (resolvedPrivilegePlan, error) {
	if req.Privilege.IsValid() {
		return s.resolveExplicitPrivilege(req)
	}
	pol, hasPol := req.Policy.Get()
	if !hasPol {
		return resolvedPrivilegePlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegeRequest"))
	}
	if !pol.IsValid() {
		return resolvedPrivilegePlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePolicy"))
	}
	return s.resolvePolicyPrivilege(req, pol)
}

func (s *Service) resolveExplicitPrivilege(req PrivilegeExecRequest) (resolvedPrivilegePlan, error) {
	if req.Command.IsSome() {
		return resolvedPrivilegePlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Privilege"), domi18n.Str("second", "Command"))
	}
	if pol, hasPol := req.Policy.Get(); hasPol && !pol.IsValid() {
		return resolvedPrivilegePlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePolicy"))
	}
	effCmd, err := sessplan.ResolveEffectiveCommand(req.Privilege.Command(), req.ExecutionOverride, req.NodeExecution, s.cfg.DefaultExecution)
	if err != nil {
		return resolvedPrivilegePlan{}, err
	}
	priv := req.Privilege
	if !effCmd.Equal(req.Privilege.Command()) {
		if priv, err = ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
			Method: req.Privilege.Method(), Command: effCmd, TargetUser: req.Privilege.TargetUser(),
			NonInteractive: req.Privilege.NonInteractive(), Timeout: req.Privilege.Timeout(), PromptPattern: req.Privilege.PromptPattern(),
		}); err != nil {
			return resolvedPrivilegePlan{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
	}
	return resolvedPrivilegePlan{
		concrete: algebraic.Some(priv), methodLabel: priv.Method().String(), cmd: effCmd,
		targetUser: priv.TargetUser(), timeout: priv.Timeout(), promptPattern: priv.PromptPattern(), nonInteractive: priv.NonInteractive(),
	}, nil
}

func (s *Service) resolvePolicyPrivilege(req PrivilegeExecRequest, pol inventory.PrivilegePolicy) (resolvedPrivilegePlan, error) {
	rawCmd, hasCmd := req.Command.Get()
	if !hasCmd || !rawCmd.IsValid() {
		return resolvedPrivilegePlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Command"))
	}
	effCmd, err := sessplan.ResolveEffectiveCommand(rawCmd, req.ExecutionOverride, req.NodeExecution, s.cfg.DefaultExecution)
	if err != nil {
		return resolvedPrivilegePlan{}, err
	}
	if u, hasU := req.TargetUser.Get(); hasU && !u.IsValid() {
		return resolvedPrivilegePlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetUser"))
	}
	if d, hasD := req.Timeout.Get(); hasD && !d.IsPositive() {
		return resolvedPrivilegePlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "Timeout"))
	}
	var method ports.PrivilegeMethod
	switch pol.Method() {
	case inventory.PrivilegePolicyNone:
		return resolvedPrivilegePlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "exec_privileged"), domi18n.Str("state", "privilege_none"))
	case inventory.PrivilegePolicySudo:
		method = ports.PrivilegeMethodSudo
	case inventory.PrivilegePolicySu:
		method = ports.PrivilegeMethodSu
	case inventory.PrivilegePolicyDoas:
		method = ports.PrivilegeMethodDoas
	case inventory.PrivilegePolicyAuto:
		return resolvedPrivilegePlan{
			isAuto: true, methodLabel: "auto", cmd: effCmd, targetUser: req.TargetUser,
			timeout: req.Timeout, promptPattern: pol.PromptPattern(), nonInteractive: pol.NonInteractive(),
		}, nil
	default:
		return resolvedPrivilegePlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePolicy"))
	}
	priv, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: method, Command: effCmd, TargetUser: req.TargetUser,
		NonInteractive: pol.NonInteractive(), Timeout: req.Timeout, PromptPattern: pol.PromptPattern(),
	})
	if err != nil {
		return resolvedPrivilegePlan{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return resolvedPrivilegePlan{
		concrete: algebraic.Some(priv), methodLabel: method.String(), cmd: effCmd,
		targetUser: req.TargetUser, timeout: req.Timeout, promptPattern: priv.PromptPattern(), nonInteractive: pol.NonInteractive(),
	}, nil
}

func (s *Service) validatePrivilegeSecretSource(req PrivilegeExecRequest, nonInteractive bool) error {
	ref, hasRef := req.PasswordRef.Get()
	if (hasRef && !ref.IsValid()) || (hasRef && req.PromptPassword) || (req.PromptPassword && nonInteractive) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "password_source"))
	}
	if !nonInteractive {
		if hasRef && s.cfg.Vault == nil {
			return domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
		}
		if !hasRef && req.PromptPassword && (s.cfg.Interaction == nil || !s.cfg.Interaction.CanInteract()) {
			return domi18n.EF(ports.ErrInteractionUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InteractionPort"))
		}
	}
	return nil
}

// runAuthorizedPrivilege 将取密（Vault/交互 PromptSecret）置于 WithLease 之外，避免 LeaseScope 泄漏与提前拨号，
// 仅在获租后按需执行 method=auto 三态探测与执行超时，并按进入阶段精确区分启动前失败（OutcomeNotStarted）与调用后不确定（OutcomeUnknown）。
func (s *Service) runAuthorizedPrivilege(ctx context.Context, req PrivilegeExecRequest, resolved resolvedPrivilegePlan, targetHop plan.HopSpec, nodeID string, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	var enteredPool, enteredLease, escalatorCalled bool
	runErr := s.withPrivilegePassword(ctx, req, resolved.methodLabel, resolved.nonInteractive, nodeID, func(passBox *secret.SecretBox) error {
		enteredPool = true
		return s.cfg.Pool.WithLease(ctx, req.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
			enteredLease = true
			privReq, err := s.materializePrivilegeRequest(leaseCtx, lease, resolved)
			if err != nil {
				outcome = sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_auto_unavailable", err)
				return err
			}
			streams, err := s.buildPrivilegeStreams(leaseCtx, req, privReq.Command(), targetHop, emitter)
			if err != nil {
				outcome = sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_pty", err)
				return err
			}
			runCtx, cancel := sessplan.ApplyOptionalTimeout(leaseCtx, sessplan.ResolvePrivilegeTimeout(privReq))
			defer cancel()
			escalatorCalled = true
			out, rErr := s.cfg.Escalator.RunPrivileged(runCtx, lease, privReq, passBox, streams)
			outcome = sessplan.ClassifyPrivilegeOutcome(runCtx, out, rErr)
			return rErr
		})
	})
	if !escalatorCalled {
		err := sessplan.FirstNonNilErr(runErr, ctx.Err(), ports.ErrClosed)
		if outcome == nil || !outcome.IsValid() {
			phase, code := execution.StartPhaseAuthorize, "privilege_prestart_failed"
			if enteredPool && !enteredLease {
				phase, code = execution.StartPhaseDial, "lease_failed"
			}
			outcome = sessplan.NotStartedOutcome(phase, code, err)
		}
		return outcome, err
	}
	return outcome, runErr
}

func (s *Service) materializePrivilegeRequest(ctx context.Context, lease *pool.Lease, resolved resolvedPrivilegePlan) (ports.PrivilegeRequest, error) {
	if err := sessplan.ValidatePrivilegeOuterDialect(resolved.cmd.Profile().Dialect()); err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	if priv, ok := resolved.concrete.Get(); ok {
		return s.materializeStaticPrivilegeRequest(ctx, lease, resolved.cmd, priv)
	}
	method, probedDialect, err := s.probeAutoPrivilegeOnLease(ctx, lease, resolved.cmd.Profile().Dialect())
	if err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	cmd, err := sessplan.ReprojectPrivilegeOuterDialect(resolved.cmd, probedDialect)
	if err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	return ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: method, Command: cmd, TargetUser: resolved.targetUser,
		NonInteractive: resolved.nonInteractive, Timeout: resolved.timeout,
	})
}

func (s *Service) materializeStaticPrivilegeRequest(
	ctx context.Context,
	lease *pool.Lease,
	cmd execution.CommandPlan,
	priv ports.PrivilegeRequest,
) (ports.PrivilegeRequest, error) {
	if cmd.Profile().Dialect() != execution.DialectUnknown || s.cfg.ShellProbe == nil {
		return priv, nil
	}
	probedDialect, err := s.probePrivilegeOuterDialect(ctx, lease)
	if err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	reproj, err := sessplan.ReprojectPrivilegeOuterDialect(cmd, probedDialect)
	if err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	return ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: priv.Method(), Command: reproj, TargetUser: priv.TargetUser(),
		NonInteractive: priv.NonInteractive(), Timeout: priv.Timeout(), PromptPattern: priv.PromptPattern(),
	})
}

func (s *Service) probePrivilegeOuterDialect(ctx context.Context, lease *pool.Lease) (execution.LaunchDialect, error) {
	raw, err := s.cfg.ShellProbe.ProbeShell(ctx, lease)
	if err != nil {
		return execution.DialectUnknown, err
	}
	norm, err := sessplan.NormalizeShellProbeResult(raw)
	if err != nil {
		return execution.DialectUnknown, err
	}
	if err := sessplan.ValidatePrivilegeOuterDialect(norm.Dialect()); err != nil {
		return norm.Dialect(), err
	}
	return norm.Dialect(), nil
}

func (s *Service) probeAutoPrivilegeOnLease(ctx context.Context, lease *pool.Lease, hintDialect execution.LaunchDialect) (ports.PrivilegeMethod, execution.LaunchDialect, error) {
	dialect := hintDialect
	if dialect == execution.DialectUnknown && s.cfg.ShellProbe != nil {
		probed, err := s.probePrivilegeOuterDialect(ctx, lease)
		if err != nil {
			return ports.PrivilegeMethodInvalid, execution.DialectUnknown, err
		}
		dialect = probed
	}
	probePlan, err := sessplan.BuildPrivilegeAutoProbePlan(dialect)
	if err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	sess, err := lease.OpenSession(ctx)
	if err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	defer func() { _ = sess.Close() }()
	outBuf := sessplan.NewBoundedBuffer(sessplan.MaxAutoPrivilegeProbeBytes)
	if err := sess.Start(ctx, probePlan, ports.ExecStreams{Stdout: outBuf, Stderr: io.Discard}); err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	if _, err := sess.Wait(ctx); err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	method, err := sessplan.ParsePrivilegeAutoProbeOutput(outBuf.String())
	return method, dialect, err
}

func (s *Service) buildPrivilegeStreams(ctx context.Context, req PrivilegeExecRequest, cmd execution.CommandPlan, targetHop plan.HopSpec, emitter *sessplan.OperationEmitter) (ports.ExecStreams, error) {
	localInteractive := s.cfg.Terminal != nil && s.cfg.Terminal.IsInteractive()
	wantPTY := sessplan.ResolveTTYDecision(sessplan.TTYMode(req.RequestTTY), false, cmd.PTY(), localInteractive).RequestPTY
	var sz ports.TerminalSize
	if wantPTY && localInteractive {
		sz, _ = s.cfg.Terminal.Size()
	}
	ptyOpt, err := sessplan.PrepareOptionalPTY(wantPTY, sessplan.ResolvePTYTerm(req.Term, s.cfg.Env), sz)
	if err != nil {
		return ports.ExecStreams{}, err
	}
	return ports.ExecStreams{
		Stdin: req.Stdin, Stdout: sessplan.WrapOutputWriter(ctx, req.Stdout, emitter, events.OutputStreamStdout),
		Stderr: sessplan.WrapOutputWriter(ctx, req.Stderr, emitter, events.OutputStreamStderr), PTY: ptyOpt, Env: sessplan.FilterSendEnv(targetHop, s.cfg.Env),
	}, nil
}

// withPrivilegePassword 在同步作用域闭包内借用可选提权口令 *secret.SecretBox 并透传给回调（0 明文消费）。
//
//xops:syncclosure
//xops:borrowed
func (s *Service) withPrivilegePassword(ctx context.Context, req PrivilegeExecRequest, methodLabel string, nonInteractive bool, nodeID string, fn func(passBox *secret.SecretBox) error) error {
	if nonInteractive || (!req.PasswordRef.IsSome() && !req.PromptPassword) {
		return fn(nil)
	}
	if ref, hasRef := req.PasswordRef.Get(); hasRef {
		return s.cfg.Vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
	}
	tMsg, bMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeTitle), domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", methodLabel), domi18n.BoundStr("node", nodeID))
	promptReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: tMsg.Canonical(), Prompt: bMsg.Canonical(), Subject: nodeID, TitleMessage: algebraic.Some(tMsg), BodyMessage: algebraic.Some(bMsg)})
	if err != nil {
		return err
	}
	return s.cfg.Interaction.PromptSecret(ctx, promptReq, func(box *secret.SecretBox) error { return fn(box) })
}

// ProbePrivilegeMethod 经 CapInspect 鉴权探测远端可用提权工具并解析为具体三态 ports.PrivilegeMethod（sudo > doas > su），
// 探测不到受支持工具或远端为非 Unix 方言时严格失败关闭。
func (s *Service) ProbePrivilegeMethod(ctx context.Context, req ProbeShellRequest) (ports.PrivilegeMethod, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateProbeCall(ctx, req, false); err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	gateReq, err := sessplan.BuildGateReq[security.CapInspect](sessplan.GateReqInput{
		Plan: req.Plan, TargetHop: targetHop, NodeID: nodeID, Action: "probe_privilege_method",
		Summary: fmt.Sprintf("probe remote privilege method on %s", nodeID),
		Risk:    req.Risk.OrElse(security.RiskSafe), Params: map[string]string{"user": targetHop.Username().String()},
		Approval: req.Approval, Stream: req.OperationStream,
	})
	if err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	var method ports.PrivilegeMethod
	if _, _, gateErr := runAuthorized[security.CapInspect](ctx, s, req.Plan.PlanDigest(), nodeID, "probe_privilege_method", gateReq, req.OperationStream, false,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			runCtx, cancel := sessplan.ApplyOptionalTimeout(authCtx, req.Timeout)
			defer cancel()
			return nil, s.cfg.Pool.WithLease(runCtx, req.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
				var pErr error
				method, _, pErr = s.probeAutoPrivilegeOnLease(leaseCtx, lease, execution.DialectUnknown)
				return pErr
			})
		}); gateErr != nil {
		return ports.PrivilegeMethodInvalid, gateErr
	}
	return method, nil
}

// ProbeShell 通过冻结的 ports.ShellProbePort 执行规范化 2 阶段远端 Shell 探测（完整支持 posix/fish/csh/tcsh/powershell/cmd）：
// 严格经 gate.WithAuthorized[security.CapInspect] 包裹 pool.WithLease，并对探测快照实施二次失败关闭校验（零盲猜回退），
// 且绝不隐式激活持久化 OpenSSH 转发/TUN/remote_command。
func (s *Service) ProbeShell(ctx context.Context, req ProbeShellRequest) (ports.ShellProbeResult, error) {
	defer sessplan.CloseStream(req.OperationStream)
	zr := sessplan.ZeroVal[ports.ShellProbeResult]()
	if err := s.validateProbeCall(ctx, req, true); err != nil {
		return zr, err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return zr, err
	}
	gateReq, err := sessplan.BuildGateReq[security.CapInspect](sessplan.GateReqInput{
		Plan: req.Plan, TargetHop: targetHop, NodeID: nodeID, Action: "probe_shell", Summary: fmt.Sprintf("probe remote shell on %s", nodeID),
		Risk: req.Risk.OrElse(security.RiskSafe), Params: map[string]string{"user": targetHop.Username().String()}, Approval: req.Approval, Stream: req.OperationStream,
	})
	if err != nil {
		return zr, err
	}
	var result ports.ShellProbeResult
	if _, _, gateErr := runAuthorized[security.CapInspect](ctx, s, req.Plan.PlanDigest(), nodeID, "probe_shell", gateReq, req.OperationStream, false,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			runCtx, cancel := sessplan.ApplyOptionalTimeout(authCtx, req.Timeout)
			defer cancel()
			return nil, s.cfg.Pool.WithLease(runCtx, req.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
				raw, pErr := s.cfg.ShellProbe.ProbeShell(leaseCtx, lease)
				if pErr == nil {
					result, pErr = sessplan.NormalizeShellProbeResult(raw)
				}
				return pErr
			})
		}); gateErr != nil {
		return zr, gateErr
	}
	return result, nil
}

func (s *Service) validateProbeCall(ctx context.Context, req ProbeShellRequest, requireShellProbe bool) error {
	switch err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); {
	case err != nil:
		return err
	case requireShellProbe && s.cfg.ShellProbe == nil:
		return domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ShellProbePort"))
	case req.Timeout.IsSome() && !req.Timeout.OrElse(sessplan.ZeroVal[algebraic.Duration]()).IsPositive():
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "Timeout"))
	}
	return nil
}
