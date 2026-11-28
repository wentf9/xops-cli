package session

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// PrivilegeExecRequest 描述远端提权执行（sudo/su/doas）用例的强类型输入（ADR-008 / ADR-011 / P3-T2）。
// 提权口令严禁以明文字节传递，仅允许经 Vault PasswordRef 或交互 PromptPassword 在同步闭包内借用传递。
type PrivilegeExecRequest struct {
	Plan                  plan.SealedConnectionPlan
	Privilege             ports.PrivilegeRequest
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

// ExecPrivileged 执行远端提权命令（sudo/su/doas）：经 security.CanonicalScopeEscalated 复核提权作用域，
// 强制 gate.WithAuthorized[security.CapExecute] 包裹 pool.WithLease，并经作用域借用透传提权口令（0 明文消费）。
func (s *Service) ExecPrivileged(ctx context.Context, req PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validatePrivilegeCall(ctx, req); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_privilege_request", err), err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err), err
	}
	gateReq, err := sessplan.BuildPrivilegeGateRequest(sessplan.PrivilegeGateInput{
		Policy: s.cfg.Gate.Policy(), Plan: req.Plan, Privilege: req.Privilege, TargetHop: targetHop, NodeID: nodeID,
		Paths: req.Paths, RecursivePaths: req.RecursivePaths, LexicalScope: req.LexicalScope, Risk: req.Risk,
		Canonicalize: req.Canonicalize, Approval: req.Approval, Stream: req.OperationStream,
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
			return s.runAuthorizedPrivilege(authCtx, req, targetHop, nodeID, emitter)
		})
	if !entered {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "authorization_failed", gateErr), gateErr
	}
	return out, gateErr
}

func (s *Service) validatePrivilegeCall(ctx context.Context, req PrivilegeExecRequest) error {
	switch err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); {
	case err != nil:
		return err
	case s.cfg.Escalator == nil:
		return domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
	case !req.Privilege.IsValid():
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegeRequest"))
	}
	if err := sessplan.ValidateScriptTTY(req.Privilege.Command(), sessplan.TTYMode(req.RequestTTY)); err != nil {
		return err
	}
	if lex, ok := req.LexicalScope.Get(); ok && !lex.IsValid() {
		return domi18n.WrapSentinel(ErrEscalationScopeChanged, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LexicalScope")))
	}
	return s.validatePrivilegeSecretSource(req)
}

func (s *Service) validatePrivilegeSecretSource(req PrivilegeExecRequest) error {
	ref, hasRef := req.PasswordRef.Get()
	if (hasRef && !ref.IsValid()) || (hasRef && req.PromptPassword) || (req.PromptPassword && req.Privilege.NonInteractive()) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "password_source"))
	}
	if !req.Privilege.NonInteractive() {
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
// 仅在获租后启动执行超时，并按进入阶段精确区分启动前失败（OutcomeNotStarted）与调用后不确定（OutcomeUnknown）。
func (s *Service) runAuthorizedPrivilege(ctx context.Context, req PrivilegeExecRequest, targetHop plan.HopSpec, nodeID string, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	var enteredPool, enteredLease, escalatorCalled bool
	runErr := s.withPrivilegePassword(ctx, req, nodeID, func(passBox *secret.SecretBox) error {
		enteredPool = true
		return s.cfg.Pool.WithLease(ctx, req.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
			enteredLease = true
			streams, err := s.buildPrivilegeStreams(leaseCtx, req, targetHop, emitter)
			if err != nil {
				outcome = sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_pty", err)
				return err
			}
			runCtx, cancel := sessplan.ApplyOptionalTimeout(leaseCtx, sessplan.ResolvePrivilegeTimeout(req.Privilege))
			defer cancel()
			escalatorCalled = true
			out, rErr := s.cfg.Escalator.RunPrivileged(runCtx, lease, req.Privilege, passBox, streams)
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

func (s *Service) buildPrivilegeStreams(ctx context.Context, req PrivilegeExecRequest, targetHop plan.HopSpec, emitter *sessplan.OperationEmitter) (ports.ExecStreams, error) {
	localInteractive := s.cfg.Terminal != nil && s.cfg.Terminal.IsInteractive()
	wantPTY := sessplan.ResolveTTYDecision(sessplan.TTYMode(req.RequestTTY), false, req.Privilege.Command().PTY(), localInteractive).RequestPTY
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
func (s *Service) withPrivilegePassword(ctx context.Context, req PrivilegeExecRequest, nodeID string, fn func(passBox *secret.SecretBox) error) error {
	if req.Privilege.NonInteractive() || (!req.PasswordRef.IsSome() && !req.PromptPassword) {
		return fn(nil)
	}
	if ref, hasRef := req.PasswordRef.Get(); hasRef {
		return s.cfg.Vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
	}
	tMsg, bMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeTitle), domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", req.Privilege.Method().String()), domi18n.BoundStr("node", nodeID))
	promptReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: tMsg.Canonical(), Prompt: bMsg.Canonical(), Subject: nodeID, TitleMessage: algebraic.Some(tMsg), BodyMessage: algebraic.Some(bMsg)})
	if err != nil {
		return err
	}
	return s.cfg.Interaction.PromptSecret(ctx, promptReq, func(box *secret.SecretBox) error { return fn(box) })
}

// ProbeShell 通过冻结的 ports.ShellProbePort 执行规范化 2 阶段远端 Shell 探测：
// 严格经 gate.WithAuthorized[security.CapInspect] 包裹 pool.WithLease，并对探测快照实施二次失败关闭校验（零盲猜回退）。
func (s *Service) ProbeShell(ctx context.Context, req ProbeShellRequest) (ports.ShellProbeResult, error) {
	defer sessplan.CloseStream(req.OperationStream)
	zr := sessplan.ZeroVal[ports.ShellProbeResult]()
	switch err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); {
	case err != nil:
		return zr, err
	case s.cfg.ShellProbe == nil:
		return zr, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ShellProbePort"))
	case req.Timeout.IsSome() && !req.Timeout.OrElse(sessplan.ZeroVal[algebraic.Duration]()).IsPositive():
		return zr, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "Timeout"))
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
