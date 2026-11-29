package session

import (
	"context"
	"errors"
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
		Policy: s.cfg.Gate.Policy(), Plan: req.Plan, Privilege: resolved.Concrete.OrElse(sessplan.ZeroVal[ports.PrivilegeRequest]()),
		MethodLabel: resolved.MethodLabel, Command: resolved.Command, TargetUser: resolved.TargetUser, NonInteractive: resolved.NonInteractive,
		PasswordRef: req.PasswordRef, PromptPassword: req.PromptPassword, PromptPattern: resolved.PromptPattern, PrivilegeTimeout: resolved.Timeout,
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

func (s *Service) resolvePrivilegeCall(ctx context.Context, req PrivilegeExecRequest) (sessplan.ResolvedPrivilegePlan, error) {
	switch err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); {
	case err != nil:
		return sessplan.ResolvedPrivilegePlan{}, err
	case s.cfg.Escalator == nil:
		return sessplan.ResolvedPrivilegePlan{}, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
	}
	return sessplan.ResolvePrivilegePlan(sessplan.PrivilegePlanInput{
		Privilege:         req.Privilege,
		Policy:            req.Policy,
		Command:           req.Command,
		TargetUser:        req.TargetUser,
		Timeout:           req.Timeout,
		NodeExecution:     req.NodeExecution,
		ExecutionOverride: req.ExecutionOverride,
		DefaultExecution:  s.cfg.DefaultExecution,
		PasswordRef:       req.PasswordRef,
		PromptPassword:    req.PromptPassword,
		LexicalScope:      req.LexicalScope,
		RequestTTY:        sessplan.TTYMode(req.RequestTTY),
		HasVault:          s.cfg.Vault != nil,
		CanInteract:       s.cfg.Interaction != nil && s.cfg.Interaction.CanInteract(),
	})
}

// runAuthorizedPrivilege 将取密（Vault/交互 PromptSecret）置于 WithLease 之外，避免 LeaseScope 泄漏与提前拨号，
// 仅在获租后按需执行 method=auto 三态探测与执行超时，并按进入阶段精确区分启动前失败（OutcomeNotStarted）与调用后不确定（OutcomeUnknown）。
func (s *Service) runAuthorizedPrivilege(ctx context.Context, req PrivilegeExecRequest, resolved sessplan.ResolvedPrivilegePlan, targetHop plan.HopSpec, nodeID string, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	var enteredPool, enteredLease, escalatorCalled bool
	runErr := s.withPrivilegePassword(ctx, req, resolved.MethodLabel, resolved.NonInteractive, nodeID, func(passBox *secret.SecretBox) error {
		enteredPool = true
		return s.cfg.Pool.WithLease(ctx, req.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
			enteredLease = true
			privReq, err := s.materializePrivilegeRequest(leaseCtx, lease, resolved)
			if err != nil {
				outcome = sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_auto_unavailable", err)
				return err
			}
			streams, err := sessplan.BuildPrivilegeStreams(leaseCtx, s.cfg.Terminal, s.cfg.Env, req.Term, sessplan.TTYMode(req.RequestTTY), privReq.Command(), targetHop, req.Stdin, req.Stdout, req.Stderr, emitter)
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

func (s *Service) materializePrivilegeRequest(ctx context.Context, lease *pool.Lease, resolved sessplan.ResolvedPrivilegePlan) (ports.PrivilegeRequest, error) {
	if err := sessplan.ValidatePrivilegeOuterDialect(resolved.Command.Profile().Dialect()); err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	if priv, ok := resolved.Concrete.Get(); ok {
		return s.materializeStaticPrivilegeRequest(ctx, lease, resolved.Command, priv)
	}
	method, probedDialect, err := s.probeAutoPrivilegeOnLease(ctx, lease, resolved.Command.Profile().Dialect())
	if err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	cmd, err := sessplan.ReprojectPrivilegeOuterDialect(resolved.Command, probedDialect)
	if err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	return ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: method, Command: cmd, TargetUser: resolved.TargetUser,
		NonInteractive: resolved.NonInteractive, Timeout: resolved.Timeout,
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
