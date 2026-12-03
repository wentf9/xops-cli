package session

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sesspriv"
	"github.com/wentf9/xops-cli/core/ports"
)

// PrivilegeExecRequest 重导出远端提权执行（sudo/su/doas 及节点持久化 PrivilegePolicy）用例的强类型输入。
type PrivilegeExecRequest = sessapi.PrivilegeExecRequest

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
	gateReq, err := sesspriv.BuildPrivilegeGateRequest(sesspriv.PrivilegeGateInput{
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

func (s *Service) resolvePrivilegeCall(ctx context.Context, req PrivilegeExecRequest) (sesspriv.ResolvedPrivilegePlan, error) {
	switch err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); {
	case err != nil:
		return sesspriv.ResolvedPrivilegePlan{}, err
	case s.cfg.Escalator == nil:
		return sesspriv.ResolvedPrivilegePlan{}, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
	}
	return sesspriv.ResolvePrivilegePlan(sesspriv.PrivilegePlanInput{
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
		HasStdin:          req.Stdin != nil,
		HasVault:          s.cfg.Vault != nil,
		CanInteract:       s.cfg.Interaction != nil && s.cfg.Interaction.CanInteract(),
	})
}

// runAuthorizedPrivilege 将取密（Vault/交互 PromptSecret）置于 WithLease 之外，避免 LeaseScope 泄漏与提前拨号，
// 仅在获租后按需执行 method=auto 三态探测与执行超时，并按进入阶段精确区分启动前失败（OutcomeNotStarted）与调用后不确定（OutcomeUnknown）。
func (s *Service) runAuthorizedPrivilege(ctx context.Context, req PrivilegeExecRequest, resolved sesspriv.ResolvedPrivilegePlan, targetHop plan.HopSpec, nodeID string, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
	return s.runAuthorizedPrivilegeWithSpill(ctx, req, resolved, targetHop, nodeID, emitter, sessplan.ZeroVal[security.OperationBinding](), sesspriv.ResolvedSpillPlan{}, nil, nil)
}

func (s *Service) runAuthorizedPrivilegeWithSpill(
	ctx context.Context,
	req PrivilegeExecRequest,
	resolved sesspriv.ResolvedPrivilegePlan,
	targetHop plan.HopSpec,
	nodeID string,
	emitter *sessplan.OperationEmitter,
	authBinding security.OperationBinding,
	spillPlan sesspriv.ResolvedSpillPlan,
	spillCap *sesspriv.SpillCaptureBuffer,
	spillResult *RemoteSpillResult,
) (execution.ExecutionOutcome, error) {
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
			streams, err := sesspriv.BuildPrivilegeStreams(leaseCtx, s.cfg.Terminal, s.cfg.Env, req.Term, sessplan.TTYMode(req.RequestTTY), privReq.Command(), targetHop, req.Stdin, req.Stdout, req.Stderr, emitter)
			if err != nil {
				outcome = sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_pty", err)
				return err
			}
			streams.Env, streams.ForwardAgent = sessplan.MergeSessionEnv(streams.Env, req.ExtraEnv), req.ForwardAgent
			if cbErr := sessplan.CallOptionalHook(req.OnStarted); cbErr != nil {
				outcome = sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "on_started_failed", cbErr)
				return cbErr
			}
			runCtx, cancel := sessplan.ApplyOptionalTimeout(leaseCtx, sesspriv.ResolvePrivilegeTimeout(privReq))
			defer cancel()
			escalatorCalled = true
			out, rErr := s.cfg.Escalator.RunPrivileged(runCtx, lease, privReq, passBox, streams)
			outcome = sesspriv.ClassifyPrivilegeOutcome(runCtx, out, rErr)
			if spillPlan.Enabled && spillResult != nil {
				strictVerify := s.cfg.Gate.Profile() != gate.PolicyProfileDirectOperator
				*spillResult = sesspriv.PerformPostExecRemoteSpill(leaseCtx, lease, authBinding, strictVerify, spillPlan, spillCap)
			}
			return rErr
		})
	})
	if !escalatorCalled {
		return sesspriv.FinalizePrestartPrivilegeOutcome(enteredPool, enteredLease, outcome, sessplan.FirstNonNilErr(runErr, ctx.Err(), ports.ErrClosed))
	}
	return outcome, runErr
}

func (s *Service) materializePrivilegeRequest(ctx context.Context, lease *pool.Lease, resolved sesspriv.ResolvedPrivilegePlan) (ports.PrivilegeRequest, error) {
	if err := sesspriv.ValidatePrivilegeOuterDialect(resolved.Command.Profile().Dialect()); err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	if priv, ok := resolved.Concrete.Get(); ok {
		return s.materializeStaticPrivilegeRequest(ctx, lease, resolved.Command, priv)
	}
	method, probedDialect, err := sesspriv.ProbeAutoPrivilegeOnLease(ctx, s.cfg.ShellProbe, lease, resolved.Command.Profile().Dialect())
	if err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	cmd, err := sesspriv.ReprojectPrivilegeOuterDialect(resolved.Command, probedDialect)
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
	probedDialect, err := sesspriv.ProbePrivilegeOuterDialect(ctx, s.cfg.ShellProbe, lease)
	if err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	reproj, err := sesspriv.ReprojectPrivilegeOuterDialect(cmd, probedDialect)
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
	return s.withPasswordSource(ctx, req.PasswordRef, req.PromptPassword, methodLabel, nonInteractive, nodeID, func(box *secret.SecretBox) error {
		return fn(box)
	})
}

// withPasswordSource 统一按 PasswordRef / PromptPassword 借用可选提权口令（0 明文消费，供命令与交互提权复用）。
//
//xops:syncclosure
//xops:borrowed
func (s *Service) withPasswordSource(ctx context.Context, passwordRef algebraic.Option[secret.Ref], promptPassword bool, methodLabel string, nonInteractive bool, nodeID string, fn func(passBox *secret.SecretBox) error) error {
	if nonInteractive || (!passwordRef.IsSome() && !promptPassword) {
		return fn(nil)
	}
	if ref, hasRef := passwordRef.Get(); hasRef {
		return s.cfg.Vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
	}
	tMsg, bMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeTitle), domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", methodLabel), domi18n.BoundStr("node", nodeID))
	promptReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: tMsg.Canonical(), Prompt: bMsg.Canonical(), Subject: nodeID, TitleMessage: algebraic.Some(tMsg), BodyMessage: algebraic.Some(bMsg)})
	if err != nil {
		return err
	}
	return s.cfg.Interaction.PromptSecret(ctx, promptReq, func(box *secret.SecretBox) error { return fn(box) })
}
