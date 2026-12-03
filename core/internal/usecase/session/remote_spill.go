package session

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sesspriv"
	"github.com/wentf9/xops-cli/core/ports"
)

// RemoteSpillSpec / RemoteSpillResult / ExecSpillResult 重导出同租约远端输出落盘规格与结果。
type (
	RemoteSpillSpec   = sessapi.RemoteSpillSpec
	RemoteSpillResult = sessapi.RemoteSpillResult
	ExecSpillResult   = sessapi.ExecSpillResult
)

// ExecWithSpill 执行单条远端命令并在同一 gate.WithAuthorized[CapExecute] -> pool.WithLease 作用域内
// 支持可选 RemoteSpillSpec（前置确定性绑定 <$HOME>/.cache/xops-mcp，后置同租约原子落盘，后置失败非致命保留 ExecutionOutcome）。
func (s *Service) ExecWithSpill(ctx context.Context, req ExecRequest, spill RemoteSpillSpec) (ExecSpillResult, error) {
	if !spill.Enabled {
		out, err := s.Exec(ctx, req)
		return ExecSpillResult{Outcome: out}, err
	}
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_request", err)}, err
	}
	effCmd, err := sessplan.ResolveEffectiveCommand(req.Command, req.ExecutionOverride, req.NodeExecution, s.cfg.DefaultExecution)
	if err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_command", err)}, err
	}
	if err := sessplan.ValidateScriptTTY(effCmd, sessplan.TTYMode(req.RequestTTY)); err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_script_tty", err)}, err
	}
	if err := sessplan.ValidateScriptStdin(effCmd, req.Stdin != nil); err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_script_stdin", err)}, err
	}
	_, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err)}, err
	}
	cmdDig, err := effCmd.Digest()
	if err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_command", err)}, err
	}
	spillPlan, err := sesspriv.ResolveRemoteSpillPlan(spill, req.Plan.PlanDigest(), cmdDig, nodeID)
	if err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_spill_spec", err)}, err
	}
	capBuf := sesspriv.NewSpillCaptureBuffer(spillPlan.MaxSpillBytes)
	var spillRes RemoteSpillResult
	out, execErr := s.executeSession(ctx, sessionRunSpec{
		plan: req.Plan, command: algebraic.Some(effCmd), action: "exec", nodeID: req.NodeID, term: req.Term,
		stdin: req.Stdin, stdout: sesspriv.NewSpillTeeWriter(req.Stdout, capBuf), stderr: sesspriv.NewSpillTeeWriter(req.Stderr, capBuf),
		requestTTY: req.RequestTTY, forwardAgent: req.ForwardAgent, identityAgent: req.IdentityAgent,
		explicitForwardAgent: req.ExplicitForwardAgent, risk: req.Risk, approval: req.Approval,
		operationStream: req.OperationStream, summary: effCmd.RedactedSummary(),
		spillPlan: spillPlan, spillCap: capBuf, spillResult: &spillRes,
	})
	return ExecSpillResult{Outcome: out, Spill: spillRes}, execErr
}

// ExecPrivilegedWithSpill 执行远端提权命令并在同一 gate.WithAuthorized[CapExecute] -> pool.WithLease 作用域内
// 支持可选 RemoteSpillSpec（若 req.Canonicalize 非空则与其确定性组合，后置落盘失败非致命保留 ExecutionOutcome）。
func (s *Service) ExecPrivilegedWithSpill(ctx context.Context, req PrivilegeExecRequest, spill RemoteSpillSpec) (ExecSpillResult, error) {
	if !spill.Enabled {
		out, err := s.ExecPrivileged(ctx, req)
		return ExecSpillResult{Outcome: out}, err
	}
	defer sessplan.CloseStream(req.OperationStream)
	resolved, err := s.resolvePrivilegeCall(ctx, req)
	if err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_privilege_request", err)}, err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err)}, err
	}
	cmdDig, err := resolved.Command.Digest()
	if err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_command", err)}, err
	}
	spillPlan, err := sesspriv.ResolveRemoteSpillPlan(spill, req.Plan.PlanDigest(), cmdDig, nodeID)
	if err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_spill_spec", err)}, err
	}
	gateReq, err := s.buildPrivilegedSpillGateReq(req, resolved, targetHop, nodeID)
	if err != nil {
		code := "invalid_binding"
		if errors.Is(err, ErrEscalationScopeChanged) {
			code = "scope_escalated"
		}
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, code, err)}, err
	}
	capBuf := sesspriv.NewSpillCaptureBuffer(spillPlan.MaxSpillBytes)
	reqCopy := req
	reqCopy.Stdout = sesspriv.NewSpillTeeWriter(req.Stdout, capBuf)
	reqCopy.Stderr = sesspriv.NewSpillTeeWriter(req.Stderr, capBuf)
	var spillRes RemoteSpillResult
	out, entered, gateErr := runAuthorized[security.CapExecute](ctx, s, req.Plan.PlanDigest(), nodeID, "exec_privileged", gateReq, req.OperationStream, true,
		func(authCtx context.Context, binding security.OperationBinding, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return s.runAuthorizedPrivilegeWithSpill(authCtx, reqCopy, resolved, targetHop, nodeID, emitter, binding, spillPlan, capBuf, &spillRes)
		})
	if !entered {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "authorization_failed", gateErr)}, gateErr
	}
	return ExecSpillResult{Outcome: out, Spill: spillRes}, gateErr
}

func (s *Service) buildPrivilegedSpillGateReq(
	req PrivilegeExecRequest,
	resolved sesspriv.ResolvedPrivilegePlan,
	targetHop plan.HopSpec,
	nodeID string,
) (gate.GateRequest[security.CapExecute], error) {
	paths := append(append([]string(nil), req.Paths...), sesspriv.RemoteSpillLexicalPlaceholder)
	recPaths := append(append([]string(nil), req.RecursivePaths...), sesspriv.RemoteSpillLexicalPlaceholder)
	return sesspriv.BuildPrivilegeGateRequest(sesspriv.PrivilegeGateInput{
		Policy: s.cfg.Gate.Policy(), Plan: req.Plan, Privilege: resolved.Concrete.OrElse(sessplan.ZeroVal[ports.PrivilegeRequest]()),
		MethodLabel: resolved.MethodLabel, Command: resolved.Command, TargetUser: resolved.TargetUser, NonInteractive: resolved.NonInteractive,
		PasswordRef: req.PasswordRef, PromptPassword: req.PromptPassword, PromptPattern: resolved.PromptPattern, PrivilegeTimeout: resolved.Timeout,
		TargetHop: targetHop, NodeID: nodeID, Paths: paths, RecursivePaths: recPaths,
		LexicalScope: req.LexicalScope, Risk: req.Risk, Canonicalize: req.Canonicalize,
		WrapCanonicalize: func(baseBinding security.OperationBinding, inner gate.CanonicalizeFunc) gate.CanonicalizeFunc {
			return sesspriv.MakeRemoteSpillCanonicalizer(s.cfg.Pool, req.Plan, baseBinding, inner)
		},
		Approval: req.Approval, Stream: req.OperationStream,
		ExtraParams: map[string]string{"spill_mode": "remote_cache"},
	})
}
