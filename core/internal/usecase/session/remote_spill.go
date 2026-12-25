package session

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sesspriv"
)

type (
	RemoteSpillSpec   = sessapi.RemoteSpillSpec
	RemoteSpillResult = sessapi.RemoteSpillResult
	ExecSpillResult   = sessapi.ExecSpillResult
)

func (s *Service) ExecWithSpill(ctx context.Context, req ExecRequest, spill RemoteSpillSpec) (ExecSpillResult, error) {
	if !spill.Enabled {
		out, err := s.Exec(ctx, req)
		return ExecSpillResult{Outcome: out}, err
	}
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_request", err)}, err
	}
	resCmd, err := sessplan.ResolveEffectiveCommandWithWorkDir(req.Command, req.CommandIntent, req.WorkDir, req.ExecutionOverride, req.NodeExecution, s.cfg.DefaultExecution, s.cfg.ShellProbe != nil)
	if err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_command", err)}, err
	}
	if err := sessplan.ValidateScriptKindTTY(resCmd.Kind(), resCmd.PTY(), req.RequestTTY); err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_script_tty", err)}, err
	}
	if err := sessplan.ValidateScriptKindStdin(resCmd.Kind(), req.Stdin != nil); err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_script_stdin", err)}, err
	}
	_, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err)}, err
	}
	cmdDig, err := resCmd.Digest(ErrInvalidRequest)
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
		plan: req.Plan, command: algebraic.Some(resCmd), action: "exec", nodeID: req.NodeID, term: req.Term,
		stdin: req.Stdin, stdout: sesspriv.NewSpillTeeWriter(req.Stdout, capBuf), stderr: sesspriv.NewSpillTeeWriter(req.Stderr, capBuf),
		requestTTY: req.RequestTTY, escapeChar: req.EscapeChar, escapeHelpText: req.EscapeHelpText,
		forwardAgent: req.ForwardAgent, identityAgent: req.IdentityAgent,
		explicitForwardAgent: req.ExplicitForwardAgent,
		forwardX11:           req.ForwardX11, forwardX11Trusted: req.ForwardX11Trusted,
		forwardX11Timeout: req.ForwardX11Timeout, xauthLocation: req.XAuthLocation, explicitForwardX11: req.ExplicitForwardX11,
		risk: req.Risk, approver: req.Approver,
		operationStream: req.OperationStream, summary: resCmd.RedactedSummary(),
		spillPlan: spillPlan, spillCap: capBuf, spillResult: &spillRes,
	})
	return ExecSpillResult{Outcome: out, Spill: spillRes}, execErr
}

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
	cmdDig, err := resolved.CommandDigest()
	if err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_command", err)}, err
	}
	spillPlan, err := sesspriv.ResolveRemoteSpillPlan(spill, req.Plan.PlanDigest(), cmdDig, nodeID)
	if err != nil {
		return ExecSpillResult{Outcome: sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_spill_spec", err)}, err
	}
	gateReq, err := sesspriv.BuildPrivilegedGateReq(s.cfg.Gate.Policy(), s.cfg.Pool, s.enforceStrictPaths(), spillPlan, req, resolved, targetHop, nodeID)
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
