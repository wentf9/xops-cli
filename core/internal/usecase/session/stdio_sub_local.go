package session

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	StdioForwardRequest = sessapi.StdioForwardRequest
	SubsystemRequest    = sessapi.SubsystemRequest
	LocalCommandRequest = sessapi.LocalCommandRequest
)

func (s *Service) RunStdioForward(ctx context.Context, req StdioForwardRequest) (execution.ExecutionOutcome, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_request", err), err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err), err
	}
	target, err := sessplan.ExpandStdioForwardTarget(req.TargetTemplate, targetHop)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_stdio_target", err), err
	}
	gateReq, err := sessplan.BuildGateReq[security.CapTunnel](sessplan.GateReqInput{
		Plan: req.Plan, TargetHop: targetHop, NodeID: nodeID, Action: "stdio_forward",
		Summary:  "stdio forward " + target.String() + " on " + nodeID,
		Risk:     security.RiskModerate.Join(req.Risk.OrElse(security.RiskSafe)),
		Params:   map[string]string{"user": targetHop.Username().String(), "direction": "stdio", "target_addr": target.String()},
		Approver: req.Approver, Stream: req.OperationStream,
	})
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_binding", err), err
	}
	out, entered, gateErr := runAuthorized[security.CapTunnel](ctx, s, req.Plan.PlanDigest(), nodeID, "stdio_forward", gateReq, req.OperationStream, true,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return s.runLeasedStdioForward(authCtx, req.Plan, target, req.Stdin, req.Stdout)
		})
	if !entered {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "authorization_failed", gateErr), gateErr
	}
	return out, gateErr
}

func (s *Service) runLeasedStdioForward(ctx context.Context, connPlan plan.SealedConnectionPlan, target netaddr.HostPort, stdin io.Reader, stdout io.Writer) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	var enteredLease bool
	leaseErr := s.cfg.Pool.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		conn, err := lease.DialTCP(leaseCtx, target)
		if err != nil {
			outcome = sessplan.NotStartedOutcome(execution.StartPhaseDial, "stdio_dial_failed", err)
			return err
		}
		defer func() { _ = conn.Close() }()
		if err := sessrt.RunStdioForwardLoop(leaseCtx, conn, sessrt.AdoptStdioReader(stdin), stdout); err != nil {
			outcome = sessplan.OutcomeForAbortedRun(leaseCtx, err)
			return err
		}
		outcome, _ = execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		return nil
	})
	if !enteredLease {
		return sessplan.NotStartedOutcome(execution.StartPhaseDial, "lease_failed", leaseErr), leaseErr
	}
	return outcome, leaseErr
}

func (s *Service) RunSubsystem(ctx context.Context, req SubsystemRequest) (execution.ExecutionOutcome, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_request", err), err
	}
	sub := strings.TrimSpace(req.Subsystem)
	if !sessplan.IsValidSubsystemName(sub) {
		err := domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessSubsystemInvalid, domi18n.BoundStr("subsystem", req.Subsystem))
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_subsystem", err), err
	}
	return s.executeSession(ctx, sessionRunSpec{
		plan: req.Plan, subsystem: sub, action: "subsystem", nodeID: req.NodeID, term: req.Term, summary: "subsystem " + sub,
		extraEnv: req.ExtraEnv, stdin: req.Stdin, stdout: req.Stdout, stderr: req.Stderr, requestTTY: req.RequestTTY,
		escapeChar: req.EscapeChar, escapeHelpText: req.EscapeHelpText,
		forwardAgent: req.ForwardAgent, identityAgent: req.IdentityAgent, explicitForwardAgent: req.ExplicitForwardAgent,
		risk: req.Risk, approver: req.Approver, operationStream: req.OperationStream,
	})
}

func (s *Service) ExecuteLocalCommand(ctx context.Context, req LocalCommandRequest) (ports.ProcessResult, error) {
	defer sessplan.CloseStream(req.OperationStream)
	targetHop, nodeID, lcPlan, err := s.prepareLocalCommandCall(ctx, req)
	if err != nil {
		return algebraic.Zero[ports.ProcessResult](), err
	}
	gateReq, err := sessplan.BuildLocalCommandGateReq(req.Plan, targetHop, nodeID, lcPlan, req.Risk, req.Approver, req.OperationStream)
	if err != nil {
		return algebraic.Zero[ports.ProcessResult](), err
	}
	var res ports.ProcessResult
	_, _, gateErr := runAuthorized[security.CapExecute](ctx, s, req.Plan.PlanDigest(), nodeID, "local_command", gateReq, req.OperationStream, false,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			var rErr error
			res, rErr = s.runAuthorizedLocalCommand(authCtx, req, lcPlan)
			if rErr != nil {
				return nil, rErr
			}
			out, _ := execution.NewOutcomeCompleted(res.ExitStatus(), false)
			return out, nil
		})
	if gateErr != nil {
		return algebraic.Zero[ports.ProcessResult](), gateErr
	}
	return res, nil
}

func (s *Service) prepareLocalCommandCall(ctx context.Context, req LocalCommandRequest) (plan.HopSpec, string, sessplan.LocalCommandPlan, error) {
	zh := algebraic.Zero[plan.HopSpec]()
	if err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); err != nil {
		return zh, "", sessplan.LocalCommandPlan{}, err
	}
	if !req.ExplicitCLI {
		return zh, "", sessplan.LocalCommandPlan{}, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonStateForbidden,
			domi18n.Str("action", "execute_local_command"),
			domi18n.Str("state", "non_cli_path"),
		)
	}
	if s.cfg.Process == nil {
		return zh, "", sessplan.LocalCommandPlan{}, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ProcessPort"))
	}
	if !req.Policy.IsValid() || !req.Policy.PermitLocalCommand() {
		return zh, "", sessplan.LocalCommandPlan{}, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonStateForbidden,
			domi18n.Str("action", "execute_local_command"),
			domi18n.Str("state", "permit_local_command_disabled"),
		)
	}
	lcCmd, ok := req.Policy.LocalCommand().Get()
	if !ok || strings.TrimSpace(lcCmd.String()) == "" {
		return zh, "", sessplan.LocalCommandPlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "local_command"))
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return zh, "", sessplan.LocalCommandPlan{}, err
	}
	lcPlan, err := sessplan.PrepareLocalCommand(lcCmd, targetHop, s.cfg.Env, s.cfg.Process, req.ResolveExecPath)
	if err != nil {
		return zh, "", sessplan.LocalCommandPlan{}, err
	}
	return targetHop, nodeID, lcPlan, nil
}

func (s *Service) runAuthorizedLocalCommand(authCtx context.Context, req LocalCommandRequest, lcPlan sessplan.LocalCommandPlan) (ports.ProcessResult, error) {
	tunDev := req.TunnelDevice
	if req.OnAuthorized != nil {
		var err error
		tunDev, err = req.OnAuthorized(authCtx)
		if err != nil {
			return algebraic.Zero[ports.ProcessResult](), err
		}
	}
	argv, finalCheckTexts, err := sessplan.ExpandFinalLocalCommand(lcPlan, tunDev, s.cfg.Env)
	if err != nil {
		return algebraic.Zero[ports.ProcessResult](), err
	}
	if s.cfg.Gate.MatchesBlockedCommands(finalCheckTexts) {
		return algebraic.Zero[ports.ProcessResult](), domi18n.WrapS(gate.ErrAuthorizationDenied, ErrInvalidRequest, domi18n.KeyUCSessLocalCmdBlocked)
	}
	maxOut := req.MaxOutputBytes
	if maxOut.IsNone() {
		maxOut = algebraic.Some(sessplan.DefaultLocalCommandMaxOutputBytes)
	}
	// Leave Env empty to inherit host env natively (avoids LESS_TERMCAP_*/IFS tripping ProcessSpec control-char or count limits).
	procSpec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        lcPlan.FrozenExecPath,
		Args:           argv[1:],
		Timeout:        req.Timeout,
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		return algebraic.Zero[ports.ProcessResult](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return s.cfg.Process.Run(authCtx, procSpec, nil)
}

type postAuthLocalCmd struct {
	nodeID  string
	plan    sessplan.LocalCommandPlan
	gateReq gate.GateRequest[security.CapExecute]
	active  bool
}

func (s *Service) preparePostAuthLocalCommand(ctx context.Context, spec sessionRunSpec) (postAuthLocalCmd, error) {
	if !spec.executePostAuthLocalCommand || !spec.policy.IsValid() || !spec.policy.PermitLocalCommand() || spec.policy.LocalCommand().IsNone() {
		return postAuthLocalCmd{}, nil
	}
	lcReq := LocalCommandRequest{
		Plan: spec.plan, Policy: spec.policy, NodeID: spec.nodeID, ExplicitCLI: true, Risk: spec.risk,
	}
	targetHopLC, nodeIDLC, lcPlan, err := s.prepareLocalCommandCall(ctx, lcReq)
	if err != nil {
		return postAuthLocalCmd{}, err
	}
	lcGateReq, err := sessplan.BuildLocalCommandGateReq(spec.plan, targetHopLC, nodeIDLC, lcPlan, spec.risk, spec.approver, nil)
	if err != nil {
		return postAuthLocalCmd{}, err
	}
	return postAuthLocalCmd{nodeID: nodeIDLC, plan: lcPlan, gateReq: lcGateReq, active: true}, nil
}

func (s *Service) runLeasedSessionWithPostAuthLocalCommand(
	ctx context.Context,
	spec sessionRunSpec,
	targetHop plan.HopSpec,
	nodeID string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	forwardX11 algebraic.Option[ports.X11ForwardSpec],
	authBinding security.OperationBinding,
	emitter *sessplan.OperationEmitter,
	lc postAuthLocalCmd,
) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	_, lcEntered, gateErr := runAuthorized[security.CapExecute](ctx, s, spec.plan.PlanDigest(), lc.nodeID, "local_command", lc.gateReq, nil, false,
		func(lcAuthCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			onConnected := func() error {
				_, rErr := s.runAuthorizedLocalCommand(lcAuthCtx, LocalCommandRequest{
					ExplicitCLI:  true,
					TunnelDevice: "NONE",
				}, lc.plan)
				return rErr
			}
			var runErr error
			outcome, runErr = s.runLeasedSession(ctx, spec, targetHop, nodeID, forwardAgent, forwardX11, authBinding, emitter, onConnected)
			return outcome, runErr
		})
	if !lcEntered {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "local_command_authorization_failed", gateErr), gateErr
	}
	return outcome, gateErr
}
