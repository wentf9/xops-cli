package session

import (
	"cmp"
	"context"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type ServiceConfig = sessapi.ServiceConfig

type VerifiedPrivilegeHook = sessapi.VerifiedPrivilegeHook

type ExecutionInheritanceSpec = sessplan.ExecutionInheritanceSpec

type ExecRequest = sessapi.ExecRequest

type InteractiveRequest = sessapi.InteractiveRequest

//xops:opaque
//xops:failclosed
type Service struct {
	cfg   ServiceConfig
	valid bool
}

func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Gate == nil || cfg.Pool == nil || cfg.Pool.IsClosed() || cfg.Clock == nil {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonMissingDep, domi18n.Str("component", "Gate/Pool/Clock"))
	}
	if prof, ok := cfg.DefaultExecution.Get(); ok && !prof.IsValid() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "DefaultExecution"))
	}
	if fb, ok := cfg.ForcedMuxForwardBindOptions.Get(); ok && !fb.IsValid() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForcedMuxForwardBindOptions"))
	}
	return &Service{cfg: cfg, valid: true}, nil
}

func (s *Service) ResolveExecutionProfile(spec ExecutionInheritanceSpec) (execution.LaunchProfile, error) {
	if s == nil || !s.valid {
		return algebraic.Zero[execution.LaunchProfile](), ErrServiceNotInitialized
	}
	if spec.Global.IsNone() {
		spec.Global = s.cfg.DefaultExecution
	}
	return sessplan.ResolveLaunchProfile(spec)
}

func (s *Service) CanSuspendProcessGroup() (security.Verdict, error) {
	if s == nil || !s.valid {
		return security.VerdictDeny, ErrServiceNotInitialized
	}
	if s.cfg.Terminal == nil {
		return security.VerdictDeny, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "TerminalPort"))
	}
	v, err := s.cfg.Terminal.CanSuspendProcessGroup()
	if err != nil || !v.IsValid() {
		return security.VerdictDeny, cmp.Or(err, ports.ErrInvalidArgument)
	}
	return v.Normalize(), nil
}

func (s *Service) Exec(ctx context.Context, req ExecRequest) (execution.ExecutionOutcome, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_request", err), err
	}
	resCmd, err := sessplan.ResolveEffectiveCommandWithWorkDir(req.Command, req.CommandIntent, req.WorkDir, req.ExecutionOverride, req.NodeExecution, s.cfg.DefaultExecution, s.cfg.ShellProbe != nil)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_command", err), err
	}
	if err := sessplan.ValidateScriptKindTTY(resCmd.Kind(), resCmd.PTY(), req.RequestTTY); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_script_tty", err), err
	}
	if err := sessplan.ValidateScriptKindStdin(resCmd.Kind(), req.Stdin != nil); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_script_stdin", err), err
	}
	return s.executeSession(ctx, sessionRunSpec{
		plan: req.Plan, command: algebraic.Some(resCmd), action: "exec", nodeID: req.NodeID, term: req.Term,
		stdin: req.Stdin, stdout: req.Stdout, stderr: req.Stderr, requestTTY: req.RequestTTY,
		escapeChar: req.EscapeChar, escapeHelpText: req.EscapeHelpText,
		forwardAgent: req.ForwardAgent, identityAgent: req.IdentityAgent, explicitForwardAgent: req.ExplicitForwardAgent,
		forwardX11: req.ForwardX11, forwardX11Trusted: req.ForwardX11Trusted,
		forwardX11Timeout: req.ForwardX11Timeout, xauthLocation: req.XAuthLocation, explicitForwardX11: req.ExplicitForwardX11,
		risk: req.Risk, approver: req.Approver, operationStream: req.OperationStream, summary: resCmd.RedactedSummary(),
	})
}

func (s *Service) Interactive(ctx context.Context, req InteractiveRequest) (execution.ExecutionOutcome, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_request", err), err
	}
	spec := sessionRunSpec{
		plan: req.Plan, command: algebraic.None[cmdbind.Target](), action: "shell", nodeID: req.NodeID, term: req.Term,
		stdin: req.Stdin, stdout: req.Stdout, stderr: req.Stderr, requestTTY: req.RequestTTY,
		escapeChar: req.EscapeChar, escapeHelpText: req.EscapeHelpText,
		forwardAgent: req.ForwardAgent, identityAgent: req.IdentityAgent, explicitForwardAgent: req.ExplicitForwardAgent,
		forwardX11: req.ForwardX11, forwardX11Trusted: req.ForwardX11Trusted,
		forwardX11Timeout: req.ForwardX11Timeout, xauthLocation: req.XAuthLocation, explicitForwardX11: req.ExplicitForwardX11,
		privilegePolicy: req.PrivilegePolicy, privilegeTargetUser: req.PrivilegeTargetUser,
		privilegePasswordRef: req.PasswordRef, promptMode: req.PromptMode, privilegeTimeout: req.PrivilegeTimeout,
		nodeExecution: req.NodeExecution,
		risk:          req.Risk, approver: req.Approver, operationStream: req.OperationStream, summary: "interactive shell",
	}
	if resolved, streamPort, pErr := s.resolveInteractivePrivilege(spec); pErr != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_privilege_request", pErr), pErr
	} else if resolved.Active {
		return s.runPrivilegedInteractiveSession(ctx, spec, resolved, streamPort)
	}
	return s.executeSession(ctx, spec)
}

func (s *Service) enforceStrictPaths() bool {
	return s.cfg.Gate.Profile() != gate.PolicyProfileDirectOperator
}

func (s *Service) validateServiceAndCtx(ctx context.Context) error {
	switch {
	case s == nil || !s.valid:
		return ErrServiceNotInitialized
	case ctx == nil:
		return ErrNilContext
	default:
		return ctx.Err()
	}
}

func (s *Service) validateBaseCall(ctx context.Context, connPlan plan.SealedConnectionPlan, ttyMode RequestTTYMode, risk algebraic.Option[security.RiskLevel]) error {
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return err
	}
	switch {
	case !connPlan.IsValid():
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SealedConnectionPlan"))
	case !ttyMode.IsZero() && !ttyMode.IsValid():
		return ErrInvalidRequestTTY
	case risk.IsSome() && !risk.OrElse(security.RiskUnknown).IsValid():
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	return nil
}

//xops:syncclosure
func runAuthorized[C security.Capability](
	ctx context.Context,
	s *Service,
	planDigest plan.PlanDigest,
	nodeID, action string,
	gateReq gate.GateRequest[C],
	stream *events.OperationStream,
	isExec bool,
	run func(authCtx context.Context, binding security.OperationBinding, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error),
) (execution.ExecutionOutcome, bool, error) {
	return runAuthorizedWithBaseline[C](ctx, s, planDigest, nodeID, action, gateReq, stream, isExec, func(
		authCtx context.Context,
		baseline gate.AuthorizedBaseline,
		emitter *sessplan.OperationEmitter,
	) (execution.ExecutionOutcome, error) {
		return run(authCtx, baseline.Binding(), emitter)
	})
}

//xops:syncclosure
func runAuthorizedWithBaseline[C security.Capability](
	ctx context.Context,
	s *Service,
	planDigest plan.PlanDigest,
	nodeID, action string,
	gateReq gate.GateRequest[C],
	stream *events.OperationStream,
	isExec bool,
	run func(authCtx context.Context, baseline gate.AuthorizedBaseline, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error),
) (outcome execution.ExecutionOutcome, entered bool, gateErr error) {
	var emitter *sessplan.OperationEmitter
	var startedAt time.Time
	panicked := true
	defer func() {
		if entered {
			out, err := outcome, gateErr
			if panicked {
				out, err = nil, gate.ErrOperationPanicked
			}
			emitter.EmitCompleted(ctx, startedAt, out, err)
		}
	}()
	gateErr = gate.WithAuthorized[C](ctx, s.cfg.Gate, gateReq, func(authCtx context.Context, auth gate.Authorized[C]) error {
		entered, startedAt = true, s.cfg.Clock.Now().UTC().Round(0)
		emitter = sessplan.NewOperationEmitterFor(stream, s.cfg.Clock, auth.TraceID(), auth.OperationID(), nodeID, auth.Capability())
		emitter.EmitStarted(authCtx, action, planDigest, gateReq.ScopeSummary())
		var runErr error
		if outcome, runErr = run(authCtx, auth.Baseline(), emitter); outcome != nil && outcome.IsValid() {
			_ = auth.ReportOutcome(outcome)
		}
		return runErr
	})
	panicked = false
	if !entered {
		return nil, false, gateErr
	}
	if isExec && (outcome == nil || !outcome.IsValid()) {
		outcome = sessplan.OutcomeForAbortedRun(ctx, gateErr)
	}
	return outcome, true, gateErr
}

func registerAuthorizedHandle[C security.Capability, K plan.HandleKind, R pool.ComparableManagedResource](
	ctx context.Context,
	s *Service,
	connPlan plan.SealedConnectionPlan,
	nodeID, action string,
	gateReq gate.GateRequest[C],
	stream *events.OperationStream,
	build func(leaseCtx, revokeCtx context.Context, conn ports.TransportConn, baseline gate.AuthorizedBaseline) (R, error),
) (plan.ManagedHandle[K], error) {
	var handle plan.ManagedHandle[K]
	_, _, gateErr := runAuthorizedWithBaseline[C](ctx, s, connPlan.PlanDigest(), nodeID, action, gateReq, stream, false,
		func(authCtx context.Context, baseline gate.AuthorizedBaseline, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return nil, s.cfg.Pool.WithLease(authCtx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
				var rErr error
				handle, rErr = pool.RegisterLeaseHandleWith[K](s.cfg.Pool, lease, baseline.Binding(), func(revokeCtx context.Context, conn ports.TransportConn) (R, error) {
					return build(leaseCtx, revokeCtx, conn, baseline)
				})
				return rErr
			})
		})
	if gateErr != nil {
		if handle.IsValid() {
			_ = pool.ReleaseHandle[K](s.cfg.Pool, handle)
		}
		return algebraic.Zero[plan.ManagedHandle[K]](), gateErr
	}
	return handle, nil
}

type snapshotResource[S any] interface {
	pool.ManagedResource
	snapshot(hs pool.HandleStatus) S
}

func inspectManagedHandle[K plan.HandleKind, S any](ctx context.Context, s *Service, handle plan.ManagedHandle[K]) (st S, err error) {
	if err = s.validateActiveHandleOp(ctx, handle.IsValid()); err != nil {
		return st, err
	}
	hs, err := pool.InspectHandle[K](s.cfg.Pool, handle)
	if err != nil {
		return st, err
	}
	return st, pool.WithManagedHandle[K, snapshotResource[S]](ctx, s.cfg.Pool, handle, func(_ context.Context, res snapshotResource[S]) error { st = res.snapshot(hs); return nil })
}

func (s *Service) validateActiveHandleOp(ctx context.Context, handleValid bool) error {
	switch err := s.validateServiceAndCtx(ctx); {
	case err != nil:
		return err
	case s.cfg.Gate.IsHalted():
		return gate.ErrGateHalted
	case !handleValid:
		return pool.ErrInvalidHandle
	default:
		return nil
	}
}

func releaseManagedHandle[K plan.HandleKind](ctx context.Context, s *Service, handle plan.ManagedHandle[K]) error {
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return err
	}
	if !handle.IsValid() {
		return pool.ErrInvalidHandle
	}
	return pool.ReleaseHandle[K](s.cfg.Pool, handle)
}
