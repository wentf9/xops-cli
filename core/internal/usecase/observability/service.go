package observability

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type Service struct {
	gate       gate.Authorizer
	pool       *pool.Pool
	clock      ports.Clock
	entropy    ports.Entropy
	env        ports.EnvPort
	scopedFS   ports.ScopedRootFS
	forwarder  ports.ForwarderPort
	shellProbe ports.ShellProbePort
	bus        *events.SystemBus
	valid      bool
}

func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Gate == nil || cfg.Pool == nil || cfg.Pool.IsClosed() || cfg.Clock == nil || cfg.Entropy == nil {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonMissingDep, domi18n.Str("component", "Gate/Pool/Clock/Entropy"))
	}
	if cfg.SystemBus != nil && cfg.SystemBus.IsClosed() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "SystemBus"))
	}
	return &Service{
		gate: cfg.Gate, pool: cfg.Pool, clock: cfg.Clock, entropy: cfg.Entropy,
		env: cfg.Env, scopedFS: cfg.ScopedFS, forwarder: cfg.Forwarder,
		shellProbe: cfg.ShellProbe, bus: cfg.SystemBus, valid: true,
	}, nil
}

func closeStream(st *events.OperationStream) {
	if st != nil {
		st.Close()
	}
}
func (s *Service) enforceStrictPaths() bool {
	return s.gate.Profile() != gate.PolicyProfileDirectOperator
}
func resolveNodeID(hop plan.HopSpec, explicit string) string {
	if explicit != "" {
		return explicit
	}
	return hop.NodeID()
}
func (s *Service) checkReady(ctx context.Context) error {
	switch {
	case s == nil || !s.valid:
		return ErrServiceNotInitialized
	case ctx == nil:
		return ErrNilContext
	case s.gate.IsHalted():
		return gate.ErrGateHalted
	default:
		return ctx.Err()
	}
}
func (s *Service) validatePlanCall(ctx context.Context, connPlan plan.SealedConnectionPlan, risk algebraic.Option[security.RiskLevel]) (plan.HopSpec, error) {
	if err := s.checkReady(ctx); err != nil {
		return algebraic.Zero[plan.HopSpec](), err
	}
	if !connPlan.IsValid() {
		return algebraic.Zero[plan.HopSpec](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SealedConnectionPlan"))
	}
	if r, ok := risk.Get(); ok && !r.IsValid() {
		return algebraic.Zero[plan.HopSpec](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	hop, ok := connPlan.Target()
	if !ok {
		return algebraic.Zero[plan.HopSpec](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "target_hop"))
	}
	return hop, nil
}

func (s *Service) elapsed(since time.Time) algebraic.Duration {
	return algebraic.FromStdDuration(max(s.clock.Since(since), 0))
}

type posixCallBase struct {
	hop     plan.HopSpec
	prof    execution.LaunchProfile
	hasProf bool
}

func (s *Service) validatePOSIXCall(
	ctx context.Context,
	connPlan plan.SealedConnectionPlan,
	risk algebraic.Option[security.RiskLevel],
	profOpt algebraic.Option[execution.LaunchProfile],
	timeout algebraic.Option[algebraic.Duration],
) (posixCallBase, error) {
	hop, err := s.validatePlanCall(ctx, connPlan, risk)
	if err != nil {
		return posixCallBase{}, err
	}
	prof, hasProf := profOpt.Get()
	if hasProf {
		if !prof.IsValid() {
			return posixCallBase{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LaunchProfile"))
		}
		if err := prof.ValidatePOSIXBourne(); err != nil {
			return posixCallBase{}, domi18n.WrapSentinel(ErrPOSIXShellRequired, err)
		}
	}
	if d, ok := timeout.Get(); ok && !d.IsPositive() {
		return posixCallBase{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "Timeout"))
	}
	return posixCallBase{hop: hop, prof: prof, hasProf: hasProf}, nil
}

func newObsGateReq[C security.Capability](
	connPlan plan.SealedConnectionPlan,
	nodeID string,
	spec security.OperationBindingSpec,
	risk security.RiskLevel,
	summary, auditCmd string,
	paths, cmdTexts []string,
	canon gate.CanonicalizeFunc,
	appr ports.ApprovalPort,
	st *events.OperationStream,
) (gate.GateRequest[C], error) {
	boundSpec, err := plan.BindPlanTarget(connPlan, nodeID, spec)
	if err != nil {
		return algebraic.Zero[gate.GateRequest[C]](), err
	}
	return newBoundObsGateReq[C](boundSpec, risk, summary, auditCmd, paths, cmdTexts, canon, appr, st)
}

func newBoundObsGateReq[C security.Capability](
	spec security.OperationBindingSpec,
	risk security.RiskLevel,
	summary, auditCmd string,
	paths, cmdTexts []string,
	canon gate.CanonicalizeFunc,
	appr ports.ApprovalPort,
	st *events.OperationStream,
) (gate.GateRequest[C], error) {
	binding, err := security.NewOperationBinding(spec)
	if err != nil {
		return algebraic.Zero[gate.GateRequest[C]](), err
	}
	return gate.NewGateRequest[C](gate.GateRequestSpec[C]{
		Binding: binding, Risk: risk, ScopeSummary: summary, AuditCommand: auditCmd, Paths: paths, CommandTexts: cmdTexts, Canonicalize: canon, Approver: appr, OperationStream: st,
	})
}

//xops:syncclosure
func withLeaseRemoteFS(ctx context.Context, lease *pool.Lease, fn func(ports.RemoteFSPort) error) error {
	rfs, err := lease.OpenRemoteFS(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rfs.Close() }()
	return fn(rfs)
}

func (s *Service) resolvePOSIXProfileInLease(ctx context.Context, opener ports.SessionOpener, explicit execution.LaunchProfile, hasExplicit bool) (execution.LaunchProfile, error) {
	if hasExplicit {
		if err := explicit.ValidatePOSIXBourne(); err != nil {
			return algebraic.Zero[execution.LaunchProfile](), domi18n.WrapSentinel(ErrPOSIXShellRequired, err)
		}
		return explicit, nil
	}
	if s.shellProbe == nil {
		return execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit)
	}
	res, err := s.shellProbe.ProbeShell(ctx, opener)
	if err != nil {
		return algebraic.Zero[execution.LaunchProfile](), domi18n.WrapS(ErrPOSIXShellRequired, err, domi18n.KeyUCObsProbeShellFailed)
	}
	if err := res.LaunchProfile().ValidatePOSIXBourne(); err != nil {
		return algebraic.Zero[execution.LaunchProfile](), domi18n.WrapSentinel(
			ErrPOSIXShellRequired,
			domi18n.Wrap(err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "shell_dialect"), domi18n.BoundStr("value", res.Dialect().String()+"/"+res.Interpreter().String())),
		)
	}
	return res.LaunchProfile(), nil
}

func (s *Service) filterSendEnv(targetHop plan.HopSpec) map[string]string {
	return opstream.FilterSendEnv(targetHop, s.env)
}
func applyOptionalTimeout(ctx context.Context, durOpt algebraic.Option[algebraic.Duration]) (context.Context, context.CancelFunc) {
	return opstream.ApplyOptionalTimeout(ctx, durOpt)
}

//xops:syncclosure
func runAuthorized[C security.Capability](
	ctx context.Context,
	s *Service,
	planDigest plan.PlanDigest,
	nodeID, action string,
	gateReq gate.GateRequest[C],
	stream *events.OperationStream,
	run func(authCtx context.Context, binding security.OperationBinding, emitter *obsEmitter) (execution.ExecutionOutcome, error),
) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	var emitter *obsEmitter
	var gateErr error
	startedAt, entered, panicked := s.clock.Now().UTC().Round(0), false, true
	defer func() {
		if entered {
			out, ok, code, msg := classifyObsTerminal(outcome, gateErr, panicked)
			emitter.emitCompleted(ctx, startedAt, out, ok, code, msg)
		}
	}()
	gateErr = gate.WithAuthorized[C](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[C]) error {
		entered, startedAt = true, s.clock.Now().UTC().Round(0)
		emitter = newObsEmitter(stream, s.clock, auth.TraceID(), auth.OperationID(), nodeID, auth.Capability())
		emitter.emitStarted(authCtx, action, algebraic.Some(planDigest), gateReq.ScopeSummary())
		var runErr error
		outcome, runErr = run(authCtx, auth.Binding(), emitter)
		if outcome != nil && outcome.IsValid() {
			_ = auth.ReportOutcome(outcome)
		}
		if outcome != nil && outcome.Kind() == execution.OutcomeKindUnknown {
			cause := ErrUncertainOutcome
			if runErr != nil && !errors.Is(runErr, ErrUncertainOutcome) {
				cause = domi18n.WrapSentinel(ErrUncertainOutcome, runErr)
			}
			if wrapped, wErr := gate.WrapOutcomeError(outcome, cause); wErr == nil {
				return wrapped
			}
			return cause
		}
		return runErr
	})
	panicked = false
	return outcome, gateErr
}

func classifyObsTerminal(outcome execution.ExecutionOutcome, err error, panicked bool) (execution.ExecutionOutcome, bool, string, string) {
	switch {
	case panicked:
		return nil, false, "operation_panicked", "observability operation panicked"
	case outcome != nil && outcome.IsValid() && outcome.Kind() == execution.OutcomeKindUnknown:
		return outcome, false, "outcome_unknown", "execution outcome unknown"
	case err != nil:
		return outcome, false, opstream.ClassifyErrorCode(err, "operation_failed"), err.Error()
	default:
		return outcome, true, "", "completed"
	}
}
func makeNotStartedOutcome(phase execution.StartPhase, code string, err error) execution.ExecutionOutcome {
	return opstream.NotStartedOutcome(phase, code, err)
}
func classifyPostStartOutcome(ctx context.Context, out execution.ExecutionOutcome, waitErr error) execution.ExecutionOutcome {
	return opstream.ClassifyPostStartOutcome(ctx, out, waitErr)
}

//xops:syncclosure
func (s *Service) execPOSIXInLease(
	ctx context.Context,
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	explicitProf execution.LaunchProfile,
	hasProf bool,
	preCheck func(context.Context, *pool.Lease) error,
	buildCmd func(execution.LaunchProfile) (execution.CommandPlan, error),
	stdout, stderr io.Writer,
) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	var enteredLease, started bool
	leaseErr := s.pool.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		var err error
		outcome, started, err = s.runPOSIXSessionInLease(leaseCtx, lease, targetHop, explicitProf, hasProf, preCheck, buildCmd, stdout, stderr)
		return err
	})
	if !enteredLease {
		return makeNotStartedOutcome(execution.StartPhaseDial, "lease_failed", leaseErr), leaseErr
	}
	if started && (outcome == nil || !outcome.IsValid()) {
		return classifyPostStartOutcome(ctx, nil, leaseErr), leaseErr
	}
	return outcome, leaseErr
}

func (s *Service) runPOSIXSessionInLease(
	ctx context.Context,
	lease *pool.Lease,
	targetHop plan.HopSpec,
	explicitProf execution.LaunchProfile,
	hasProf bool,
	preCheck func(context.Context, *pool.Lease) error,
	buildCmd func(execution.LaunchProfile) (execution.CommandPlan, error),
	stdout, stderr io.Writer,
) (execution.ExecutionOutcome, bool, error) {
	if preCheck != nil {
		if err := preCheck(ctx, lease); err != nil {
			return makeNotStartedOutcome(execution.StartPhaseAuthorize, "precheck_failed", err), false, err
		}
	}
	prof, err := s.resolvePOSIXProfileInLease(ctx, lease, explicitProf, hasProf)
	if err != nil {
		return makeNotStartedOutcome(execution.StartPhaseValidate, "posix_shell_required", err), false, err
	}
	cmdPlan, err := buildCmd(prof)
	if err != nil {
		return makeNotStartedOutcome(execution.StartPhaseValidate, "invalid_command_plan", err), false, err
	}
	sess, err := lease.OpenSession(ctx)
	if err != nil {
		return makeNotStartedOutcome(execution.StartPhaseSessionOpen, "open_session_failed", err), false, err
	}
	defer func() { _ = sess.Close() }()
	if err := sess.Start(ctx, cmdPlan, ports.ExecStreams{Stdout: stdout, Stderr: stderr, Env: s.filterSendEnv(targetHop)}); err != nil {
		return makeNotStartedOutcome(execution.StartPhaseRequestRejected, "session_start_failed", err), false, err
	}
	waitOut, waitErr := sess.Wait(ctx)
	return classifyPostStartOutcome(ctx, waitOut, waitErr), true, waitErr
}
