package gate

import (
	"context"
	"errors"
	"runtime/debug"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
)

//xops:opaque
//xops:failclosed
type Authorized[C security.Capability] struct {
	traceID  security.TraceID
	opID     security.OperationID
	binding  security.OperationBinding
	profile  PolicyProfileKind
	risk     security.RiskLevel
	decision security.DecisionKind
	owner    Authorizer
	recorder *outcomeRecorder
	valid    bool
	revoked  *atomic.Bool
}

func (a Authorized[C]) hasValidMeta() bool {
	capKind := security.CapabilityKindOf[C]()
	return a.valid && a.revoked != nil &&
		capKind.IsValid() && a.traceID.IsValid() && a.opID.IsValid() &&
		a.binding.IsValid() && a.binding.Capability() == capKind &&
		a.profile.IsValid() && a.risk.IsValid()
}

func (a Authorized[C]) IsValid() bool {
	return a.hasValidMeta() && !a.revoked.Load()
}

func (a Authorized[C]) IsZero() bool { return !a.valid || a.revoked == nil }

func (a Authorized[C]) IsRevoked() bool { return !a.valid || a.revoked == nil || a.revoked.Load() }

func (a Authorized[C]) Validate() error {
	if !a.valid || a.revoked == nil {
		return ErrInvalidPermit
	}
	if a.revoked.Load() {
		return ErrPermitRevoked
	}
	if !a.hasValidMeta() {
		return ErrInvalidPermit
	}
	return nil
}

func (a Authorized[C]) Capability() security.CapabilityKind {
	if !a.IsValid() {
		return security.CapabilityInvalid
	}
	return a.binding.Capability()
}

func (a Authorized[C]) TraceID() security.TraceID {
	if !a.IsValid() {
		return algebraic.Zero[security.TraceID]()
	}
	tid, err := security.ParseTraceID(a.traceID.String())
	if err != nil {
		return algebraic.Zero[security.TraceID]()
	}
	return tid
}
func (a Authorized[C]) OperationID() security.OperationID {
	if !a.IsValid() {
		return algebraic.Zero[security.OperationID]()
	}
	oid, err := security.ParseOperationID(a.opID.String())
	if err != nil {
		return algebraic.Zero[security.OperationID]()
	}
	return oid
}
func (a Authorized[C]) Binding() security.OperationBinding {
	if !a.IsValid() {
		return algebraic.Zero[security.OperationBinding]()
	}
	b, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     a.binding.Capability(),
		Tool:           a.binding.Tool(),
		Action:         a.binding.Action(),
		NodeID:         a.binding.NodeID(),
		NodeIDs:        a.binding.NodeIDs(),
		Endpoint:       a.binding.Endpoint(),
		CanonicalPaths: a.binding.CanonicalPaths(),
		RecursivePaths: a.binding.RecursivePaths(),
		CommandDigest:  a.binding.CommandDigest(),
		PlanDigest:     a.binding.PlanDigest(),
		Parameters:     a.binding.Parameters(),
	})
	if err != nil {
		return algebraic.Zero[security.OperationBinding]()
	}
	return b
}

func (a Authorized[C]) Profile() PolicyProfileKind {
	if !a.IsValid() {
		return PolicyProfileInvalid
	}
	switch a.profile {
	case PolicyProfileDirectOperator:
		return PolicyProfileDirectOperator
	case PolicyProfileStrictOperator:
		return PolicyProfileStrictOperator
	case PolicyProfileStrictAgent:
		return PolicyProfileStrictAgent
	default:
		return PolicyProfileInvalid
	}
}
func (a Authorized[C]) Risk() security.RiskLevel {
	if !a.IsValid() {
		return security.RiskUnknown
	}
	return a.risk.Normalize()
}
func (a Authorized[C]) Decision() security.DecisionKind {
	if !a.IsValid() {
		return security.DecisionKindDeny
	}
	switch a.decision {
	case security.DecisionKindAllow:
		return security.DecisionKindAllow
	case security.DecisionKindNeedApproval:
		return security.DecisionKindNeedApproval
	case security.DecisionKindDeny:
		return security.DecisionKindDeny
	default:
		return security.DecisionKindDeny
	}
}

func (a Authorized[C]) Baseline() AuthorizedBaseline {
	if !a.IsValid() || a.owner == nil {
		return AuthorizedBaseline{}
	}
	pol := a.owner.Policy()
	dec := a.Decision()
	if !pol.IsValid() || !dec.IsValid() || dec == security.DecisionKindDeny {
		return AuthorizedBaseline{}
	}
	return AuthorizedBaseline{
		traceID:  a.TraceID(),
		profile:  a.Profile(),
		policy:   pol,
		binding:  a.Binding(),
		risk:     a.Risk(),
		decision: dec,
		valid:    true,
	}
}

func (a Authorized[C]) ReportOutcome(outcome execution.ExecutionOutcome) error {
	if err := a.Validate(); err != nil {
		if errors.Is(err, ErrPermitRevoked) && a.hasValidMeta() && outcome != nil && outcome.IsValid() && outcome.Kind() == execution.OutcomeKindUnknown {
			_ = a.recorder.record(outcome)
		}
		return err
	}
	return a.recorder.record(outcome)
}

//xops:syncclosure
func (a Authorized[C]) WithSubAudit(
	ctx context.Context,
	subBinding security.OperationBinding,
	reason string,
	fn func(ctx context.Context) error,
) error {
	if err := a.Validate(); err != nil {
		return err
	}
	if a.owner == nil {
		return ErrInvalidPermit
	}
	capKind := security.CapabilityKindOf[C]()
	if !subBinding.IsValid() || subBinding.Capability() != capKind {
		return ErrCapabilityMismatch
	}
	return a.owner.runSubAudit(ctx, a.traceID, a.risk, a.decision, subBinding, reason, fn)
}

type SubAuditSpec struct {
	Binding      security.OperationBinding
	Summary      string
	AuditCommand string
	CommandTexts []string
	Reason       string
}

//xops:syncclosure
func WithBaselineSubAudit(
	ctx context.Context,
	g Authorizer,
	baseline AuthorizedBaseline,
	spec SubAuditSpec,
	fn func(ctx context.Context) error,
) error {
	if ctx == nil {
		return ErrNilContext
	}
	if err := trace.CheckNonReentrant(ctx); err != nil {
		return err
	}
	if g == nil {
		return ErrNilAuthorizer
	}
	if fn == nil {
		return ErrNilCallback
	}
	return g.runBaselineSubAudit(ctx, baseline, spec, fn)
}

type Authorizer interface {
	IsHalted() bool
	Profile() PolicyProfileKind
	Policy() GuardrailPolicy
	MatchesBlockedCommands(commandTexts []string) bool

	evaluateAndAudit(ctx context.Context, req rawGateRequest) (issuedPermit, error)
	finalizeAudit(ctx context.Context, permit issuedPermit, runErr error) error
	//xops:syncclosure
	runSubAudit(
		ctx context.Context,
		traceID security.TraceID,
		risk security.RiskLevel,
		decision security.DecisionKind,
		binding security.OperationBinding,
		reason string,
		fn func(context.Context) error,
	) error
	//xops:syncclosure
	runBaselineSubAudit(ctx context.Context, baseline AuthorizedBaseline, spec SubAuditSpec, fn func(context.Context) error) error
	isHalted() bool
}

//xops:syncclosure
//xops:borrowed
func WithAuthorized[C security.Capability](
	ctx context.Context,
	g Authorizer,
	req GateRequest[C],
	run func(ctx context.Context, auth Authorized[C]) error,
) error {
	if err := validateWithAuthorizedInputs(ctx, g, req, run); err != nil {
		return err
	}
	permit, err := g.evaluateAndAudit(ctx, req.raw)
	if err != nil {
		return err
	}
	opCtx, traceErr := trace.WithTrace(ctx, permit.traceID, permit.opID)
	if traceErr != nil {
		permit.revoke()
		return g.finalizeAudit(ctx, permit, traceErr)
	}
	auth := Authorized[C]{
		traceID:  permit.traceID,
		opID:     permit.opID,
		binding:  permit.binding,
		profile:  permit.profile,
		risk:     permit.risk,
		decision: permit.decision,
		owner:    g,
		recorder: permit.recorder,
		valid:    true,
		revoked:  permit.revoked,
	}
	return executeAuthorizedScope(ctx, opCtx, g, permit, auth, run)
}

func validateWithAuthorizedInputs[C security.Capability](
	ctx context.Context,
	g Authorizer,
	req GateRequest[C],
	run func(ctx context.Context, auth Authorized[C]) error,
) error {
	if ctx == nil {
		return ErrNilContext
	}
	if err := trace.CheckNonReentrant(ctx); err != nil {
		return err
	}
	if g == nil {
		return ErrNilAuthorizer
	}
	if run == nil {
		return ErrNilCallback
	}
	capKind := security.CapabilityKindOf[C]()
	if !capKind.IsValid() {
		return domi18n.EF(ErrCapabilityMismatch, domi18n.KeyGateAbstractCapability)
	}
	if !req.IsValid() {
		return ErrInvalidRequest
	}
	if req.raw.capKind != capKind || req.raw.binding.Capability() != capKind {
		return domi18n.EF(
			ErrCapabilityMismatch,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "capability"),
			domi18n.Str("expected", capKind.String()),
			domi18n.Str("actual", req.raw.binding.Capability().String()),
		)
	}
	return nil
}

func executeAuthorizedScope[C security.Capability](
	parentCtx context.Context,
	opCtx context.Context,
	g Authorizer,
	permit issuedPermit,
	auth Authorized[C],
	run func(ctx context.Context, auth Authorized[C]) error,
) error {
	completed := false
	defer func() {
		if completed {
			return
		}
		r := recover()
		permit.revoke()
		var abortErr error
		if r != nil {
			abortErr = newOperationPanicError(r, debug.Stack())
		} else {
			abortErr = ErrOperationAborted
		}
		_ = g.finalizeAudit(parentCtx, permit, abortErr)
		if r != nil {
			panic(r)
		}
	}()
	runErr := run(opCtx, auth)
	completed = true
	permit.revoke()
	return g.finalizeAudit(parentCtx, permit, runErr)
}
