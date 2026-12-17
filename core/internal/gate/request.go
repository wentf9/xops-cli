package gate

import (
	"context"
	"slices"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

type CanonicalizeResult struct {
	Binding        security.OperationBinding
	Paths          []string
	RecursivePaths []string
	Risk           algebraic.Option[security.RiskLevel]
	Verdict        algebraic.Option[security.Verdict]
	DecisionFloor  algebraic.Option[security.GuardrailDecision]
}

type CanonicalizeFunc func(ctx context.Context) (CanonicalizeResult, error)

type GateRequestSpec[C security.Capability] struct {
	TraceID         algebraic.Option[security.TraceID]
	OperationID     algebraic.Option[security.OperationID]
	Binding         security.OperationBinding
	Risk            security.RiskLevel
	Verdict         algebraic.Option[security.Verdict]
	DecisionFloor   algebraic.Option[security.GuardrailDecision]
	ScopeSummary    string
	AuditCommand    string
	Paths           []string
	RecursivePaths  []string
	CommandTexts    []string
	Canonicalize    CanonicalizeFunc
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

//xops:opaque
//xops:failclosed
type GateRequest[C security.Capability] struct {
	raw   rawGateRequest
	valid bool
}

type rawGateRequest struct {
	capKind        security.CapabilityKind
	traceID        algebraic.Option[security.TraceID]
	operationID    algebraic.Option[security.OperationID]
	binding        security.OperationBinding
	risk           security.RiskLevel
	verdict        security.Verdict
	decisionFloor  algebraic.Option[security.GuardrailDecision]
	scopeSummary   string
	auditCommand   string
	paths          []string
	recursivePaths []string
	commandTexts   []string
	canonicalize   CanonicalizeFunc
	approver       ports.ApprovalPort
	opStream       *events.OperationStream
	valid          bool
}

func NewGateRequest[C security.Capability](spec GateRequestSpec[C]) (GateRequest[C], error) {
	capKind := security.CapabilityKindOf[C]()
	if !capKind.IsValid() {
		return GateRequest[C]{}, domi18n.EF(ErrCapabilityMismatch, domi18n.KeyGateAbstractCapability)
	}
	if !spec.Binding.IsValid() {
		return GateRequest[C]{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "OperationBinding"))
	}
	if spec.Binding.Capability() != capKind {
		return GateRequest[C]{}, domi18n.EF(
			ErrCapabilityMismatch,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "capability"),
			domi18n.Str("expected", capKind.String()),
			domi18n.Str("actual", spec.Binding.Capability().String()),
		)
	}
	if !spec.Risk.IsValid() {
		return GateRequest[C]{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	traceID, opID, err := resolveGateRequestOptionals(
		spec.TraceID, spec.OperationID, spec.Verdict, spec.DecisionFloor, spec.OperationStream,
	)
	if err != nil {
		return GateRequest[C]{}, err
	}
	var cmdTexts []string
	if len(spec.CommandTexts) > 0 {
		cmdTexts = slices.Clone(spec.CommandTexts)
	}
	return GateRequest[C]{
		raw: rawGateRequest{
			capKind:        capKind,
			traceID:        traceID,
			operationID:    opID,
			binding:        spec.Binding,
			risk:           spec.Risk,
			verdict:        spec.Verdict.OrElse(security.VerdictAllow),
			decisionFloor:  spec.DecisionFloor,
			scopeSummary:   buildScopeSummary(spec.ScopeSummary, spec.Binding),
			auditCommand:   spec.AuditCommand,
			paths:          unionPaths(spec.Binding.CanonicalPaths(), spec.Paths),
			recursivePaths: unionPaths(spec.Binding.RecursivePaths(), spec.RecursivePaths),
			commandTexts:   cmdTexts,
			canonicalize:   spec.Canonicalize,
			approver:       spec.Approver,
			opStream:       spec.OperationStream,
			valid:          true,
		},
		valid: true,
	}, nil
}

func resolveGateRequestOptionals(
	tid algebraic.Option[security.TraceID],
	opID algebraic.Option[security.OperationID],
	verdict algebraic.Option[security.Verdict],
	floor algebraic.Option[security.GuardrailDecision],
	opStream *events.OperationStream,
) (algebraic.Option[security.TraceID], algebraic.Option[security.OperationID], error) {
	noneT, noneO := algebraic.None[security.TraceID](), algebraic.None[security.OperationID]()
	if optInvalid(tid) || optInvalid(opID) || optInvalid(verdict) {
		return noneT, noneO, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "request_option"))
	}
	if fl, ok := floor.Get(); ok && (fl == nil || !fl.IsValid()) {
		return noneT, noneO, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "decision_floor"))
	}
	if opStream == nil {
		return tid, opID, nil
	}
	return alignIDsWithOperationStream(tid, opID, opStream)
}

func (r GateRequest[C]) IsValid() bool {
	capKind := security.CapabilityKindOf[C]()
	return r.valid && r.raw.valid && capKind.IsValid() && r.raw.capKind == capKind &&
		r.raw.binding.IsValid() && r.raw.binding.Capability() == capKind && r.raw.risk.IsValid()
}

func (r GateRequest[C]) IsZero() bool { return !r.IsValid() }

func (r GateRequest[C]) Binding() security.OperationBinding {
	return algebraic.OrZero(r.IsValid(), r.raw.binding)
}

func (r GateRequest[C]) Risk() security.RiskLevel {
	return algebraic.OrZero(r.IsValid(), r.raw.risk)
}

func (r GateRequest[C]) ScopeSummary() string {
	return algebraic.OrZero(r.IsValid(), r.raw.scopeSummary)
}

func (r GateRequest[C]) AuditCommand() string {
	return algebraic.OrZero(r.IsValid(), r.raw.auditCommand)
}

func (r GateRequest[C]) CommandTexts() []string {
	if !r.IsValid() || len(r.raw.commandTexts) == 0 {
		return nil
	}
	return slices.Clone(r.raw.commandTexts)
}

type issuedPermit struct {
	traceID     security.TraceID
	opID        security.OperationID
	binding     security.OperationBinding
	profile     PolicyProfileKind
	risk        security.RiskLevel
	decision    security.DecisionKind
	startedAt   time.Time
	startedMono time.Time
	summary     string
	command     string
	handleSeq   uint64
	revoked     *atomic.Bool
	recorder    *outcomeRecorder
	opStream    *events.OperationStream
	valid       bool
}

func (p issuedPermit) revoke() {
	if p.revoked != nil {
		p.revoked.Store(true)
	}
}
