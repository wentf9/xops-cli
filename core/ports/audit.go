package ports

import (
	"cmp"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
)

// ProcessInstanceID 唯一标识单个运行期 Engine，映射 ~/.xops/run/<ProcessInstanceID>.lock。
//
//xops:opaque
//xops:failclosed
type ProcessInstanceID struct{ value string }

func NewProcessInstanceIDFrom(entropy io.Reader) (ProcessInstanceID, error) {
	val, err := readRandomProcessID(entropy)
	if err != nil {
		return ProcessInstanceID{}, err
	}
	return ProcessInstanceID{value: val}, nil
}

func ParseProcessInstanceID(raw string) (ProcessInstanceID, error) {
	if err := validateProcessInstanceID(raw); err != nil {
		return ProcessInstanceID{}, err
	}
	return ProcessInstanceID{value: raw}, nil
}
func (id ProcessInstanceID) IsValid() bool  { return id.value != "" }
func (id ProcessInstanceID) IsZero() bool   { return id.value == "" }
func (id ProcessInstanceID) String() string { return id.value }
func (id ProcessInstanceID) Equal(o ProcessInstanceID) bool {
	return id.IsValid() && o.IsValid() && id.value == o.value
}
func (id ProcessInstanceID) Compare(o ProcessInstanceID) int { return cmp.Compare(id.value, o.value) }
func (id ProcessInstanceID) LockFileName() (pathalg.LocalRootedDest, error) {
	if !id.IsValid() {
		return algebraic.Zero[pathalg.LocalRootedDest](), ErrInvalidProcessInstanceID
	}
	return pathalg.ParseLocalRootedDest(id.value + ".lock")
}
func (id ProcessInstanceID) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, id.IsValid(), id.value, ErrInvalidProcessInstanceID)
}
func (id ProcessInstanceID) MarshalText() ([]byte, error) { return id.AppendText(nil) }
func (id *ProcessInstanceID) UnmarshalText(t []byte) error {
	return unmarshalTextWithReset(id, ProcessInstanceID{}, t, ErrNilReceiver, ParseProcessInstanceID)
}

//xops:opaque
//xops:failclosed
type AuditPhase uint8

const (
	AuditPhaseInvalid AuditPhase = iota
	AuditPhaseDenied
	AuditPhaseAuthorized
	AuditPhaseFinalized
)

//xops:opaque
//xops:failclosed
type AuditOutcome uint8

const (
	AuditOutcomeInvalid AuditOutcome = iota
	AuditOutcomePending
	AuditOutcomeDenied
	AuditOutcomeSucceeded
	AuditOutcomeFailed
	AuditOutcomeCanceled
	AuditOutcomeEscalated
	AuditOutcomeAbortedByCrash
	AuditOutcomeUnknown
)

type AuditEntrySpec struct {
	ProcessID         ProcessInstanceID
	TraceID           security.TraceID
	OperationID       security.OperationID
	Phase             AuditPhase
	Outcome           AuditOutcome
	Risk              security.RiskLevel
	Decision          security.DecisionKind
	Binding           security.OperationBinding
	Timestamp         time.Time
	Duration          algebraic.Option[algebraic.Duration]
	ErrorCode, Reason string
	Summary, Command  string
}

//xops:opaque
//xops:failclosed
type AuditEntry struct {
	s     AuditEntrySpec
	valid bool
}

func NewAuditEntry(spec AuditEntrySpec) (AuditEntry, error) {
	ts, reason, summary, command, err := validateAuditEntryInput(isValidAuditEntrySpec(spec), spec.Timestamp, spec.Reason, spec.Summary, spec.Command)
	spec.Timestamp, spec.Reason, spec.Summary, spec.Command = ts, reason, summary, command
	if err != nil {
		return AuditEntry{}, err
	}
	return AuditEntry{s: spec, valid: true}, nil
}
func isValidAuditEntrySpec(s AuditEntrySpec) bool {
	return isValidAuditEntryFields(s.ProcessID.IsValid(), s.TraceID, s.OperationID, s.Risk, s.Binding, s.Timestamp, s.Phase, s.Outcome, s.Decision, s.Duration, s.ErrorCode)
}
func (e AuditEntry) IsValid() bool                     { return e.valid && isValidAuditEntrySpec(e.s) }
func (e AuditEntry) IsZero() bool                      { return !e.IsValid() }
func (e AuditEntry) ProcessID() ProcessInstanceID      { return e.s.ProcessID }
func (e AuditEntry) TraceID() security.TraceID         { return e.s.TraceID }
func (e AuditEntry) OperationID() security.OperationID { return e.s.OperationID }
func (e AuditEntry) Phase() AuditPhase                 { return algebraic.OrZero(e.IsValid(), e.s.Phase) }
func (e AuditEntry) Outcome() AuditOutcome             { return algebraic.OrZero(e.IsValid(), e.s.Outcome) }
func (e AuditEntry) Risk() security.RiskLevel          { return algebraic.OrZero(e.IsValid(), e.s.Risk) }
func (e AuditEntry) Decision() security.DecisionKind {
	return algebraic.OrZero(e.IsValid(), e.s.Decision)
}
func (e AuditEntry) Binding() security.OperationBinding             { return e.s.Binding }
func (e AuditEntry) Timestamp() time.Time                           { return e.s.Timestamp }
func (e AuditEntry) Duration() algebraic.Option[algebraic.Duration] { return e.s.Duration }
func (e AuditEntry) ErrorCode() string                              { return e.s.ErrorCode }
func (e AuditEntry) Reason() string                                 { return e.s.Reason }
func (e AuditEntry) Summary() string                                { return e.s.Summary }
func (e AuditEntry) Command() string                                { return e.s.Command }
func (e AuditEntry) CanonicalJSON() ([]byte, error) {
	if !e.IsValid() {
		return nil, ErrInvalidAuditEntry
	}
	return jsonv2.Marshal(e, jsonv2.Deterministic(true))
}
func (e AuditEntry) Equal(o AuditEntry) bool {
	return e.IsValid() && o.IsValid() && e.s.ProcessID.Equal(o.s.ProcessID) && e.s.TraceID.Equal(o.s.TraceID) &&
		e.s.OperationID.Equal(o.s.OperationID) && e.s.Phase == o.s.Phase && e.s.Outcome == o.s.Outcome &&
		e.s.Risk == o.s.Risk && e.s.Decision == o.s.Decision && e.s.Binding.Equal(o.s.Binding) && e.s.Timestamp.Equal(o.s.Timestamp) && optEqualFunc(
		e.s.Duration,
		o.s.Duration,
		algebraic.Duration.Equal,
	) && e.s.ErrorCode == o.s.ErrorCode && e.s.Reason == o.s.Reason && e.s.Summary == o.s.Summary && e.s.Command == o.s.Command
}

//xops:opaque
//xops:failclosed
type AuditPostWriteError struct {
	operationID security.OperationID
	cause       error
	valid       bool
}

func NewAuditPostWriteError(opID security.OperationID, cause error) (*AuditPostWriteError, error) {
	if !opID.IsValid() {
		return nil, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "operation_id"))
	}
	return &AuditPostWriteError{operationID: opID, cause: cmp.Or(cause, ErrAuditPostWrite), valid: true}, nil
}
func (e *AuditPostWriteError) IsValid() bool {
	return e != nil && e.valid && e.operationID.IsValid() && e.cause != nil
}
func (e *AuditPostWriteError) OperationID() security.OperationID {
	if !e.IsValid() {
		return algebraic.Zero[security.OperationID]()
	}
	return e.operationID
}

// 返回结构化错误视图供边界本地化，并在 cause==ErrAuditPostWrite 时折叠重复哨兵。
func (e *AuditPostWriteError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyPortsAuditPostWrite)}
	}
	return domi18n.ErrorNode{
		Sentinel:            ErrAuditPostWrite,
		Message:             domi18n.NewMessage(domi18n.KeyPortsAuditPostWriteOp, domi18n.BoundStr("op", e.operationID.String())),
		Cause:               e.cause,
		SuppressedSentinels: []error{ErrAuditPostWrite},
	}
}
func (e *AuditPostWriteError) Error() string { return domi18n.CanonicalError(e) }
func (e *AuditPostWriteError) Unwrap() error {
	if !e.IsValid() {
		return nil
	}
	return e.cause
}
func (e *AuditPostWriteError) Is(t error) bool { return e.IsValid() && t == ErrAuditPostWrite }

type CrashReconcileReportSpec struct {
	ScannedLocks, LiveLocksSkipped, DeadLocksClaimed int
	AbortedOperations                                []security.OperationID
}

//xops:opaque
//xops:failclosed
type CrashReconcileReport struct {
	s     CrashReconcileReportSpec
	valid bool
}

func NewCrashReconcileReport(spec CrashReconcileReportSpec) (CrashReconcileReport, error) {
	ops, err := normalizeCrashReconcileOps(spec.ScannedLocks, spec.LiveLocksSkipped, spec.DeadLocksClaimed, spec.AbortedOperations)
	if err != nil {
		return CrashReconcileReport{}, err
	}
	spec.AbortedOperations = ops
	return CrashReconcileReport{s: spec, valid: true}, nil
}
func (r CrashReconcileReport) IsValid() bool { return r.valid && r.s.ScannedLocks >= 0 }
func (r CrashReconcileReport) IsZero() bool  { return !r.IsValid() }
func (r CrashReconcileReport) ScannedLocks() int {
	return algebraic.OrZero(r.IsValid(), r.s.ScannedLocks)
}
func (r CrashReconcileReport) LiveLocksSkipped() int {
	return algebraic.OrZero(r.IsValid(), r.s.LiveLocksSkipped)
}
func (r CrashReconcileReport) DeadLocksClaimed() int {
	return algebraic.OrZero(r.IsValid(), r.s.DeadLocksClaimed)
}
func (r CrashReconcileReport) AbortedOperations() []security.OperationID {
	return slices.Clone(r.s.AbortedOperations)
}
func (r CrashReconcileReport) Equal(o CrashReconcileReport) bool {
	return r.IsValid() && o.IsValid() && r.s.ScannedLocks == o.s.ScannedLocks && r.s.LiveLocksSkipped == o.s.LiveLocksSkipped && r.s.DeadLocksClaimed == o.s.DeadLocksClaimed && slices.EqualFunc(
		r.s.AbortedOperations,
		o.s.AbortedOperations,
		security.OperationID.Equal,
	)
}

type AuditSink interface {
	ProcessInstanceID() ProcessInstanceID
	StageOperation(ctx context.Context, opID security.OperationID) error
	UnstageOperation(ctx context.Context, opID security.OperationID) error
	Record(ctx context.Context, entry AuditEntry) error
	Close() error
}

type AuditReconciler interface {
	ReconcileCrashedAudits(ctx context.Context, now time.Time) (CrashReconcileReport, error)
}
