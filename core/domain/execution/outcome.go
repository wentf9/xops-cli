package execution

import (
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/security"
)

//xops:opaque
//xops:failclosed
type StartPhase uint8

const (
	StartPhaseUnknown StartPhase = iota
	StartPhaseValidate
	StartPhaseAuthorize
	StartPhaseDial
	StartPhaseSessionOpen
	StartPhaseRequestRejected
)

func ParseStartPhase(raw string) (StartPhase, error) {
	if !hasForbiddenStrictText(raw) {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "validate":
			return StartPhaseValidate, nil
		case "authorize":
			return StartPhaseAuthorize, nil
		case "dial":
			return StartPhaseDial, nil
		case "session_open":
			return StartPhaseSessionOpen, nil
		case "request_rejected":
			return StartPhaseRequestRejected, nil
		}
	}
	return StartPhaseUnknown, fmt.Errorf("%w: invalid start_phase: %s", ErrInvalidPhase, raw)
}

func (p StartPhase) IsValid() bool { return p >= StartPhaseValidate && p <= StartPhaseRequestRejected }
func (p StartPhase) IsZero() bool  { return p == StartPhaseUnknown }
func (p StartPhase) String() string {
	return enumName(uint8(p), "unknown", "unknown", "validate", "authorize", "dial", "session_open", "request_rejected")
}
func (p StartPhase) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, p.IsValid(), p.String(), ErrInvalidPhase, uint8(p))
}
func (p StartPhase) MarshalText() ([]byte, error) { return p.AppendText(nil) }
func (p *StartPhase) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(p, StartPhaseUnknown, text, ParseStartPhase)
}

//xops:opaque
//xops:failclosed
type ExecPhase uint8

const (
	ExecPhaseUnknown ExecPhase = iota
	ExecPhaseRequestSent
	ExecPhaseRunning
	ExecPhaseWaitingExit
	ExecPhaseTransportLost
	ExecPhaseTimedOut
	ExecPhaseCanceled
)

func ParseExecPhase(raw string) (ExecPhase, error) {
	if !hasForbiddenStrictText(raw) {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "request_sent":
			return ExecPhaseRequestSent, nil
		case "running":
			return ExecPhaseRunning, nil
		case "waiting_exit":
			return ExecPhaseWaitingExit, nil
		case "transport_lost":
			return ExecPhaseTransportLost, nil
		case "timed_out":
			return ExecPhaseTimedOut, nil
		case "canceled":
			return ExecPhaseCanceled, nil
		}
	}
	return ExecPhaseUnknown, fmt.Errorf("%w: invalid exec_phase: %s", ErrInvalidPhase, raw)
}

func (p ExecPhase) IsValid() bool { return p >= ExecPhaseRequestSent && p <= ExecPhaseCanceled }
func (p ExecPhase) IsZero() bool  { return p == ExecPhaseUnknown }
func (p ExecPhase) String() string {
	return enumName(uint8(p), "unknown", "unknown", "request_sent", "running", "waiting_exit", "transport_lost", "timed_out", "canceled")
}
func (p ExecPhase) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, p.IsValid(), p.String(), ErrInvalidPhase, uint8(p))
}
func (p ExecPhase) MarshalText() ([]byte, error) { return p.AppendText(nil) }
func (p *ExecPhase) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(p, ExecPhaseUnknown, text, ParseExecPhase)
}

//xops:opaque
//xops:failclosed
type OutcomeKind uint8

const (
	OutcomeKindInvalid OutcomeKind = iota
	OutcomeKindNotStarted
	OutcomeKindCompleted
	OutcomeKindUnknown
)

func ParseOutcomeKind(raw string) (OutcomeKind, error) {
	if !hasForbiddenStrictText(raw) {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "not_started":
			return OutcomeKindNotStarted, nil
		case "completed":
			return OutcomeKindCompleted, nil
		case "unknown":
			return OutcomeKindUnknown, nil
		}
	}
	return OutcomeKindInvalid, fmt.Errorf("%w: invalid outcome.kind: %s", ErrInvalidExecutionOutcome, raw)
}

func (k OutcomeKind) IsValid() bool { return k >= OutcomeKindNotStarted && k <= OutcomeKindUnknown }
func (k OutcomeKind) IsZero() bool  { return k == OutcomeKindInvalid }
func (k OutcomeKind) String() string {
	return enumName(uint8(k), "invalid", "invalid", "not_started", "completed", "unknown")
}
func (k OutcomeKind) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, k.IsValid(), k.String(), ErrInvalidExecutionOutcome, uint8(k))
}
func (k OutcomeKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *OutcomeKind) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(k, OutcomeKindInvalid, text, ParseOutcomeKind)
}

//xops:failclosed
type ExecutionOutcome interface {
	sealedExecutionOutcome()
	Kind() OutcomeKind
	CanRetry() bool
	IsValid() bool
}

//xops:opaque
//xops:failclosed
type OutcomeNotStarted struct {
	phase  StartPhase
	code   string
	reason string
	valid  bool
}

func NewOutcomeNotStarted(phase StartPhase, code, reason string) (*OutcomeNotStarted, error) {
	if !phase.IsValid() {
		return nil, fmt.Errorf("%w: %w", ErrInvalidExecutionOutcome, ErrInvalidPhase)
	}
	if code != "" && !isValidASCIICode(code, maxCodeLen) {
		return nil, fmt.Errorf("%w: invalid code: %s", ErrInvalidExecutionOutcome, code)
	}
	return &OutcomeNotStarted{
		phase: phase, code: code, reason: security.SanitizePromptText(reason), valid: true,
	}, nil
}

func (*OutcomeNotStarted) sealedExecutionOutcome() {}
func (o *OutcomeNotStarted) IsValid() bool         { return o != nil && o.valid && o.phase.IsValid() }
func (o *OutcomeNotStarted) Kind() OutcomeKind {
	if !o.IsValid() {
		return OutcomeKindInvalid
	}
	return OutcomeKindNotStarted
}

func (o *OutcomeNotStarted) CanRetry() bool { return o.IsValid() }
func (o *OutcomeNotStarted) Phase() StartPhase {
	if !o.IsValid() {
		return StartPhaseUnknown
	}
	return o.phase
}
func (o *OutcomeNotStarted) Code() string {
	if !o.IsValid() {
		return ""
	}
	return o.code
}
func (o *OutcomeNotStarted) Reason() string {
	if !o.IsValid() {
		return ""
	}
	return o.reason
}

//xops:opaque
//xops:failclosed
type OutcomeCompleted struct {
	status    ExitStatus
	truncated bool
	valid     bool
}

func NewOutcomeCompleted(status ExitStatus, truncated bool) (*OutcomeCompleted, error) {
	cloned, err := cloneExitStatus(status)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidExecutionOutcome, err)
	}
	return &OutcomeCompleted{status: cloned, truncated: truncated, valid: true}, nil
}

func (*OutcomeCompleted) sealedExecutionOutcome() {}
func (o *OutcomeCompleted) IsValid() bool {
	return o != nil && o.valid && o.status != nil && o.status.IsValid()
}
func (o *OutcomeCompleted) Kind() OutcomeKind {
	if !o.IsValid() {
		return OutcomeKindInvalid
	}
	return OutcomeKindCompleted
}

func (*OutcomeCompleted) CanRetry() bool { return false }

func (o *OutcomeCompleted) Status() ExitStatus {
	if !o.IsValid() {
		return nil
	}
	return copyValidExitStatus(o.status)
}

func (o *OutcomeCompleted) Truncated() bool { return o.IsValid() && o.truncated }

func (o *OutcomeCompleted) Succeeded() bool { return o.IsValid() && o.status.IsSuccess() }

//xops:opaque
//xops:failclosed
type OutcomeUnknown struct {
	phase  ExecPhase
	code   string
	reason string
	valid  bool
}

func NewOutcomeUnknown(phase ExecPhase, code, reason string) (*OutcomeUnknown, error) {
	if !phase.IsValid() {
		return nil, fmt.Errorf("%w: %w", ErrInvalidExecutionOutcome, ErrInvalidPhase)
	}
	if code != "" && !isValidASCIICode(code, maxCodeLen) {
		return nil, fmt.Errorf("%w: invalid code: %s", ErrInvalidExecutionOutcome, code)
	}
	return &OutcomeUnknown{
		phase: phase, code: code, reason: security.SanitizePromptText(reason), valid: true,
	}, nil
}

func (*OutcomeUnknown) sealedExecutionOutcome() {}
func (o *OutcomeUnknown) IsValid() bool         { return o != nil && o.valid && o.phase.IsValid() }
func (o *OutcomeUnknown) Kind() OutcomeKind {
	if !o.IsValid() {
		return OutcomeKindInvalid
	}
	return OutcomeKindUnknown
}

func (*OutcomeUnknown) CanRetry() bool { return false }
func (o *OutcomeUnknown) Phase() ExecPhase {
	if !o.IsValid() {
		return ExecPhaseUnknown
	}
	return o.phase
}
func (o *OutcomeUnknown) Code() string {
	if !o.IsValid() {
		return ""
	}
	return o.code
}
func (o *OutcomeUnknown) Reason() string {
	if !o.IsValid() {
		return ""
	}
	return o.reason
}

func CanRetryOutcome(o ExecutionOutcome) bool {
	if o == nil {
		return false
	}
	switch v := o.(type) {
	case *OutcomeNotStarted:
		return v.IsValid()
	case *OutcomeCompleted:
		return false
	case *OutcomeUnknown:
		return false
	default:
		return false
	}
}

func EqualOutcome(a, b ExecutionOutcome) bool {
	if a == nil || b == nil || !a.IsValid() || !b.IsValid() {
		return false
	}
	switch va := a.(type) {
	case *OutcomeNotStarted:
		vb, ok := b.(*OutcomeNotStarted)
		return ok && vb.IsValid() && va.phase == vb.phase && va.code == vb.code && va.reason == vb.reason
	case *OutcomeCompleted:
		vb, ok := b.(*OutcomeCompleted)
		return ok && vb.IsValid() && va.truncated == vb.truncated && EqualExitStatus(va.status, vb.status)
	case *OutcomeUnknown:
		vb, ok := b.(*OutcomeUnknown)
		return ok && vb.IsValid() && va.phase == vb.phase && va.code == vb.code && va.reason == vb.reason
	default:
		return false
	}
}
