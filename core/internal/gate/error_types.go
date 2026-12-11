package gate

import (
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
)

type OutcomeCarrier interface {
	error
	ExecutionOutcome() execution.ExecutionOutcome
}

//xops:opaque
//xops:failclosed
type OutcomeError struct {
	outcome execution.ExecutionOutcome
	cause   error
	valid   bool
}

func WrapOutcomeError(outcome execution.ExecutionOutcome, cause error) (*OutcomeError, error) {
	if outcome == nil || !outcome.IsValid() {
		return nil, ErrInvalidOutcome
	}
	return &OutcomeError{outcome: outcome, cause: cause, valid: true}, nil
}

func (e *OutcomeError) IsValid() bool {
	return e != nil && e.valid && e.outcome != nil && e.outcome.IsValid()
}
func (e *OutcomeError) ExecutionOutcome() execution.ExecutionOutcome {
	if !e.IsValid() {
		return nil
	}
	return e.outcome
}
func (e *OutcomeError) Unwrap() error {
	if !e.IsValid() {
		return nil
	}
	return e.cause
}

func (e *OutcomeError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyGateInvalidOutcome)}
	}
	return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyGateExecutionOutcome, domi18n.Str("outcome", e.outcome.Kind().String())), Cause: e.cause}
}
func (e *OutcomeError) Error() string { return domi18n.CanonicalError(e) }

//xops:opaque
//xops:failclosed
type OperationPanicError struct {
	value any
	stack []byte
	valid bool
}

func newOperationPanicError(val any, stack []byte) *OperationPanicError {
	cp := make([]byte, len(stack))
	copy(cp, stack)
	return &OperationPanicError{value: val, stack: cp, valid: true}
}

func (e *OperationPanicError) IsValid() bool { return e != nil && e.valid }
func (e *OperationPanicError) Unwrap() error {
	if !e.IsValid() {
		return nil
	}
	return ErrOperationPanicked
}

func (e *OperationPanicError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyGateOperationPanicked)}
	}
	return domi18n.ErrorNode{Sentinel: ErrOperationPanicked, Message: domi18n.NewMessage(domi18n.KeyGateOpPanickedDetail, domi18n.BoundStr("panic", fmt.Sprint(e.value)))}
}
func (e *OperationPanicError) Error() string { return domi18n.CanonicalError(e) }

//xops:opaque
//xops:failclosed
type ApprovalRequiredError struct {
	risk       security.RiskLevel
	capability security.CapabilityKind
	reason     string
	cause      error
	valid      bool
}

func newApprovalRequiredError(
	risk security.RiskLevel,
	capability security.CapabilityKind,
	reason string,
	cause error,
) *ApprovalRequiredError {
	return &ApprovalRequiredError{
		risk:       risk,
		capability: capability,
		reason:     sanitizeReason(reason, "approval required"),
		cause:      cause,
		valid:      risk.IsValid() && capability.IsValid(),
	}
}

func (e *ApprovalRequiredError) IsValid() bool {
	return e != nil && e.valid && e.risk.IsValid() && e.capability.IsValid()
}
func (e *ApprovalRequiredError) IsZero() bool { return !e.IsValid() }
func (e *ApprovalRequiredError) Risk() security.RiskLevel {
	if !e.IsValid() {
		return security.RiskUnknown
	}
	return e.risk
}
func (e *ApprovalRequiredError) Capability() security.CapabilityKind {
	if !e.IsValid() {
		return security.CapabilityInvalid
	}
	return e.capability
}
func (e *ApprovalRequiredError) Reason() string {
	if !e.IsValid() {
		return ""
	}
	return e.reason
}
func (e *ApprovalRequiredError) Unwrap() []error {
	if e != nil && e.cause != nil {
		return []error{ErrApprovalRequired, e.cause}
	}
	return []error{ErrApprovalRequired}
}

func (e *ApprovalRequiredError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		var cause error
		if e != nil {
			cause = e.cause
		}
		return domi18n.ErrorNode{Sentinel: ErrApprovalRequired, Cause: cause}
	}
	return domi18n.ErrorNode{
		Sentinel: ErrApprovalRequired,
		Message: domi18n.NewMessage(
			domi18n.KeyGateApprovalRequiredDetail,
			domi18n.Str("risk", e.risk.String()),
			domi18n.Str("capability", e.capability.String()),
			reasonParam("reason", e.reason, domi18n.KeyGateReasonApprovalRequired),
		),
		Cause: e.cause,
	}
}
func (e *ApprovalRequiredError) Error() string { return domi18n.CanonicalError(e) }
