// Package gate 实现风险审批门控、作用域化能力证明（Authorized[C]）与审计停机状态机。
package gate

import (
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	ErrNilContext              = errors.New("gate: context must not be nil")
	ErrNilAuthorizer           = errors.New("gate: authorizer must not be nil")
	ErrNilCallback             = errors.New("gate: WithAuthorized callback must not be nil")
	ErrInvalidConfig           = domi18n.Sentinel(domi18n.KeyGateInvalidConfig)
	ErrInvalidPolicy           = domi18n.Sentinel(domi18n.KeyGateInvalidPolicy)
	ErrInvalidProfile          = domi18n.Sentinel(domi18n.KeyGateInvalidProfile)
	ErrInvalidRequest          = domi18n.Sentinel(domi18n.KeyGateInvalidRequest)
	ErrInvalidOutcome          = domi18n.Sentinel(domi18n.KeyGateInvalidOutcome)
	ErrCapabilityMismatch      = domi18n.Sentinel(domi18n.KeyGateCapabilityMismatch)
	ErrGateNotInitialized      = domi18n.Sentinel(domi18n.KeyGateNotInitialized)
	ErrGateHalted              = domi18n.Sentinel(domi18n.KeyGateHalted)
	ErrInvalidPermit           = domi18n.Sentinel(domi18n.KeyGateInvalidPermit)
	ErrPermitRevoked           = domi18n.Sentinel(domi18n.KeyGatePermitRevoked)
	ErrAuthorizationDenied     = domi18n.Sentinel(domi18n.KeyGateAuthorizationDenied)
	ErrCanonicalizeProbeFailed = domi18n.Sentinel(domi18n.KeyGateCanonProbeFailed)
	ErrApprovalRequired        = domi18n.Sentinel(domi18n.KeyGateApprovalRequired)
	ErrApprovalRejected        = domi18n.Sentinel(domi18n.KeyGateApprovalRejected)
	ErrApprovalCanceled        = domi18n.Sentinel(domi18n.KeyGateApprovalCanceled)
	ErrApprovalExpired         = domi18n.Sentinel(domi18n.KeyGateApprovalExpired)
	ErrApprovalReplayed        = domi18n.Sentinel(domi18n.KeyGateApprovalReplayed)
	ErrApprovalMismatch        = domi18n.Sentinel(domi18n.KeyGateApprovalMismatch)
	ErrApprovalInvalidated     = domi18n.Sentinel(domi18n.KeyGateApprovalInvalidated)
	ErrPendingLimitExceeded    = domi18n.Sentinel(domi18n.KeyGatePendingLimitExceeded)
	ErrScopeEscalated          = domi18n.Sentinel(domi18n.KeyGateScopeEscalated)
	ErrAuditStageFailed        = domi18n.Sentinel(domi18n.KeyGateAuditStageFailed)
	ErrAuditPreWriteFailed     = domi18n.Sentinel(domi18n.KeyGateAuditPreWriteFailed)
	ErrAuditUnstageFailed      = domi18n.Sentinel(domi18n.KeyGateAuditUnstageFailed)
	ErrReconcilerUnavailable   = domi18n.Sentinel(domi18n.KeyGateReconcilerUnavail)
	ErrOperationPanicked       = domi18n.Sentinel(domi18n.KeyGateOperationPanicked)
	ErrOperationAborted        = domi18n.Sentinel(domi18n.KeyGateOperationAborted)
)

func IsGateError(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := errors.AsType[*OperationPanicError](err); ok {
		return true
	}
	if _, ok := errors.AsType[*ApprovalRequiredError](err); ok {
		return true
	}
	if _, ok := errors.AsType[*ports.AuditPostWriteError](err); ok {
		return true
	}
	for _, target := range [...]error{
		ErrNilContext,
		ErrNilAuthorizer,
		ErrNilCallback,
		ErrInvalidConfig,
		ErrInvalidPolicy,
		ErrInvalidProfile,
		ErrInvalidRequest,
		ErrInvalidOutcome,
		ErrCapabilityMismatch,
		ErrGateNotInitialized,
		ErrGateHalted,
		ErrInvalidPermit,
		ErrPermitRevoked,
		ErrAuthorizationDenied,
		ErrCanonicalizeProbeFailed,
		ErrApprovalRequired,
		ErrApprovalRejected,
		ErrApprovalCanceled,
		ErrApprovalExpired,
		ErrApprovalReplayed,
		ErrApprovalMismatch,
		ErrApprovalInvalidated,
		ErrPendingLimitExceeded,
		ErrScopeEscalated,
		ErrAuditStageFailed,
		ErrAuditPreWriteFailed,
		ErrAuditUnstageFailed,
		ErrReconcilerUnavailable,
		ErrOperationPanicked,
		ErrOperationAborted,
		ports.ErrAuditWriteFailed,
		ports.ErrAuditPostWrite,
		ports.ErrAuditHalted,
		ports.ErrInvalidAuditEntry,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
