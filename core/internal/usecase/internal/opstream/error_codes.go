package opstream

import (
	"errors"

	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

func ClassifyErrorCode(err error, fallback string) string {
	if err == nil {
		return ""
	}
	for _, r := range [...]struct {
		target error
		code   string
	}{
		{ports.ErrAuditPostWrite, "audit_post_write_failed"},
		{gate.ErrGateHalted, "gate_halted"},
		{gate.ErrScopeEscalated, "scope_escalated"},
		{gate.ErrOperationPanicked, CodeOperationPanicked},
		{gate.ErrApprovalRequired, "approval_required"},
		{gate.ErrApprovalCanceled, "approval_canceled"},
		{gate.ErrApprovalExpired, "approval_expired"},
		{gate.ErrApprovalRejected, "approval_rejected"},
		{gate.ErrAuthorizationDenied, "authorization_denied"},
	} {
		if errors.Is(err, r.target) {
			return r.code
		}
	}
	if code, ok := ports.ClassifyErrorCode(err); ok {
		return code
	}
	return fallback
}
