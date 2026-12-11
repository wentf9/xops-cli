package engineutil

import (
	"errors"

	"github.com/wentf9/xops-cli/core/ports"
)

type engineErrorCodeRule struct {
	target error
	code   string
}

func engineErrorCodeRules() []engineErrorCodeRule {
	return []engineErrorCodeRule{
		{ErrNilContext, "nil_context"},
		{ErrInvalidConfig, "invalid_config"},
		{ErrEngineNotInitialized, "engine_not_initialized"},
		{ErrEngineClosed, "engine_closed"},
		{ErrEngineHalted, "engine_halted"},
		{ErrAuditPostWrite, "audit_post_write_error"},
		{ErrInvalidProfile, "invalid_profile"},
		{ErrInvalidRequestTTY, "invalid_request_tty"},
		{ErrReconcilerUnavailable, "reconciler_unavailable"},
		{ErrMCPServerNotInitialized, "mcp_server_not_initialized"},
		{ErrProjectionNotInitialized, "projection_not_initialized"},
		{ErrApprovalRequired, "approval_required"},
		{ErrApprovalCanceled, "approval_canceled"},
		{ErrApprovalExpired, "approval_expired"},
		{ErrApprovalRejected, "approval_rejected"},
		{ErrAuthorizationDenied, "authorization_denied"},
		{ErrScopeEscalated, "scope_escalated"},
		{ErrNotFound, "not_found"},
		{ErrAlreadyExists, "already_exists"},
		{ErrRevisionConflict, "revision_conflict"},
		{ErrStillReferenced, "still_referenced"},
		{ErrImportConflict, "import_conflict"},
		{ErrUncertainDurability, "uncertain_durability"},
		{ErrOutcomeUnknown, "outcome_unknown"},
		{ErrVaultUnavailable, "vault_unavailable"},
		{ErrVaultLocked, "vault_locked"},
		{ErrSecretNotFound, "secret_not_found"},
		{ErrAuthFailed, "auth_failed"},
		{ErrHostKeyUnknown, "host_key_unknown"},
		{ErrHostKeyMismatch, "host_key_mismatch"},
		{ErrHostKeyRevoked, "host_key_revoked"},
		{ErrDialFailed, "dial_failed"},
		{ErrControlMasterDisabled, "control_master_disabled"},
		{ErrMuxUnavailable, "mux_unavailable"},
		{ErrHandleNotFound, "handle_not_found"},
		{ErrHandleRevoked, "handle_revoked"},
		{ErrInteractionUnavailable, "interaction_unavailable"},
		{ErrInteractionCanceled, "interaction_canceled"},
		{ErrRemoteAnchorMismatch, "remote_anchor_mismatch"},
		{ErrRemoteIsDir, "remote_is_dir"},
		{ErrNotRegularFile, "not_regular_file"},
		{ErrPatchConflict, "patch_conflict"},
		{ErrDigestMismatch, "digest_mismatch"},
		{ErrSymlinkRejected, "symlink_rejected"},
		{ErrCorruptData, "corrupt_data"},
		{ErrLimitExceeded, "limit_exceeded"},
		{ErrUnsupported, "unsupported"},
		{ErrEscapeDisconnected, "escape_disconnected"},
		{ErrNoTargets, "no_targets"},
		{ErrAmbiguousTarget, "ambiguous_target"},
		{ErrInvalidRequest, "invalid_request"},
	}
}

func ClassifyErrorCode(err error) string {
	if err == nil {
		return "ok"
	}
	for _, r := range engineErrorCodeRules() {
		if errors.Is(err, r.target) {
			return r.code
		}
	}
	if code, ok := ports.ClassifyErrorCode(err); ok {
		return code
	}
	return "runtime_error"
}
