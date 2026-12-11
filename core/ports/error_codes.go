package ports

import (
	"context"
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type errorCodeRule struct {
	target error
	code   string
}

func errorCodeRules() []errorCodeRule {
	return []errorCodeRule{
		{ErrNilContext, "nil_context"},
		{ErrAuditPostWrite, "audit_post_write_error"},
		{ErrAuditHalted, "gate_halted"},
		{ErrApprovalChannelUnavailable, "approval_required"},
		{ErrPermissionDenied, "authorization_denied"},
		{ErrVaultLocked, "vault_locked"},
		{ErrSecretNotFound, "secret_not_found"},
		{ErrRevisionConflict, "revision_conflict"},
		{ErrNotFound, "not_found"},
		{ErrAlreadyExists, "already_exists"},
		{ErrAuthFailed, "auth_failed"},
		{ErrSignerUnavailable, "auth_failed"},
		{ErrHostKeyUnknown, "host_key_unknown"},
		{ErrHostKeyMismatch, "host_key_mismatch"},
		{ErrHostKeyRevoked, "host_key_revoked"},
		{ErrDialFailed, "dial_failed"},
		{ErrMuxUnavailable, "mux_unavailable"},
		{ErrHandleExpired, "handle_revoked"},
		{ErrInteractionUnavailable, "interaction_unavailable"},
		{ErrInteractionCanceled, "interaction_canceled"},
		{ErrRemoteAnchorMismatch, "remote_anchor_mismatch"},
		{ErrRemoteIsDir, "remote_is_dir"},
		{ErrNotRegularFile, "not_regular_file"},
		{ErrSymlinkRejected, "symlink_rejected"},
		{ErrCorruptData, "corrupt_data"},
		{ErrSecretVerifyFailed, "corrupt_data"},
		{ErrLimitExceeded, "limit_exceeded"},
		{ErrUnsupported, "unsupported"},
		{ErrInvalidRevision, "invalid_request"},
		{ErrInvalidTTYSize, "invalid_request"},
		{ErrInvalidArgument, "invalid_request"},
		{context.Canceled, "canceled"},
		{context.DeadlineExceeded, "timeout"},
	}
}

func ClassifyErrorCode(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	for _, r := range errorCodeRules() {
		if errors.Is(err, r.target) {
			return r.code, true
		}
	}
	return "", false
}

func ValidatePrivateKeyFileInfo(info LocalFileInfo, enforceUnixPerm bool) error {
	if !info.IsValid() {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_file_info"))
	}
	if info.IsSymlink() {
		return ErrSymlinkRejected
	}
	if !info.IsRegular() {
		return ErrNotRegularFile
	}
	if enforceUnixPerm && info.Perm()&0o077 != 0 {
		return ErrPermissionDenied
	}
	return nil
}
