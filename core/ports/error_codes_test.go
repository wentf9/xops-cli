package ports_test

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
)

func TestClassifyErrorCode(t *testing.T) {
	cases := []struct {
		err      error
		wantCode string
		wantOK   bool
	}{
		{nil, "", false},
		{ports.ErrClosed, "", false},
		{errors.New("unclassified"), "", false},
		{ports.ErrAuditPostWrite, "audit_post_write_error", true},
		{ports.ErrAuditHalted, "gate_halted", true},
		{ports.ErrApprovalChannelUnavailable, "approval_required", true},
		{ports.ErrPermissionDenied, "authorization_denied", true},
		{ports.ErrVaultLocked, "vault_locked", true},
		{ports.ErrSecretNotFound, "secret_not_found", true},
		{ports.ErrRevisionConflict, "revision_conflict", true},
		{ports.ErrNotFound, "not_found", true},
		{ports.ErrAlreadyExists, "already_exists", true},
		{ports.ErrAuthFailed, "auth_failed", true},
		{ports.ErrHostKeyMismatch, "host_key_mismatch", true},
		{ports.ErrRemoteAnchorMismatch, "remote_anchor_mismatch", true},
		{ports.ErrSymlinkRejected, "symlink_rejected", true},
		{ports.ErrLimitExceeded, "limit_exceeded", true},
		{ports.ErrUnsupported, "unsupported", true},
		{ports.ErrInvalidArgument, "invalid_request", true},
		{context.Canceled, "canceled", true},
		{context.DeadlineExceeded, "timeout", true},
	}
	for _, tc := range cases {
		code, ok := ports.ClassifyErrorCode(tc.err)
		if ok != tc.wantOK || code != tc.wantCode {
			t.Errorf("ClassifyErrorCode(%v) = (%q, %v), want (%q, %v)", tc.err, code, ok, tc.wantCode, tc.wantOK)
		}
	}
}
