package engineutil

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
)

func TestClassifyErrorCode_CoversAllEngineSentinelsAndPortsFallback(t *testing.T) {
	if got := ClassifyErrorCode(nil); got != "ok" {
		t.Fatalf("ClassifyErrorCode(nil) = %q, want ok", got)
	}
	if got := ClassifyErrorCode(errors.New("unmapped")); got != "runtime_error" {
		t.Fatalf("ClassifyErrorCode(unmapped) = %q, want runtime_error", got)
	}
	if got := ClassifyErrorCode(context.Canceled); got != "canceled" {
		t.Fatalf("ClassifyErrorCode(context.Canceled) = %q, want canceled", got)
	}
	if got := ClassifyErrorCode(context.DeadlineExceeded); got != "timeout" {
		t.Fatalf("ClassifyErrorCode(context.DeadlineExceeded) = %q, want timeout", got)
	}
	if got := ClassifyErrorCode(ports.ErrVaultLocked); got != "vault_locked" {
		t.Fatalf("ClassifyErrorCode(ports.ErrVaultLocked) = %q, want vault_locked", got)
	}
	for _, r := range engineErrorCodeRules() {
		if got := ClassifyErrorCode(r.target); got != r.code {
			t.Errorf("ClassifyErrorCode(%v) = %q, want %q", r.target, got, r.code)
		}
	}
}
