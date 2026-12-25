package audit

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubAuditLockedFile struct {
	*bytes.Reader
}

func (stubAuditLockedFile) Write(p []byte) (int, error) { return len(p), nil }
func (stubAuditLockedFile) Truncate(int64) error        { return nil }
func (stubAuditLockedFile) Sync() error                 { return nil }
func (stubAuditLockedFile) Stat() (ports.LocalFileInfo, error) {
	var zero ports.LocalFileInfo
	return zero, nil
}

func TestReadLockPendingOps_MaxInt64NoOverflow(t *testing.T) {
	opID, err := security.ParseOperationID("op-limit-test-1")
	if err != nil {
		t.Fatalf("ParseOperationID: %v", err)
	}
	raw := []byte("+" + opID.String() + "\n")

	rec := &FileReconciler{maxLockBytes: math.MaxInt64, valid: true}
	ops, err := rec.readLockPendingOps(stubAuditLockedFile{bytes.NewReader(raw)})
	if err != nil {
		t.Fatalf("readLockPendingOps(MaxInt64): %v", err)
	}
	if len(ops) != 1 || !ops[0].Equal(opID) {
		t.Fatalf("readLockPendingOps(MaxInt64) = %v, want [%s]", ops, opID.String())
	}

	recExact := &FileReconciler{maxLockBytes: int64(len(raw)), valid: true}
	opsExact, err := recExact.readLockPendingOps(stubAuditLockedFile{bytes.NewReader(raw)})
	if err != nil || len(opsExact) != 1 || !opsExact[0].Equal(opID) {
		t.Fatalf("readLockPendingOps(exact) = (%v, %v), want [%s]", opsExact, err, opID.String())
	}

	recSmall := &FileReconciler{maxLockBytes: int64(len(raw) - 1), valid: true}
	if _, err := recSmall.readLockPendingOps(stubAuditLockedFile{bytes.NewReader(raw)}); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("readLockPendingOps(exact-1): err = %v, want ErrLimitExceeded", err)
	}
}
