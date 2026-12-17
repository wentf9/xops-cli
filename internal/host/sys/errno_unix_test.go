//go:build unix

package sys_test

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/wentf9/xops-cli/internal/host/sys"
)

func TestOSErrnoPredicates_Unix(t *testing.T) {
	if errors.Is(syscall.EROFS, fs.ErrPermission) {
		t.Fatal("expected stdlib fs.ErrPermission not to match syscall.EROFS")
	}
	if !errors.Is(sys.ReadOnlyFSErr(), syscall.EROFS) {
		t.Fatalf("ReadOnlyFSErr() = %v, want syscall.EROFS", sys.ReadOnlyFSErr())
	}
	if !errors.Is(sys.ConnResetErr(), syscall.ECONNRESET) {
		t.Fatalf("ConnResetErr() = %v, want syscall.ECONNRESET", sys.ConnResetErr())
	}

	roCases := []error{
		syscall.EROFS,
		fmt.Errorf("wrapped: %w", syscall.EROFS),
		&os.PathError{Op: "open", Path: "vault.meta.json.lock", Err: syscall.EROFS},
	}
	for _, err := range roCases {
		if !sys.IsReadOnlyFSErr(err) {
			t.Fatalf("IsReadOnlyFSErr(%v) = false, want true", err)
		}
	}
	for _, err := range []error{syscall.EACCES, syscall.ENOENT, syscall.EIO} {
		if sys.IsReadOnlyFSErr(err) {
			t.Fatalf("IsReadOnlyFSErr(%v) = true, want false", err)
		}
	}

	resetCases := []error{
		syscall.ECONNRESET,
		fmt.Errorf("wrapped: %w", syscall.ECONNRESET),
		&net.OpError{Op: "dial", Net: "unix", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNRESET}},
	}
	for _, err := range resetCases {
		if !sys.IsConnResetErr(err) {
			t.Fatalf("IsConnResetErr(%v) = false, want true", err)
		}
	}
	for _, err := range []error{syscall.ECONNREFUSED, syscall.ETIMEDOUT, syscall.EPIPE} {
		if sys.IsConnResetErr(err) {
			t.Fatalf("IsConnResetErr(%v) = true, want false", err)
		}
	}
}
