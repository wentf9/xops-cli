//go:build windows

package sys_test

import (
	"errors"
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/wentf9/xops-cli/internal/host/sys"
	"golang.org/x/sys/windows"
)

func TestOSErrnoPredicates_Windows(t *testing.T) {
	if !errors.Is(sys.ReadOnlyFSErr(), windows.ERROR_WRITE_PROTECT) {
		t.Fatalf("ReadOnlyFSErr() = %v, want windows.ERROR_WRITE_PROTECT", sys.ReadOnlyFSErr())
	}
	if !errors.Is(sys.ConnResetErr(), windows.WSAECONNRESET) {
		t.Fatalf("ConnResetErr() = %v, want windows.WSAECONNRESET", sys.ConnResetErr())
	}

	roCases := []error{
		windows.ERROR_WRITE_PROTECT,
		fmt.Errorf("wrapped: %w", windows.ERROR_WRITE_PROTECT),
		&os.PathError{Op: "open", Path: "vault.meta.json.lock", Err: windows.ERROR_WRITE_PROTECT},
	}
	for _, err := range roCases {
		if !sys.IsReadOnlyFSErr(err) {
			t.Fatalf("IsReadOnlyFSErr(%v) = false, want true", err)
		}
	}
	for _, err := range []error{windows.ERROR_ACCESS_DENIED, windows.ERROR_FILE_NOT_FOUND} {
		if sys.IsReadOnlyFSErr(err) {
			t.Fatalf("IsReadOnlyFSErr(%v) = true, want false", err)
		}
	}

	resetCases := []error{
		windows.WSAECONNRESET,
		fmt.Errorf("wrapped: %w", windows.WSAECONNRESET),
		&net.OpError{Op: "dial", Net: "unix", Err: &os.SyscallError{Syscall: "connect", Err: windows.WSAECONNRESET}},
	}
	for _, err := range resetCases {
		if !sys.IsConnResetErr(err) {
			t.Fatalf("IsConnResetErr(%v) = false, want true", err)
		}
	}
	for _, err := range []error{windows.WSAECONNREFUSED, windows.WSAETIMEDOUT} {
		if sys.IsConnResetErr(err) {
			t.Fatalf("IsConnResetErr(%v) = true, want false", err)
		}
	}
}
