package sys_test

import (
	"errors"
	"io/fs"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

func TestOSErrnoPredicates_NegativeCases(t *testing.T) {
	for _, err := range []error{nil, fs.ErrPermission, ports.ErrPermissionDenied, ports.ErrNotFound, errors.New("unrelated")} {
		if sys.IsReadOnlyFSErr(err) {
			t.Fatalf("IsReadOnlyFSErr(%v) = true, want false", err)
		}
		if sys.IsConnResetErr(err) {
			t.Fatalf("IsConnResetErr(%v) = true, want false", err)
		}
	}
}
