package osfs_test

import (
	"errors"
	"io"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

type localSymlinkReader interface {
	ReadLink(dest pathalg.LocalRootedDest) (string, error)
}

func TestScopedFS_ReadLink(t *testing.T) {
	defer goleak.VerifyNone(t)

	sfs := osfs.NewScopedRootFS()
	rootDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	subDir, _ := pathalg.ParseLocalRootedDest("a")
	symDest, _ := pathalg.ParseLocalRootedDest("a/sub")
	regDest, _ := pathalg.ParseLocalRootedDest("a/file.txt")
	thruSym, _ := pathalg.ParseLocalRootedDest("a/sub/child")

	err = sfs.WithRoot(rootDir, func(root ports.RootHandle) error {
		rl, ok := root.(localSymlinkReader)
		if !ok {
			t.Fatalf("osfs rootHandle must implement ReadLink")
		}
		if err := root.MkdirAll(subDir, 0o755); err != nil {
			return err
		}
		if err := root.CreateSymlink(symDest, ".."); err != nil {
			if errors.Is(err, ports.ErrPermissionDenied) || errors.Is(err, ports.ErrUnsupported) {
				t.Skipf("symlinks unavailable in environment: %v", err)
			}
			return err
		}
		got, err := rl.ReadLink(symDest)
		if err != nil || got != ".." {
			t.Fatalf("ReadLink(a/sub) = (%q, %v), want (%q, nil)", got, err, "..")
		}
		if err := root.CreateExclusive(regDest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write([]byte("ok"))
			return wErr
		}); err != nil {
			return err
		}
		if _, err := rl.ReadLink(regDest); err == nil {
			t.Fatalf("ReadLink on regular file must fail")
		}
		if _, err := rl.ReadLink(thruSym); !errors.Is(err, ports.ErrSymlinkRejected) {
			t.Fatalf("ReadLink through symlink ancestor = %v, want ErrSymlinkRejected", err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithRoot: %v", err)
	}
}
