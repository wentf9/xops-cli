//go:build unix

package osfs_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestScopedFS_UnixFlavorReadDirAndResilience(t *testing.T) {
	defer goleak.VerifyNone(t)

	sfs := osfs.NewScopedRootFS()
	if got := ports.LocalPathFlavorOf(sfs); got != pathalg.LocalPathFlavorPOSIX {
		t.Fatalf("Unix ScopedFS flavor 期望 POSIX，实际=%v", got)
	}

	tmp := t.TempDir()
	for _, name := range []string{"normal.txt", "sddm-:0-geZqbR", "CON", "bad\x07ctrl"} {
		if err := os.WriteFile(filepath.Join(tmp, name), []byte("ok"), 0o600); err != nil {
			t.Fatalf("WriteFile(%q): %v", name, err)
		}
	}

	dir, err := pathalg.ParseLocalDir(tmp)
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	err = sfs.WithRoot(dir, func(root ports.RootHandle) error {
		assertUnixFlavorReadDirAndLstat(t, root)
		return nil
	})
	if err != nil {
		t.Fatalf("WithRoot: %v", err)
	}
}

func assertUnixFlavorReadDirAndLstat(t *testing.T, root ports.RootHandle) {
	t.Helper()
	entries, rErr := root.ReadDir(algebraic.None[pathalg.LocalRootedDest]())
	if rErr != nil {
		t.Fatalf("ReadDir 遇到冒号与控制字符条目不得整目录失败: %v", rErr)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	want := []string{"CON", "normal.txt", "sddm-:0-geZqbR"}
	if !slices.Equal(names, want) {
		t.Fatalf("ReadDir 结果不符: got=%v want=%v", names, want)
	}
	colonDest, dErr := pathalg.ParseLocalRootedDestFor("sddm-:0-geZqbR", pathalg.LocalPathFlavorPOSIX)
	if dErr != nil {
		t.Fatalf("ParseLocalRootedDestFor: %v", dErr)
	}
	info, sErr := root.Lstat(colonDest)
	if sErr != nil || info.Name() != "sddm-:0-geZqbR" {
		t.Fatalf("Lstat(sddm-:0-geZqbR) 失败: info=%+v err=%v", info, sErr)
	}
	lockDest, ldErr := osfs.SidecarLockDest(colonDest)
	if ldErr != nil || lockDest.String() != "sddm-:0-geZqbR.lock" {
		t.Fatalf("Unix SidecarLockDest(colon) = (%v, %v)", lockDest, ldErr)
	}
	if err := osfs.AtomicReplaceWithSidecarLock(context.Background(), root, colonDest, 0o600, func(w io.Writer) error {
		_, wErr := w.Write([]byte("updated"))
		return wErr
	}); err != nil {
		t.Fatalf("Unix AtomicReplaceWithSidecarLock(colon) 失败: %v", err)
	}
	if err := osfs.WithSidecarLock(context.Background(), root, colonDest, ports.LockExclusive, 0o600, func(f ports.LockedFile) error {
		st, stErr := f.Stat()
		if stErr != nil || st.Name() != "sddm-:0-geZqbR.lock" {
			t.Fatalf("Unix LockedFile.Stat(colon.lock) = (%+v, %v)", st, stErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("Unix WithSidecarLock(colon) 失败: %v", err)
	}
}
