package osfs_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

// 编译期接口断言：*osfs.ScopedFS 实现 ports.PermissionTightener。
var _ ports.PermissionTightener = (*osfs.ScopedFS)(nil)

func TestPermissionTightenerValidationAndZeroValue(t *testing.T) {
	var zeroFS osfs.ScopedFS
	dir := mustLocalDir(t, t.TempDir())
	if err := zeroFS.TightenOwnerOnly(dir, algebraic.None[pathalg.LocalRootedDest]()); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 ScopedFS.TightenOwnerOnly = %v, 期望 ErrInvalidArgument", err)
	}
	fsPort := osfs.NewScopedRootFS()
	var zeroDir pathalg.LocalDir
	if err := fsPort.TightenOwnerOnly(zeroDir, algebraic.None[pathalg.LocalRootedDest]()); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 rootDir = %v, 期望 ErrInvalidArgument", err)
	}
	var zeroDest pathalg.LocalRootedDest
	if err := fsPort.TightenOwnerOnly(dir, algebraic.Some(zeroDest)); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 dest = %v, 期望 ErrInvalidArgument", err)
	}
	missing := mustLocalDest(t, "missing.yaml")
	if err := fsPort.TightenOwnerOnly(dir, algebraic.Some(missing)); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("缺失文件 = %v, 期望 ErrNotFound", err)
	}
}

func TestPermissionTightenerRootFileSubdirAndSymlinkRejection(t *testing.T) {
	fsPort := osfs.NewScopedRootFS()
	base := t.TempDir()
	rootNative, subNative, cfgNative, nestedNative := seedPermTightenTree(t, base)
	rootDir := mustLocalDir(t, rootNative)

	assertTightenOK(t, fsPort, rootDir, algebraic.None[pathalg.LocalRootedDest]())
	assertTightenOK(t, fsPort, rootDir, algebraic.Some(mustLocalDest(t, "vault")))
	assertTightenOK(t, fsPort, rootDir, algebraic.Some(mustLocalDest(t, "config.yaml")))
	assertTightenOK(t, fsPort, rootDir, algebraic.Some(mustLocalDest(t, "vault/meta.json")))
	assertUnixTightenedPerms(t, rootNative, subNative, cfgNative, nestedNative)

	if err := fsPort.TightenOwnerOnly(mustLocalDir(t, cfgNative), algebraic.None[pathalg.LocalRootedDest]()); !errors.Is(err, ports.ErrNotRegularFile) {
		t.Fatalf("TightenOwnerOnly(file as rootDir) = %v, 期望 ErrNotRegularFile", err)
	}
	if probeSymlinkErr(t) == nil {
		assertTightenSymlinksRejected(t, fsPort, base, rootNative, rootDir)
	}
}

func seedPermTightenTree(t *testing.T, base string) (rootNative, subNative, cfgNative, nestedNative string) {
	t.Helper()
	rootNative = filepath.Join(base, "xops-home")
	subNative = filepath.Join(rootNative, "vault")
	cfgNative = filepath.Join(rootNative, "config.yaml")
	nestedNative = filepath.Join(subNative, "meta.json")
	if err := os.MkdirAll(subNative, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(cfgNative, []byte("version: 2\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.WriteFile(nestedNative, []byte("{}\n"), 0o644); err != nil {
		t.Fatalf("WriteFile nested: %v", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(rootNative, 0o755)
		_ = os.Chmod(subNative, 0o755)
		_ = os.Chmod(cfgNative, 0o644)
		_ = os.Chmod(nestedNative, 0o644)
	}
	return rootNative, subNative, cfgNative, nestedNative
}

func assertTightenOK(t *testing.T, fsPort *osfs.ScopedFS, rootDir pathalg.LocalDir, dest algebraic.Option[pathalg.LocalRootedDest]) {
	t.Helper()
	if err := fsPort.TightenOwnerOnly(rootDir, dest); err != nil {
		t.Fatalf("TightenOwnerOnly(%v) 失败: %v", dest, err)
	}
}

func assertUnixTightenedPerms(t *testing.T, rootNative, subNative, cfgNative, nestedNative string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	for _, tc := range []struct {
		path string
		want os.FileMode
	}{
		{rootNative, 0o700},
		{subNative, 0o700},
		{cfgNative, 0o600},
		{nestedNative, 0o600},
	} {
		st, err := os.Lstat(tc.path)
		if err != nil {
			t.Fatalf("Lstat(%s): %v", tc.path, err)
		}
		if got := st.Mode().Perm(); got != tc.want {
			t.Fatalf("%s 权限 = %04o, 期望 %04o", tc.path, got, tc.want)
		}
	}
}

func assertTightenSymlinksRejected(t *testing.T, fsPort *osfs.ScopedFS, base, rootNative string, rootDir pathalg.LocalDir) {
	t.Helper()
	for _, ln := range []struct {
		target, link string
	}{
		{"config.yaml", filepath.Join(rootNative, "cfg.link")},
		{"vault", filepath.Join(rootNative, "sub.link")},
		{rootNative, filepath.Join(base, "root.link")},
	} {
		if err := os.Symlink(ln.target, ln.link); err != nil {
			t.Fatalf("Symlink(%s): %v", ln.link, err)
		}
	}
	if err := fsPort.TightenOwnerOnly(rootDir, algebraic.Some(mustLocalDest(t, "cfg.link"))); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("symlink leaf = %v, 期望 ErrSymlinkRejected", err)
	}
	if err := fsPort.TightenOwnerOnly(rootDir, algebraic.Some(mustLocalDest(t, "sub.link/meta.json"))); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("symlink parent = %v, 期望 ErrSymlinkRejected", err)
	}
	if err := fsPort.TightenOwnerOnly(mustLocalDir(t, filepath.Join(base, "root.link")), algebraic.None[pathalg.LocalRootedDest]()); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("symlink rootDir (None) = %v, 期望 ErrSymlinkRejected", err)
	}
	if err := fsPort.TightenOwnerOnly(mustLocalDir(t, filepath.Join(base, "root.link")), algebraic.Some(mustLocalDest(t, "config.yaml"))); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("symlink rootDir (Some) = %v, 期望 ErrSymlinkRejected", err)
	}
}
