package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestScopedLocalFSAdapter_StatIsDirReadDir(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rootRaw := t.TempDir()
	filePath := filepath.Join(rootRaw, "hello.txt")
	subDirPath := filepath.Join(rootRaw, "subdir")
	if err := os.WriteFile(filePath, []byte("hello world"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	wantMTime := time.Date(2025, 8, 15, 10, 20, 30, 0, time.UTC)
	if err := os.Chtimes(filePath, wantMTime, wantMTime); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	if err := os.Mkdir(subDirPath, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	adapter := newScopedLocalFSAdapter(osfs.NewScopedRootFS())
	assertScopedLocalStatFileAndDir(t, ctx, adapter, filePath, subDirPath, wantMTime)
	assertScopedLocalStatMissingReadDirAndRelative(t, ctx, adapter, rootRaw)
}

func assertScopedLocalStatFileAndDir(t *testing.T, ctx context.Context, adapter *scopedLocalFSAdapter, filePath, subDirPath string, wantMTime time.Time) {
	t.Helper()
	fileDir, err := pathalg.ParseLocalDir(filePath)
	if err != nil {
		t.Fatalf("ParseLocalDir(file): %v", err)
	}
	entry, exists, err := adapter.Stat(ctx, fileDir)
	if err != nil || !exists || entry.Name != "hello.txt" || entry.IsDir || entry.Size != 11 {
		t.Fatalf("Stat(file) = (%+v, %v, %v), want file hello.txt size 11", entry, exists, err)
	}
	if !entry.ModTime.Truncate(time.Second).Equal(wantMTime) {
		t.Fatalf("Stat(file) ModTime = %v, want %v", entry.ModTime, wantMTime)
	}
	if isDir, dErr := adapter.IsDir(ctx, fileDir); dErr != nil || isDir {
		t.Fatalf("IsDir(file) = (%v, %v), want (false, nil)", isDir, dErr)
	}

	subDir, err := pathalg.ParseLocalDir(subDirPath)
	if err != nil {
		t.Fatalf("ParseLocalDir(subdir): %v", err)
	}
	dirEntry, exists, err := adapter.Stat(ctx, subDir)
	if err != nil || !exists || !dirEntry.IsDir || dirEntry.Name != "subdir" {
		t.Fatalf("Stat(subdir) = (%+v, %v, %v), want subdir IsDir=true", dirEntry, exists, err)
	}
	if isDir, dErr := adapter.IsDir(ctx, subDir); dErr != nil || !isDir {
		t.Fatalf("IsDir(subdir) = (%v, %v), want (true, nil)", isDir, dErr)
	}
}

func assertScopedLocalStatMissingReadDirAndRelative(t *testing.T, ctx context.Context, adapter *scopedLocalFSAdapter, rootRaw string) {
	t.Helper()
	for _, raw := range []string{filepath.Join(rootRaw, "no-such-file"), filepath.Join(rootRaw, "missing-dir", "leaf.txt")} {
		p, err := pathalg.ParseLocalDir(raw)
		if err != nil {
			t.Fatalf("ParseLocalDir(%s): %v", raw, err)
		}
		if _, exists, err := adapter.Stat(ctx, p); err != nil || exists {
			t.Fatalf("Stat(%s) = (exists=%v, err=%v), want (false, nil)", raw, exists, err)
		}
	}
	rootDir, err := pathalg.ParseLocalDir(rootRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(root): %v", err)
	}
	if entries, err := adapter.ReadDir(ctx, rootDir); err != nil || len(entries) != 2 {
		t.Fatalf("ReadDir(root) = (%d entries, %v), want 2 entries", len(entries), err)
	}

	t.Chdir(rootRaw)
	relFile, err := pathalg.ParseLocalDir("hello.txt")
	if err != nil {
		t.Fatalf("ParseLocalDir(relFile): %v", err)
	}
	if relEntry, exists, err := adapter.Stat(ctx, relFile); err != nil || !exists || relEntry.IsDir || relEntry.Size != 11 {
		t.Fatalf("Stat(relFile) = (%+v, %v, %v), want file size 11", relEntry, exists, err)
	}
	dotDir, err := pathalg.ParseLocalDir(".")
	if err != nil {
		t.Fatalf("ParseLocalDir(.): %v", err)
	}
	if dotEntry, exists, err := adapter.Stat(ctx, dotDir); err != nil || !exists || !dotEntry.IsDir {
		t.Fatalf("Stat(.) = (%+v, %v, %v), want dir", dotEntry, exists, err)
	}
}

func TestScopedLocalFSAdapter_FailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	validDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}

	zero := newScopedLocalFSAdapter(nil)
	if _, _, err := zero.Stat(ctx, validDir); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("zero.Stat = %v, want ErrInvalidArgument", err)
	}
	if _, _, err := zero.Lstat(ctx, validDir); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("zero.Lstat = %v, want ErrInvalidArgument", err)
	}
	if _, err := zero.IsDir(ctx, validDir); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("zero.IsDir = %v, want ErrInvalidArgument", err)
	}
	if _, err := zero.ReadDir(ctx, validDir); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("zero.ReadDir = %v, want ErrInvalidArgument", err)
	}

	adapter := newScopedLocalFSAdapter(osfs.NewScopedRootFS())
	var nilCtx context.Context
	if _, _, err := adapter.Stat(nilCtx, validDir); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("Stat(nil ctx) = %v, want ErrNilContext", err)
	}
	if _, _, err := adapter.Lstat(nilCtx, validDir); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("Lstat(nil ctx) = %v, want ErrNilContext", err)
	}
	var invalidDir pathalg.LocalDir
	if _, _, err := adapter.Stat(ctx, invalidDir); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("Stat(invalidDir) = %v, want ErrInvalidArgument", err)
	}
	if _, _, err := adapter.Lstat(ctx, invalidDir); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("Lstat(invalidDir) = %v, want ErrInvalidArgument", err)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := adapter.Stat(canceledCtx, validDir); !errors.Is(err, context.Canceled) {
		t.Fatalf("Stat(canceledCtx) = %v, want context.Canceled", err)
	}
	if _, _, err := adapter.Lstat(canceledCtx, validDir); !errors.Is(err, context.Canceled) {
		t.Fatalf("Lstat(canceledCtx) = %v, want context.Canceled", err)
	}
	var invalidDest pathalg.LocalRootedDest
	if _, err := adapter.ReadDirInRoot(ctx, validDir, algebraic.Some(invalidDest)); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("ReadDirInRoot(invalid rel) = %v, want ErrInvalidArgument", err)
	}
	if _, _, err := adapter.StatInRoot(ctx, validDir, algebraic.Some(invalidDest)); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("StatInRoot(invalid rel) = %v, want ErrInvalidArgument", err)
	}
}

func TestScopedLocalFSAdapter_NotDirSymlinksAndRoots(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	adapter := newScopedLocalFSAdapter(osfs.NewScopedRootFS())

	sandboxRaw := t.TempDir()
	outsideRaw := t.TempDir()
	if err := os.WriteFile(filepath.Join(sandboxRaw, "reg.txt"), []byte("data"), 0o600); err != nil {
		t.Fatalf("WriteFile(reg.txt): %v", err)
	}
	if err := os.WriteFile(filepath.Join(outsideRaw, "secret.txt"), []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("WriteFile(outside secret): %v", err)
	}
	sandboxDir, err := pathalg.ParseLocalDir(sandboxRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(sandbox): %v", err)
	}

	for _, relStr := range []string{"reg.txt/child", "reg.txt/a/b"} {
		fullDir, pErr := pathalg.ParseLocalDir(filepath.Join(sandboxRaw, filepath.FromSlash(relStr)))
		if pErr != nil {
			t.Fatalf("ParseLocalDir(%s): %v", relStr, pErr)
		}
		if entry, exists, sErr := adapter.Stat(ctx, fullDir); sErr != nil || exists {
			t.Fatalf("Stat(%s) = (%+v, %v, %v), want (zero, false, nil)", relStr, entry, exists, sErr)
		}
		relDest, dErr := pathalg.ParseLocalRootedDest(relStr)
		if dErr != nil {
			t.Fatalf("ParseLocalRootedDest(%s): %v", relStr, dErr)
		}
		if entry, exists, sErr := adapter.StatInRoot(ctx, sandboxDir, algebraic.Some(relDest)); sErr != nil || exists {
			t.Fatalf("StatInRoot(%s) = (%+v, %v, %v), want (zero, false, nil)", relStr, entry, exists, sErr)
		}
	}

	assertRootAndWindowsDriveSplit(t, ctx, adapter)

	assertDanglingAndEscapingSymlinks(t, ctx, adapter, sandboxRaw, sandboxDir, outsideRaw)
}

func assertRootAndWindowsDriveSplit(t *testing.T, ctx context.Context, adapter *scopedLocalFSAdapter) {
	t.Helper()
	if runtime.GOOS != "windows" {
		assertUnixRootAndRejectWinDrive(t, ctx, adapter)
	}
	assertSplitLocalDirParentCases(t)
}

func assertUnixRootAndRejectWinDrive(t *testing.T, ctx context.Context, adapter *scopedLocalFSAdapter) {
	t.Helper()
	posixRoot, err := pathalg.ParseLocalDir("/")
	if err != nil {
		t.Fatalf("ParseLocalDir(/): %v", err)
	}
	if entry, exists, sErr := adapter.Stat(ctx, posixRoot); sErr != nil || !exists || !entry.IsDir {
		t.Fatalf("Stat(/) = (%+v, %v, %v), want dir", entry, exists, sErr)
	}
	winRoot, err := pathalg.ParseLocalDir("C:/")
	if err != nil {
		t.Fatalf("ParseLocalDir(C:/): %v", err)
	}
	if _, _, sErr := adapter.Stat(ctx, winRoot); !errors.Is(sErr, ports.ErrInvalidArgument) {
		t.Fatalf("Unix 下 Stat(C:/) 期望 ErrInvalidArgument，实际=%v", sErr)
	}
}

func assertSplitLocalDirParentCases(t *testing.T) {
	t.Helper()
	winRoot, _ := pathalg.ParseLocalDir("C:/")
	if _, _, hasParent, err := splitLocalDirParent(winRoot, pathalg.LocalPathFlavorWindows); err != nil || hasParent {
		t.Fatalf("splitLocalDirParent(C:/) = (hasParent=%v, err=%v), want (false, nil)", hasParent, err)
	}
	winChild, _ := pathalg.ParseLocalDir("C:/foo")
	if parent, base, hasParent, err := splitLocalDirParent(winChild, pathalg.LocalPathFlavorWindows); err != nil || !hasParent || parent.String() != "C:/" || base.String() != "foo" {
		t.Fatalf("splitLocalDirParent(C:/foo) = (%s, %s, %v, %v)", parent, base, hasParent, err)
	}
	posixColonSub, err := pathalg.ParseLocalDir("./a:/b")
	if err != nil {
		t.Fatalf("ParseLocalDir(./a:/b): %v", err)
	}
	if parent, base, hasParent, sErr := splitLocalDirParent(
		posixColonSub,
		pathalg.LocalPathFlavorPOSIX,
	); sErr != nil || !hasParent || parent.String() != "./a:" || parent.Kind() != pathalg.LocalPathRelative || base.String() != "b" {
		t.Fatalf("splitLocalDirParent(./a:/b) = (%s kind=%v, %s, %v, %v)", parent, parent.Kind(), base, hasParent, sErr)
	}
}

func assertDanglingAndEscapingSymlinks(t *testing.T, ctx context.Context, adapter *scopedLocalFSAdapter, sandboxRaw string, sandboxDir pathalg.LocalDir, outsideRaw string) {
	t.Helper()
	danglingPath := filepath.Join(sandboxRaw, "dangling")
	escapePath := filepath.Join(sandboxRaw, "escape")
	if err := os.Symlink(filepath.Join(outsideRaw, "missing_target"), danglingPath); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("Windows 环境无符号链接创建权限，跳过软链断言: %v", err)
		}
		t.Fatalf("Symlink(dangling): %v", err)
	}
	if err := os.Symlink(outsideRaw, escapePath); err != nil {
		t.Fatalf("Symlink(escape): %v", err)
	}

	danglingDir, _ := pathalg.ParseLocalDir(danglingPath)
	if entry, exists, err := adapter.Stat(ctx, danglingDir); err != nil || !exists || entry.IsDir || entry.Mode&fs.ModeSymlink == 0 {
		t.Fatalf("Stat(dangling) = (%+v, %v, %v), want symlink", entry, exists, err)
	}
	danglingRel, _ := pathalg.ParseLocalRootedDest("dangling")
	if entry, exists, err := adapter.StatInRoot(ctx, sandboxDir, algebraic.Some(danglingRel)); err != nil || !exists || entry.IsDir || entry.Mode&fs.ModeSymlink == 0 {
		t.Fatalf("StatInRoot(dangling) = (%+v, %v, %v), want symlink", entry, exists, err)
	}

	escapeRel, _ := pathalg.ParseLocalRootedDest("escape")
	if entry, exists, err := adapter.StatInRoot(ctx, sandboxDir, algebraic.Some(escapeRel)); err != nil || !exists || entry.IsDir || entry.Mode&fs.ModeSymlink == 0 {
		t.Fatalf("StatInRoot(escape) = (%+v, %v, %v), want non-dir symlink", entry, exists, err)
	}
	escapeChild, _ := pathalg.ParseLocalRootedDest("escape/secret.txt")
	if _, _, err := adapter.StatInRoot(ctx, sandboxDir, algebraic.Some(escapeChild)); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("StatInRoot(escape/secret.txt) 期望 ErrSymlinkRejected，实际=%v", err)
	}
	if _, err := adapter.ReadDirInRoot(ctx, sandboxDir, algebraic.Some(escapeRel)); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("ReadDirInRoot(escape) 期望 ErrSymlinkRejected，实际=%v", err)
	}
	escapeDir, _ := pathalg.ParseLocalDir(escapePath)
	if entry, exists, err := adapter.Stat(ctx, escapeDir); err != nil || !exists || entry.IsDir || entry.Mode&fs.ModeSymlink == 0 {
		t.Fatalf("Stat(escape) 应安全报告父根内 Lstat 软链而不越界: (%+v, %v, %v)", entry, exists, err)
	}
}

func TestScopedLocalFSAdapter_LstatSiblingDirSymlinkAndNotDir(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	adapter := newScopedLocalFSAdapter(osfs.NewScopedRootFS())

	workRaw := t.TempDir()
	realDirPath := filepath.Join(workRaw, "realdir")
	linkPath := filepath.Join(workRaw, "link_to_sibling_dir")
	regPath := filepath.Join(workRaw, "reg.txt")
	if err := os.Mkdir(realDirPath, 0o700); err != nil {
		t.Fatalf("Mkdir(realdir): %v", err)
	}
	if err := os.WriteFile(regPath, []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile(reg.txt): %v", err)
	}
	if err := os.Symlink("realdir", linkPath); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("Windows 环境无符号链接创建权限，跳过同父目录软链 Lstat 断言: %v", err)
		}
		t.Fatalf("Symlink(link_to_sibling_dir): %v", err)
	}

	assertLstatSiblingLinkAndRealDir(t, ctx, adapter, realDirPath, linkPath)
	assertLstatMissingNotDirAndRoot(t, ctx, adapter, workRaw)
}

func assertLstatSiblingLinkAndRealDir(t *testing.T, ctx context.Context, adapter *scopedLocalFSAdapter, realDirPath, linkPath string) {
	t.Helper()
	linkDir, err := pathalg.ParseLocalDir(linkPath)
	if err != nil {
		t.Fatalf("ParseLocalDir(link): %v", err)
	}
	if statEntry, exists, sErr := adapter.Stat(ctx, linkDir); sErr != nil || !exists || !statEntry.IsDir {
		t.Fatalf("Stat(link_to_sibling_dir) 期望跟随返回目录，实际=(%+v, %v, %v)", statEntry, exists, sErr)
	}
	if lstatEntry, exists, lErr := adapter.Lstat(ctx, linkDir); lErr != nil || !exists || lstatEntry.IsDir || lstatEntry.Mode&fs.ModeSymlink == 0 {
		t.Fatalf("Lstat(link_to_sibling_dir) 期望无跟随报告 ModeSymlink，实际=(%+v, %v, %v)", lstatEntry, exists, lErr)
	}

	realDir, err := pathalg.ParseLocalDir(realDirPath)
	if err != nil {
		t.Fatalf("ParseLocalDir(realdir): %v", err)
	}
	if entry, exists, lErr := adapter.Lstat(ctx, realDir); lErr != nil || !exists || !entry.IsDir || entry.Mode&fs.ModeSymlink != 0 {
		t.Fatalf("Lstat(realdir) 期望真实目录，实际=(%+v, %v, %v)", entry, exists, lErr)
	}
}

func assertLstatMissingNotDirAndRoot(t *testing.T, ctx context.Context, adapter *scopedLocalFSAdapter, workRaw string) {
	t.Helper()
	for _, raw := range []string{
		filepath.Join(workRaw, "no-such"),
		filepath.Join(workRaw, "missing-parent", "leaf"),
		filepath.Join(workRaw, "reg.txt", "child"),
	} {
		p, err := pathalg.ParseLocalDir(raw)
		if err != nil {
			t.Fatalf("ParseLocalDir(%s): %v", raw, err)
		}
		if entry, exists, lErr := adapter.Lstat(ctx, p); lErr != nil || exists {
			t.Fatalf("Lstat(%s) = (%+v, %v, %v), want (zero, false, nil)", raw, entry, exists, lErr)
		}
	}
	if runtime.GOOS != "windows" {
		posixRoot, _ := pathalg.ParseLocalDir("/")
		if entry, exists, lErr := adapter.Lstat(ctx, posixRoot); lErr != nil || !exists || !entry.IsDir {
			t.Fatalf("Lstat(/) = (%+v, %v, %v), want dir", entry, exists, lErr)
		}
	}
}

func TestScopedLocalFSAdapter_POSIXColonEntry(t *testing.T) {
	defer goleak.VerifyNone(t)
	if runtime.GOOS == "windows" {
		t.Skip("Windows 文件名不允许冒号")
	}
	ctx := context.Background()
	rootRaw := t.TempDir()
	colonName := "sddm-:0-geZqbR"
	colonPath := filepath.Join(rootRaw, colonName)
	if err := os.WriteFile(colonPath, []byte("x11"), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", colonName, err)
	}

	adapter := newScopedLocalFSAdapter(osfs.NewScopedRootFS())
	rootDir, err := pathalg.ParseLocalDir(rootRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(root): %v", err)
	}
	entries, err := adapter.ReadDir(ctx, rootDir)
	if err != nil || len(entries) != 1 || entries[0].Name != colonName {
		t.Fatalf("ReadDir(root with colon file) = (%+v, %v), want [%s]", entries, err, colonName)
	}
	colonDir, err := pathalg.ParseLocalDir(colonPath)
	if err != nil {
		t.Fatalf("ParseLocalDir(colonPath): %v", err)
	}
	if entry, exists, sErr := adapter.Stat(ctx, colonDir); sErr != nil || !exists || entry.Name != colonName {
		t.Fatalf("Stat(%s) = (%+v, %v, %v), want exists", colonName, entry, exists, sErr)
	}
	if entry, exists, lErr := adapter.Lstat(ctx, colonDir); lErr != nil || !exists || entry.Name != colonName {
		t.Fatalf("Lstat(%s) = (%+v, %v, %v), want exists", colonName, entry, exists, lErr)
	}
}

func TestSplitLocalDirParent_RespectsFlavor(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, parent := range []string{"/work/CON", "/work/sddm-:0"} {
		fullDir, err := pathalg.ParseLocalDirFor(parent+"/ok.txt", pathalg.LocalPathFlavorPOSIX)
		if err != nil {
			t.Fatalf("ParseLocalDirFor(%s/ok.txt): %v", parent, err)
		}
		if _, _, _, err := splitLocalDirParent(fullDir, pathalg.LocalPathFlavorWindows); !errors.Is(err, pathalg.ErrInvalidComponent) {
			t.Fatalf("splitLocalDirParent(%q, Windows) = %v, want ErrInvalidComponent", fullDir.String(), err)
		}
		gotParent, gotBase, ok, err := splitLocalDirParent(fullDir, pathalg.LocalPathFlavorPOSIX)
		if err != nil || !ok || gotParent.String() != parent || gotBase.String() != "ok.txt" {
			t.Fatalf("splitLocalDirParent(%q, POSIX) = (%v, %v, %v, %v), want (%s, ok.txt, true, nil)", fullDir.String(), gotParent, gotBase, ok, err, parent)
		}
	}
}
