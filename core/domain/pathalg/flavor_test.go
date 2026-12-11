package pathalg_test

import (
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

func TestLocalPathFlavor_POSIXAndWindowsStrictness(t *testing.T) {
	t.Run("ZeroFlavorFailClosed", testLocalPathFlavorZeroFailClosed)
	t.Run("POSIXOnlyNames", testLocalPathFlavorPOSIXOnlyNames)
	t.Run("AlwaysBadNames", testLocalPathFlavorAlwaysBadNames)
	t.Run("LocalDirJoinDrivePrefixAndWindowsEnforce", testLocalDirJoinDrivePrefixAndWindowsEnforce)
}

func testLocalDirJoinDrivePrefixAndWindowsEnforce(t *testing.T) {
	dotDir, err := pathalg.ParseLocalDir(".")
	if err != nil {
		t.Fatalf("ParseLocalDir(.): %v", err)
	}
	joinedComp, err := dotDir.JoinComponentFor("a:b", pathalg.LocalPathFlavorPOSIX)
	if err != nil || joinedComp.String() != "./a:b" || joinedComp.Kind() != pathalg.LocalPathRelative {
		t.Fatalf("LocalDir(.).JoinComponentFor(a:b, POSIX) = (%s, %v, %v), want ./a:b", joinedComp, joinedComp.Kind(), err)
	}
	if roundTrip, pErr := pathalg.ParseLocalDir(joinedComp.String()); pErr != nil || !roundTrip.Equal(joinedComp) {
		t.Fatalf("ParseLocalDir(%q) round-trip 失败: (%v, %v)", joinedComp.String(), roundTrip, pErr)
	}

	posixDest, err := pathalg.ParseLocalRootedDestFor("a:b/sub", pathalg.LocalPathFlavorPOSIX)
	if err != nil {
		t.Fatalf("ParseLocalRootedDestFor(a:b/sub): %v", err)
	}
	joinedDest, err := dotDir.JoinDest(posixDest)
	if err != nil || joinedDest.String() != "./a:b/sub" {
		t.Fatalf("LocalDir(.).JoinDest(a:b/sub) = (%s, %v), want ./a:b/sub", joinedDest, err)
	}
	if roundTrip, pErr := pathalg.ParseLocalDir(joinedDest.String()); pErr != nil || !roundTrip.Equal(joinedDest) {
		t.Fatalf("ParseLocalDir(%q) round-trip 失败: (%v, %v)", joinedDest.String(), roundTrip, pErr)
	}

	winDir, err := pathalg.ParseLocalDir("C:/work")
	if err != nil {
		t.Fatalf("ParseLocalDir(C:/work): %v", err)
	}
	if _, err := winDir.JoinComponentFor("a:b", pathalg.LocalPathFlavorPOSIX); !errors.Is(err, pathalg.ErrInvalidLocalDir) {
		t.Fatalf("Windows 盘符目录 JoinComponentFor(a:b, POSIX) 必须按 Windows 规则拒绝，实际=%v", err)
	}
	var zeroFlavor pathalg.LocalPathFlavor
	if _, err := winDir.JoinComponentFor("sub", zeroFlavor); !errors.Is(err, pathalg.ErrInvalidLocalDir) {
		t.Fatalf("非法零值 flavor 即使在 Windows 盘符目录上也必须失败关闭，实际=%v", err)
	}
	if _, err := winDir.JoinDest(posixDest); !errors.Is(err, pathalg.ErrInvalidLocalDir) {
		t.Fatalf("Windows 盘符目录 JoinDest(POSIX colon dest) 必须按 Windows 规则拒绝，实际=%v", err)
	}
}

func testLocalPathFlavorZeroFailClosed(t *testing.T) {
	var zeroFlavor pathalg.LocalPathFlavor
	if zeroFlavor.IsValid() || !zeroFlavor.IsZero() {
		t.Fatalf("零值 LocalPathFlavor 必须无效")
	}
	if err := pathalg.ValidateLocalComponentFor("ok.txt", zeroFlavor); !errors.Is(err, pathalg.ErrInvalidComponent) {
		t.Fatalf("零值 flavor 期望 ErrInvalidComponent，实际=%v", err)
	}
	if _, err := pathalg.ParseLocalRootedDestFor("ok.txt", zeroFlavor); !errors.Is(err, pathalg.ErrInvalidLocalDest) {
		t.Fatalf("零值 flavor 期望 ErrInvalidLocalDest，实际=%v", err)
	}
}

func testLocalPathFlavorPOSIXOnlyNames(t *testing.T) {
	posixOnlyNames := []string{"sddm-:0-geZqbR", "CON", "a:b", "file*", "trail.", "trail "}
	for _, name := range posixOnlyNames {
		if err := pathalg.ValidateLocalComponentFor(name, pathalg.LocalPathFlavorPOSIX); err != nil {
			t.Fatalf("POSIX flavor 应允许 %q: %v", name, err)
		}
		if _, err := pathalg.ParseLocalRootedDestFor(name, pathalg.LocalPathFlavorPOSIX); err != nil {
			t.Fatalf("ParseLocalRootedDestFor(POSIX, %q) 失败: %v", name, err)
		}
		if err := pathalg.ValidateLocalComponentFor(name, pathalg.LocalPathFlavorWindows); !errors.Is(err, pathalg.ErrInvalidComponent) {
			t.Fatalf("Windows flavor 必须拒绝 %q，实际=%v", name, err)
		}
		if err := pathalg.ValidateLocalComponent(name); !errors.Is(err, pathalg.ErrInvalidComponent) {
			t.Fatalf("默认 ValidateLocalComponent 必须保持最严跨平台规则拒绝 %q，实际=%v", name, err)
		}
	}
}

func testLocalPathFlavorAlwaysBadNames(t *testing.T) {
	alwaysBad := []string{"", ".", "..", "a/b", `a\b`, "a\x00b", "a\x07b", "a\u202eb", string([]byte{0xff, 0xfe})}
	for _, name := range alwaysBad {
		if err := pathalg.ValidateLocalComponentFor(name, pathalg.LocalPathFlavorPOSIX); !errors.Is(err, pathalg.ErrInvalidComponent) {
			t.Fatalf("POSIX flavor 必须拒绝危险分量 %q，实际=%v", name, err)
		}
	}
}

func TestLocalPathFlavor_ParseLocalDirForAndSourceFor(t *testing.T) {
	var zeroFlavor pathalg.LocalPathFlavor
	if _, err := pathalg.ParseLocalDirFor("sub/ok", zeroFlavor); !errors.Is(err, pathalg.ErrInvalidLocalDir) {
		t.Fatalf("ParseLocalDirFor 零值 flavor 期望 ErrInvalidLocalDir，实际=%v", err)
	}
	if _, err := pathalg.ParseLocalSourcePathFor("sub/ok.txt", zeroFlavor); !errors.Is(err, pathalg.ErrInvalidLocalSource) {
		t.Fatalf("ParseLocalSourcePathFor 零值 flavor 期望 ErrInvalidLocalSource，实际=%v", err)
	}
	assertWindowsForwardSlashBadPaths(t)
	assertPOSIXForwardSlashAllowedPaths(t)
}

func assertWindowsForwardSlashBadPaths(t *testing.T) {
	t.Helper()
	for _, raw := range []string{"sub/CON", "sub/a:b", "sub/file*", "sub/trail.", "C:/dir/NUL", "/tmp/CON", "/tmp/a:b"} {
		if _, err := pathalg.ParseLocalDirFor(raw, pathalg.LocalPathFlavorWindows); !errors.Is(err, pathalg.ErrInvalidLocalDir) || !errors.Is(err, pathalg.ErrInvalidComponent) {
			t.Fatalf("ParseLocalDirFor(Windows, %q) 期望 ErrInvalidLocalDir+ErrInvalidComponent，实际=%v", raw, err)
		}
		if _, err := pathalg.ParseLocalSourcePathFor(raw, pathalg.LocalPathFlavorWindows); !errors.Is(err, pathalg.ErrInvalidLocalSource) || !errors.Is(err, pathalg.ErrInvalidComponent) {
			t.Fatalf("ParseLocalSourcePathFor(Windows, %q) 期望 ErrInvalidLocalSource+ErrInvalidComponent，实际=%v", raw, err)
		}
	}
}

func assertPOSIXForwardSlashAllowedPaths(t *testing.T) {
	t.Helper()
	for _, okPosix := range []string{"sub/CON", "sub/a:b", "/tmp/a:b"} {
		if d, err := pathalg.ParseLocalDirFor(okPosix, pathalg.LocalPathFlavorPOSIX); err != nil || !d.IsValid() {
			t.Fatalf("ParseLocalDirFor(POSIX, %q) 失败: (%v, %v)", okPosix, d, err)
		}
		if s, err := pathalg.ParseLocalSourcePathFor(okPosix, pathalg.LocalPathFlavorPOSIX); err != nil || !s.IsValid() {
			t.Fatalf("ParseLocalSourcePathFor(POSIX, %q) 失败: (%v, %v)", okPosix, s, err)
		}
	}
}
