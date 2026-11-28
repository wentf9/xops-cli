package osfs_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestResolvePhysicalPathAndIsPathWithinRoot(t *testing.T) {
	base := t.TempDir()
	sandbox := filepath.Join(base, "sandbox")
	sibling := filepath.Join(base, "sandbox2")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{sandbox, sibling, outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}

	assertBasicContainmentCases(t, base, sandbox, sibling)
	assertSymlinkContainmentCases(t, sandbox, outside)
}

func assertBasicContainmentCases(t *testing.T, base, sandbox, sibling string) {
	t.Helper()
	if in, err := osfs.IsPathWithinRoot(filepath.Join(sibling, "vault.key"), sandbox); err != nil || in {
		t.Fatalf("相似前缀目录不应命中沙箱: in=%v err=%v", in, err)
	}
	for _, p := range []string{sandbox, filepath.Join(sandbox, "future", "vault.key")} {
		if in, err := osfs.IsPathWithinRoot(p, sandbox); err != nil || !in {
			t.Fatalf("沙箱路径 %q 期望 true，实际 in=%v err=%v", p, in, err)
		}
	}
	for _, bad := range []string{"", filepath.Join(base, "bad\x00key")} {
		if _, err := osfs.ResolvePhysicalPath(bad); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("非法路径 %q 期望 ErrInvalidArgument，实际=%v", bad, err)
		}
	}
}

func assertSymlinkContainmentCases(t *testing.T, sandbox, outside string) {
	t.Helper()
	danglingLink := filepath.Join(outside, "evil_dangling")
	if err := os.Symlink(filepath.Join(sandbox, "not_yet_created"), danglingLink); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("Windows 环境无创建软链权限，跳过软链测试: %v", err)
		}
		t.Fatalf("Symlink(dangling): %v", err)
	}
	mustContain(t, filepath.Join(danglingLink, "vault.key"), sandbox, true, "悬空祖先软链指向沙箱内未建子目录")

	relLink := filepath.Join(outside, "rel_to_sandbox")
	mustSymlink(t, filepath.Join("..", "sandbox", "sub_missing"), relLink)
	mustContain(t, filepath.Join(relLink, "token.txt"), sandbox, true, "相对软链指向沙箱内未建子目录")

	escapeLink := filepath.Join(sandbox, "escape_link")
	mustSymlink(t, outside, escapeLink)
	mustContain(t, filepath.Join(escapeLink, "key"), sandbox, false, "软链逃逸出沙箱")

	loopA, loopB := filepath.Join(outside, "loop_a"), filepath.Join(outside, "loop_b")
	mustSymlink(t, loopB, loopA)
	mustSymlink(t, loopA, loopB)
	if _, err := osfs.IsPathWithinRoot(filepath.Join(loopA, "vault.key"), sandbox); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("软链死循环期望 ports.ErrSymlinkRejected，实际=%v", err)
	}

	assertSymlinkFollowedByDotDotCases(t, sandbox, outside)
}

// assertSymlinkFollowedByDotDotCases 回归验证 ResolvePhysicalPath / IsPathWithinRoot 严禁先调 filepath.Clean：
// 对 "/outside/link_into_sandbox/../vault.key"（link_into_sandbox -> sandbox/sub）必须先展开软链再处理 ".."，
// 正确落回 sandbox/vault.key 且命中沙箱包含校验（覆盖绝对路径、相对路径及悬空目标子目录）。
func assertSymlinkFollowedByDotDotCases(t *testing.T, sandbox, outside string) {
	t.Helper()
	subDir := filepath.Join(sandbox, "sub")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(sub): %v", err)
	}
	linkIntoSandbox := filepath.Join(outside, "link_into_sandbox")
	mustSymlink(t, subDir, linkIntoSandbox)

	resolvedSandbox, err := osfs.ResolvePhysicalPath(sandbox)
	if err != nil {
		t.Fatalf("ResolvePhysicalPath(sandbox): %v", err)
	}
	wantVaultKey := filepath.Join(resolvedSandbox, "vault.key")

	// 刻意采用原生分隔符拼接，避免 filepath.Join 内部预调 filepath.Clean 消去 link_into_sandbox/..。
	sep := string(filepath.Separator)
	rawAbs := linkIntoSandbox + sep + ".." + sep + "vault.key"
	gotAbs, err := osfs.ResolvePhysicalPath(rawAbs)
	if err != nil || gotAbs != wantVaultKey {
		t.Fatalf("绝对路径软链+.. 展开失配: raw=%q got=%q want=%q err=%v", rawAbs, gotAbs, wantVaultKey, err)
	}
	mustContain(t, rawAbs, sandbox, true, "绝对路径软链后跟 .. 应落入沙箱")

	// 同步验证相对路径走 makeAbsWithoutClean 同样不提前折叠 ..。
	t.Chdir(outside)
	rawRel := "link_into_sandbox" + sep + ".." + sep + "vault.key"
	gotRel, err := osfs.ResolvePhysicalPath(rawRel)
	if err != nil || gotRel != wantVaultKey {
		t.Fatalf("相对路径软链+.. 展开失配: raw=%q got=%q want=%q err=%v", rawRel, gotRel, wantVaultKey, err)
	}
	mustContain(t, rawRel, sandbox, true, "相对路径软链后跟 .. 应落入沙箱")
}

func mustSymlink(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		t.Fatalf("Symlink(%s -> %s): %v", newname, oldname, err)
	}
}

func mustContain(t *testing.T, target, root string, want bool, label string) {
	t.Helper()
	in, err := osfs.IsPathWithinRoot(target, root)
	if err != nil || in != want {
		t.Fatalf("%s 期望 %v，实际 in=%v err=%v", label, want, in, err)
	}
}
