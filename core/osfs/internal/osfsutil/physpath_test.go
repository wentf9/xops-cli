package osfsutil_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestResolvePhysicalPathWith_UnixDanglingRelativeLoopAndParent(t *testing.T) {
	nodes := map[string]osfsutil.PhysicalNodeProbe{
		"/sandbox":      {Exists: true},
		"/tmp":          {Exists: true},
		"/tmp/a":        {Exists: true},
		"/tmp/dangling": {Exists: true, IsLink: true, LinkTarget: "/sandbox/not_created_yet"},
		"/tmp/rel_link": {Exists: true, IsLink: true, LinkTarget: "../sandbox/sub"},
		"/tmp/a/dotdot": {Exists: true, IsLink: true, LinkTarget: "../../sandbox/missing/../leaf"},
		"/tmp/loop_a":   {Exists: true, IsLink: true, LinkTarget: "/tmp/loop_b"},
		"/tmp/loop_b":   {Exists: true, IsLink: true, LinkTarget: "/tmp/loop_a"},
	}
	ops := osfsutil.PhysicalPathOps{
		IsWindows: false,
		Probe: func(cand string) (osfsutil.PhysicalNodeProbe, error) {
			return nodes[cand], nil
		},
	}

	got, err := osfsutil.ResolvePhysicalPathWith("/tmp/dangling/vault.key", ops)
	if err != nil || got != "/sandbox/not_created_yet/vault.key" {
		t.Fatalf("悬空祖先软链展开失败: got=%q err=%v", got, err)
	}
	if !osfsutil.IsPhysicalPathContained(got, "/sandbox", false) {
		t.Fatalf("悬空软链展开路径 %q 必须命中 /sandbox 包含校验", got)
	}

	gotRel, err := osfsutil.ResolvePhysicalPathWith("/tmp/rel_link/k", ops)
	if err != nil || gotRel != "/sandbox/sub/k" {
		t.Fatalf("相对软链展开失败: got=%q err=%v", gotRel, err)
	}

	gotDot, err := osfsutil.ResolvePhysicalPathWith("/tmp/a/dotdot/token", ops)
	if err != nil || gotDot != "/sandbox/leaf/token" {
		t.Fatalf("软链内 .. 展开失败: got=%q err=%v", gotDot, err)
	}

	if _, err := osfsutil.ResolvePhysicalPathWith("/tmp/loop_a/x", ops); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("软链循环超过 40 跳期望 ErrSymlinkRejected，实际=%v", err)
	}

	// 40 跳边界合法，41 跳严格拒绝。
	chainNodes := map[string]osfsutil.PhysicalNodeProbe{"/c": {Exists: true}}
	for i := range osfsutil.MaxSymlinkHops + 1 {
		chainNodes[fmt.Sprintf("/c/l%d", i)] = osfsutil.PhysicalNodeProbe{
			Exists: true, IsLink: true, LinkTarget: fmt.Sprintf("/c/l%d", i+1),
		}
	}
	chainOps := osfsutil.PhysicalPathOps{
		Probe: func(cand string) (osfsutil.PhysicalNodeProbe, error) { return chainNodes[cand], nil },
	}
	if _, err := osfsutil.ResolvePhysicalPathWith("/c/l1", chainOps); err != nil {
		t.Fatalf("精确 40 跳应成功，实际=%v", err)
	}
	if _, err := osfsutil.ResolvePhysicalPathWith("/c/l0", chainOps); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("41 跳应返回 ErrSymlinkRejected，实际=%v", err)
	}
}

func TestResolvePhysicalPathWith_WindowsReparseSubstAndCaseFold(t *testing.T) {
	nodes := map[string]osfsutil.PhysicalNodeProbe{
		`X:\`:              {Exists: true, Canonical: `C:\Sandbox`},
		`C:\`:              {Exists: true, Canonical: `C:\`},
		`C:\PROGRA~1`:      {Exists: true, Canonical: `C:\Program Files`},
		`C:\Users`:         {Exists: true, Canonical: `C:\Users`},
		`C:\Users\junc`:    {Exists: true, IsLink: true, LinkTarget: `\??\C:\Sandbox\Pending`},
		`C:\Users\uncLink`: {Exists: true, IsLink: true, LinkTarget: `\\?\UNC\srv\share\sub`},
	}
	ops := osfsutil.PhysicalPathOps{
		IsWindows: true,
		Probe: func(cand string) (osfsutil.PhysicalNodeProbe, error) {
			return nodes[cand], nil
		},
	}

	gotSubst, err := osfsutil.ResolvePhysicalPathWith(`\\?\X:\missing\vault.key`, ops)
	if err != nil || gotSubst != `C:\Sandbox\missing\vault.key` {
		t.Fatalf("SUBST 盘符归一失败: got=%q err=%v", gotSubst, err)
	}
	gotShort, err := osfsutil.ResolvePhysicalPathWith(`C:\PROGRA~1\app\tok`, ops)
	if err != nil || gotShort != `C:\Program Files\app\tok` {
		t.Fatalf("8.3 短名归一失败: got=%q err=%v", gotShort, err)
	}
	gotJunc, err := osfsutil.ResolvePhysicalPathWith(`C:\Users\junc\secret.key`, ops)
	if err != nil || gotJunc != `C:\Sandbox\Pending\secret.key` {
		t.Fatalf("悬空 Junction 展开失败: got=%q err=%v", gotJunc, err)
	}
	gotUNC, err := osfsutil.ResolvePhysicalPathWith(`C:\Users\uncLink\f.txt`, ops)
	if err != nil || gotUNC != `\\srv\share\sub\f.txt` {
		t.Fatalf("UNC 重解析点展开失败: got=%q err=%v", gotUNC, err)
	}

	// 拒绝 NUL 字节与盘符相对路径。
	for _, bad := range []string{"", "C:rel", `\\?\C:rel`, `C:\bad` + "\x00" + "x", "relative\\path"} {
		if _, err := osfsutil.ResolvePhysicalPathWith(bad, ops); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("非法 Windows 路径 %q 期望 ErrInvalidArgument，实际=%v", bad, err)
		}
	}
}

func TestIsPhysicalPathContained_CrossPlatformMatrix(t *testing.T) {
	cases := []struct {
		name            string
		target, root    string
		caseInsensitive bool
		want            bool
	}{
		{"win_case_fold_in", `C:\Sandbox\Pending\secret.key`, `c:\sandbox`, true, true},
		{"win_similar_prefix", `C:\Sandbox2\secret.key`, `C:\Sandbox`, true, false},
		{"win_drive_root_hit", `c:\foo`, `C:\`, true, true},
		{"win_drive_root_other", `D:\foo`, `C:\`, true, false},
		{"darwin_case_fold", "/Users/Ops/key", "/users/ops", true, true},
		{"linux_case_sensitive", "/Users/Ops/key", "/users/ops", false, false},
		{"unix_root_hit", "/tmp/a", "/", false, true},
		{"unix_similar_prefix", "/tmp/ab", "/tmp/a", false, false},
		{"unix_exact_match", "/tmp/a", "/tmp/a", false, true},
	}
	for _, tc := range cases {
		if got := osfsutil.IsPhysicalPathContained(tc.target, tc.root, tc.caseInsensitive); got != tc.want {
			t.Fatalf("%s: IsPhysicalPathContained(%q, %q, %v) = %v, want %v", tc.name, tc.target, tc.root, tc.caseInsensitive, got, tc.want)
		}
	}
}
