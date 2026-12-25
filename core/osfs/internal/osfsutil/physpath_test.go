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

	for _, bad := range []string{"", "C:rel", `\\?\C:rel`, `C:\bad` + "\x00" + "x", "relative\\path"} {
		if _, err := osfsutil.ResolvePhysicalPathWith(bad, ops); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("非法 Windows 路径 %q 期望 ErrInvalidArgument，实际=%v", bad, err)
		}
	}
}

func TestIsUnmappableWin32LinkTarget_RejectsNTDeviceAndGlobalRoot(t *testing.T) {
	unmappable := []string{
		"",
		`Volume{12345678-1234-1234-1234-1234567890ab}\`,
		`\??\Volume{12345678-1234-1234-1234-1234567890ab}\vault.key`,
		`\??\GLOBALROOT\Device\HarddiskVolume1\Users\ops\vault.key`,
		`\\?\GLOBALROOT\Device\HarddiskVolume1\vault.key`,
		`GLOBALROOT\Device\HarddiskVolume1\vault.key`,
		`\Device\HarddiskVolume1\Users\ops\vault.key`,
		`\??\Device\HarddiskVolume1\vault.key`,
		`Device\HarddiskVolume1\vault.key`,
		`\GLOBALROOT\Device\HarddiskVolume1\vault.key`,
		`\Volume{12345678-1234-1234-1234-1234567890ab}\vault.key`,
		`\DosDevices\C:\Users\ops\vault.key`,
		`\\?\Global??\C:\Users\ops\vault.key`,
		`\??\GLOBAL\C:\Users\ops\vault.key`,
		`//?/Volume{12345678-1234-1234-1234-1234567890ab}/vault.key`,
		`\\.\PhysicalDrive0`,
	}
	for _, target := range unmappable {
		if !osfsutil.IsUnmappableWin32LinkTarget(target) {
			t.Fatalf("重解析目标 %q 必须被判定为不可映射", target)
		}
		nodes := map[string]osfsutil.PhysicalNodeProbe{
			`C:\`:         {Exists: true, Canonical: `C:\`},
			`C:\out`:      {Exists: true, Canonical: `C:\out`},
			`C:\out\link`: {Exists: true, IsLink: true, LinkTarget: target},
		}
		ops := osfsutil.PhysicalPathOps{
			IsWindows: true,
			Probe:     func(cand string) (osfsutil.PhysicalNodeProbe, error) { return nodes[cand], nil },
		}
		if _, err := osfsutil.ResolvePhysicalPathWith(`C:\out\link\secret`, ops); !errors.Is(err, ports.ErrSymlinkRejected) {
			t.Fatalf("不可映射重解析目标 %q 期望 ports.ErrSymlinkRejected，实际=%v", target, err)
		}
	}
	mappable := []string{
		`\??\C:\Sandbox\Pending`,
		`\\?\UNC\srv\share\sub`,
		`..\sandbox\sub`,
		`\Sandbox\sub`,
	}
	for _, target := range mappable {
		if osfsutil.IsUnmappableWin32LinkTarget(target) {
			t.Fatalf("合法重解析目标 %q 不应被误判为不可映射", target)
		}
	}
}

func TestJoinAbsPhysicalRaw_PreservesParentSegmentsWithoutClean(t *testing.T) {
	unixCWD := func() (string, error) { return "/work/outside", nil }
	if got, err := osfsutil.JoinAbsPhysicalRaw("/outside/link/../vault.key", unixCWD, false); err != nil || got != "/outside/link/../vault.key" {
		t.Fatalf("Unix 绝对路径严禁预 Clean: got=%q err=%v", got, err)
	}
	if got, err := osfsutil.JoinAbsPhysicalRaw("link/../vault.key", unixCWD, false); err != nil || got != "/work/outside/link/../vault.key" {
		t.Fatalf("Unix 相对路径拼接严禁预 Clean: got=%q err=%v", got, err)
	}

	winCWD := func() (string, error) { return `C:\work\outside`, nil }
	for _, tc := range []struct {
		raw, want string
	}{
		{`C:\outside\link\..\vault.key`, `C:\outside\link\..\vault.key`},
		{`\\?\C:\outside\link\..\vault.key`, `\\?\C:\outside\link\..\vault.key`},
		{`\??\C:\outside\link\..\vault.key`, `\??\C:\outside\link\..\vault.key`},
		{`\\srv\share\link\..\vault.key`, `\\srv\share\link\..\vault.key`},
		{`\outside\link\..\vault.key`, `C:\outside\link\..\vault.key`},
		{`link\..\vault.key`, `C:\work\outside\link\..\vault.key`},
	} {
		if got, err := osfsutil.JoinAbsPhysicalRaw(tc.raw, winCWD, true); err != nil || got != tc.want {
			t.Fatalf("Windows JoinAbsPhysicalRaw(%q) = (%q, %v), want %q", tc.raw, got, err, tc.want)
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
		{"win_kelvin_sign_no_fold", "C:\\\u212A\\evil", `C:\k`, true, false},
		{"win_long_s_no_fold", "C:\\\u017Fandbox\\evil", `C:\sandbox`, true, false},
		{"darwin_kelvin_sign_no_fold", "/Users/\u212A/evil", "/Users/k", true, false},
	}
	for _, tc := range cases {
		if got := osfsutil.IsPhysicalPathContained(tc.target, tc.root, tc.caseInsensitive); got != tc.want {
			t.Fatalf("%s: IsPhysicalPathContained(%q, %q, %v) = %v, want %v", tc.name, tc.target, tc.root, tc.caseInsensitive, got, tc.want)
		}
	}
}
