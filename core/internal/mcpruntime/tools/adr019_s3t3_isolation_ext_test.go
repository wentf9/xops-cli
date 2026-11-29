package tools_test

import (
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestMCPTools_S3T3_ForwardPolicyAndCLIOptionsIsolation 验证 toolutil 层的 MCP 隧道物理隔离护栏（ADR-019 v2.2 S3-Q4b）：
//   - 物理拒绝 -R 反向动态 SOCKS5（ForwardRemote + 无目标）；
//   - -D 与 -L 本地 Unix 套接字转发均严守受控沙箱目录收敛并返还 ConfineUnixRoot/RelDest；
//   - -L 与 -D 本地 TCP 绑定仅允许回环（127.0.0.0/8、::1、localhost），拒绝 "" / "*" / 0.0.0.0 / :: / 非回环地址；
//   - control_mux（mux_action="forward"）物理拒绝 -L/-D 本地 Unix 套接字绑定；
//   - VerifyMCPUnixPathNoSymlink 经 ScopedRootFS（0 OperatorReadFS）阻断沙箱内符号链接祖先与叶节点逃逸；
//   - ValidateMCPCLIOptions 物理拦截显式 ForwardAgent / ForkAfterAuthentication / PermitLocalCommand / LocalCommand。
func TestMCPTools_S3T3_ForwardPolicyAndCLIOptionsIsolation(t *testing.T) {
	transferRoot, err := pathalg.ParseLocalDir("/mcp-sandbox/transfers")
	if err != nil {
		t.Fatalf("ParseLocalDir transfer: %v", err)
	}
	artifactRoot, err := pathalg.ParseLocalDir("/mcp-sandbox/artifacts")
	if err != nil {
		t.Fatalf("ParseLocalDir artifact: %v", err)
	}
	rootOpt := algebraic.Some(transferRoot)
	artOpt := algebraic.Some(artifactRoot)
	noneRoot := algebraic.None[pathalg.LocalDir]()

	// 1. -R 反向动态 SOCKS5 必须经 ParseForwardSpec 合法识别并在 EnforceMCPForwardPolicy 硬拒绝。
	revDyn, err := toolutil.ParseForwardSpec(toolutil.ForwardSpecInput{
		Direction: "remote", BindAddr: "0.0.0.0:1080",
	})
	if err != nil || !revDyn.IsReverseDynamic() {
		t.Fatalf("ParseForwardSpec(-R 反向动态) 失败: spec=%+v err=%v", revDyn, err)
	}
	if _, err := toolutil.EnforceMCPForwardPolicy(revDyn, false, rootOpt, artOpt); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("-R 反向动态期望 ErrAuthorizationDenied+ErrUnsupported，实际=%v", err)
	}

	// 2. -D 与 -L 本地 Unix 套接字沙箱收敛矩阵（含 control_mux forward 物理拒绝）。
	assertMCPLocalUnixMatrix(t, "dynamic", "", "", transferRoot, artifactRoot, rootOpt, artOpt, noneRoot)
	assertMCPLocalUnixMatrix(t, "local", "tcp", "10.0.0.5:80", transferRoot, artifactRoot, rootOpt, artOpt, noneRoot)

	// 3. -L 与 -D 本地 TCP 回环约束矩阵。
	assertMCPLocalTCPLoopbackMatrix(t, rootOpt, artOpt)

	// 4. ScopedRootFS 软链逃逸预检矩阵。
	assertMCPSymlinkPreCheck(t, transferRoot)

	// 5. MCP 绑定选项强制 GatewayPorts=no、StreamLocalBindUnlink=Some(false) 并绑定 ConfineUnixRoot。
	bindOpts, err := toolutil.MCPForwardBindOptions(rootOpt)
	if err != nil || !bindOpts.IsValid() || bindOpts.GatewayPorts() != option.GatewayPortsNo {
		t.Fatalf("MCPForwardBindOptions GatewayPorts 失配: opts=%+v err=%v", bindOpts, err)
	}
	if unlink, ok := bindOpts.StreamLocalBindUnlink().Get(); !ok || unlink {
		t.Fatalf("MCPForwardBindOptions 必须强制 StreamLocalBindUnlink=Some(false)，实际=(%v,%v)", unlink, ok)
	}
	if cr, ok := bindOpts.ConfineUnixRoot().Get(); !ok || !cr.Equal(transferRoot) {
		t.Fatalf("MCPForwardBindOptions 必须透传 ConfineUnixRoot，实际=(%v,%v)", cr, ok)
	}

	// 6. ValidateMCPCLIOptions 物理拒绝显式高危 SSH 选项。
	assertMCPCLIOptionsReject(t)
}

func assertMCPLocalUnixMatrix(
	t *testing.T,
	dir, targetKind, targetAddr string,
	transferRoot, artifactRoot pathalg.LocalDir,
	rootOpt, artOpt, noneRoot algebraic.Option[pathalg.LocalDir],
) {
	t.Helper()
	assertMCPLocalUnixBadCases(t, dir, targetKind, targetAddr, rootOpt, artOpt, noneRoot)
	assertMCPLocalUnixGoodCases(t, dir, targetKind, targetAddr, transferRoot, artifactRoot, rootOpt, artOpt)
}

func assertMCPLocalUnixBadCases(
	t *testing.T,
	dir, targetKind, targetAddr string,
	rootOpt, artOpt, noneRoot algebraic.Option[pathalg.LocalDir],
) {
	t.Helper()
	bareSlash, _ := pathalg.ParseLocalDir("/")
	bareDot, _ := pathalg.ParseLocalDir(".")
	badCases := []struct {
		name string
		addr string
		tr   algebraic.Option[pathalg.LocalDir]
		ar   algebraic.Option[pathalg.LocalDir]
	}{
		{"NoRootConfigured", "/mcp-sandbox/transfers/a.sock", noneRoot, noneRoot},
		{"BareSlashRootRejected", "/tmp/a.sock", algebraic.Some(bareSlash), noneRoot},
		{"BareDotRootRejected", "sub/a.sock", algebraic.Some(bareDot), noneRoot},
		{"OutsideRoot", "/tmp/escape.sock", rootOpt, artOpt},
		{"SiblingPrefixBypass", "/mcp-sandbox/transfers-evil/a.sock", rootOpt, artOpt},
		{"ExactRootNotFile", "/mcp-sandbox/transfers", rootOpt, artOpt},
		{"RelativeTraversal", "../escape.sock", rootOpt, artOpt},
		{"AbsTraversal", "/mcp-sandbox/transfers/../escape.sock", rootOpt, artOpt},
	}
	for _, tc := range badCases {
		spec, err := toolutil.ParseForwardSpec(toolutil.ForwardSpecInput{
			Direction: dir, BindKind: "unix", BindAddr: tc.addr, TargetKind: targetKind, TargetAddr: targetAddr,
		})
		if err != nil {
			continue
		}
		if _, err := toolutil.EnforceMCPForwardPolicy(spec, false, tc.tr, tc.ar); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("dir=%s 用例 %s(%q) 期望 ErrAuthorizationDenied+ErrUnsupported，实际=%v", dir, tc.name, tc.addr, err)
		}
	}
}

func assertMCPLocalUnixGoodCases(
	t *testing.T,
	dir, targetKind, targetAddr string,
	transferRoot, artifactRoot pathalg.LocalDir,
	rootOpt, artOpt algebraic.Option[pathalg.LocalDir],
) {
	t.Helper()
	goodCases := []struct {
		addr     string
		want     string
		wantRoot pathalg.LocalDir
		wantRel  string
	}{
		{"/mcp-sandbox/transfers/sub/d.sock", "/mcp-sandbox/transfers/sub/d.sock", transferRoot, "sub/d.sock"},
		{"/mcp-sandbox/artifacts/socks.sock", "/mcp-sandbox/artifacts/socks.sock", artifactRoot, "socks.sock"},
		{"rel/socks.sock", "/mcp-sandbox/transfers/rel/socks.sock", transferRoot, "rel/socks.sock"},
	}
	for _, tc := range goodCases {
		spec, err := toolutil.ParseForwardSpec(toolutil.ForwardSpecInput{
			Direction: dir, BindKind: "unix", BindAddr: tc.addr, TargetKind: targetKind, TargetAddr: targetAddr,
		})
		if err != nil {
			t.Fatalf("ParseForwardSpec(%s,%q): %v", dir, tc.addr, err)
		}
		res, err := toolutil.EnforceMCPForwardPolicy(spec, false, rootOpt, artOpt)
		if err != nil || res.Spec.BindAddr() != tc.want || res.Spec.TargetAddr() != targetAddr {
			t.Fatalf("合法受控 %s Unix %q 期望 %q -> %q，实际=(%q -> %q, %v)", dir, tc.addr, tc.want, targetAddr, res.Spec.BindAddr(), res.Spec.TargetAddr(), err)
		}
		if cr, ok := res.ConfineUnixRoot.Get(); !ok || !cr.Equal(tc.wantRoot) {
			t.Fatalf("dir=%s %q ConfineUnixRoot 失配: got=(%v,%v) want=%v", dir, tc.addr, cr, ok, tc.wantRoot)
		}
		if rel, ok := res.RelDest.Get(); !ok || rel.String() != tc.wantRel {
			t.Fatalf("dir=%s %q RelDest 失配: got=(%v,%v) want=%q", dir, tc.addr, rel, ok, tc.wantRel)
		}
		// control_mux forward 必须物理拒绝任何本地 Unix 绑定（即使位于沙箱根内）。
		if _, err := toolutil.EnforceMCPForwardPolicy(spec, true, rootOpt, artOpt); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("control_mux forward %s Unix 必须被物理拒绝，实际=%v", dir, err)
		}
	}
}

func assertMCPLocalTCPLoopbackMatrix(t *testing.T, rootOpt, artOpt algebraic.Option[pathalg.LocalDir]) {
	t.Helper()
	assertMCPLocalTCPForDirection(t, "local", "tcp", "10.0.0.5:80", rootOpt, artOpt)
	assertMCPLocalTCPForDirection(t, "dynamic", "", "", rootOpt, artOpt)
}

func assertMCPLocalTCPForDirection(t *testing.T, dir, tKind, tAddr string, rootOpt, artOpt algebraic.Option[pathalg.LocalDir]) {
	t.Helper()
	for _, addr := range []string{":18080", "*:18080", "0.0.0.0:18080", "[::]:18080", "10.0.0.1:18080", "example.com:18080"} {
		spec, err := toolutil.ParseForwardSpec(toolutil.ForwardSpecInput{
			Direction: dir, BindKind: "tcp", BindAddr: addr, TargetKind: tKind, TargetAddr: tAddr,
		})
		if err != nil {
			continue
		}
		if _, err := toolutil.EnforceMCPForwardPolicy(spec, false, rootOpt, artOpt); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("非回环 TCP %s %q 期望 ErrAuthorizationDenied+ErrUnsupported，实际=%v", dir, addr, err)
		}
	}
	for _, addr := range []string{"127.0.0.1:18080", "127.0.0.2:18080", "[::1]:18080", "localhost:18080"} {
		spec, err := toolutil.ParseForwardSpec(toolutil.ForwardSpecInput{
			Direction: dir, BindKind: "tcp", BindAddr: addr, TargetKind: tKind, TargetAddr: tAddr,
		})
		if err != nil {
			t.Fatalf("ParseForwardSpec(%s,%q): %v", dir, addr, err)
		}
		res, err := toolutil.EnforceMCPForwardPolicy(spec, false, rootOpt, artOpt)
		if err != nil || res.Spec.BindAddr() != addr || res.ConfineUnixRoot.IsSome() {
			t.Fatalf("合法回环 TCP %s %q 期望放行且 ConfineUnixRoot=None，实际=(%+v, %v)", dir, addr, res, err)
		}
	}
}

func assertMCPSymlinkPreCheck(t *testing.T, transferRoot pathalg.LocalDir) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	sfs := sim.NewSimScopedRootFS(clk)
	if err := sfs.EnsureRoot(transferRoot, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	if err := sfs.WithRoot(transferRoot, func(rh ports.RootHandle) error {
		subDir, _ := pathalg.ParseLocalRootedDest("clean")
		if err := rh.MkdirAll(subDir, 0o700); err != nil {
			return err
		}
		linkAnc, _ := pathalg.ParseLocalRootedDest("escape_dir")
		if err := rh.CreateSymlink(linkAnc, "clean"); err != nil {
			return err
		}
		linkLeaf, _ := pathalg.ParseLocalRootedDest("clean/leaf.sock")
		return rh.CreateSymlink(linkLeaf, "target.sock")
	}); err != nil {
		t.Fatalf("setup sim symlinks: %v", err)
	}

	okRel, _ := pathalg.ParseLocalRootedDest("clean/new/ok.sock")
	if err := toolutil.VerifyMCPUnixPathNoSymlink(sfs, transferRoot, okRel); err != nil {
		t.Fatalf("干净目录新套接字应放行，实际=%v", err)
	}
	for _, bad := range []string{"escape_dir/a.sock", "escape_dir/nested/a.sock", "clean/leaf.sock"} {
		rel, _ := pathalg.ParseLocalRootedDest(bad)
		if err := toolutil.VerifyMCPUnixPathNoSymlink(sfs, transferRoot, rel); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, ports.ErrSymlinkRejected) {
			t.Fatalf("软链路径 %q 期望 ErrAuthorizationDenied+ErrSymlinkRejected，实际=%v", bad, err)
		}
	}
}

func assertMCPCLIOptionsReject(t *testing.T) {
	t.Helper()
	if err := toolutil.ValidateMCPCLIOptions(option.UnsetOptionLayer()); err != nil {
		t.Fatalf("空 CLIOptions 应放行，实际=%v", err)
	}
	if err := toolutil.ValidateMCPCLIOptions(option.UnsetOptionLayer().WithForwardAgentSpec(option.DisabledForwardAgent())); err != nil {
		t.Fatalf("显式禁用 ForwardAgent 应放行，实际=%v", err)
	}
	lc, err := option.NewLocalSanitizedCmd("/usr/bin/true")
	if err != nil {
		t.Fatalf("NewLocalSanitizedCmd: %v", err)
	}
	rejected := []option.OptionLayer{
		option.UnsetOptionLayer().WithForwardAgent(true),
		option.UnsetOptionLayer().WithForkAfterAuthentication(true),
		option.UnsetOptionLayer().WithPermitLocalCommand(true),
		option.UnsetOptionLayer().WithLocalCommand(lc),
	}
	for i, opts := range rejected {
		if err := toolutil.ValidateMCPCLIOptions(opts); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("非法 MCP CLIOptions[%d] 期望 ErrAuthorizationDenied+ErrUnsupported，实际=%v", i, err)
		}
	}
}
