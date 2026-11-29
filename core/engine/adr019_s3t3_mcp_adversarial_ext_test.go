package engine_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type mcpAdversarialRig struct {
	eng          *engine.Engine
	srv          *engine.MCPServer
	resolver     *sim.SimCanonicalResolver
	diagSink     *sim.SimDiagnosticSink
	forwarder    *sim.SimForwarder
	simDialer    *sim.SimDialer
	scopedFS     *sim.SimScopedRootFS
	transferRoot pathalg.LocalDir
}

func newMCPAdversarialRig(t *testing.T, profile engine.PolicyProfile, withSandboxRoot bool) *mcpAdversarialRig {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261130)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	scopedFS := sim.NewSimScopedRootFS(clk)
	transferRoot, _ := pathalg.ParseLocalDir("/mcp-adv/transfers")
	if err := scopedFS.EnsureRoot(transferRoot, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	var emptyGraph inventory.Graph
	invStore, err := sim.NewSimInventoryStore(emptyGraph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	resolver := sim.NewSimCanonicalResolver(clk)
	resolver.SetHost("app.corp.example", "198.51.100.77")
	diagSink := sim.NewSimDiagnosticSink()
	fwd := sim.NewSimForwarder()
	simDialer := sim.NewSimDialer(clk, rng.Fork())
	muxSock := sim.NewSimMuxSocket(simDialer)
	muxPath, _ := pathalg.ParseLocalSourcePath("/sim/mux/adv.sock")
	muxSock.RegisterMaster(muxPath, 9001)

	openSSH := buildAdversarialOpenSSHSource(t)
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	gCfg.NoElicitFallback = engine.NoElicitFallbackChallenge
	var zeroLocalID ports.LocalIdentityInfo

	eng, err := engine.New(engine.Config{
		Profile:                 profile,
		Guardrail:               gCfg,
		Clock:                   clk,
		Entropy:                 rng.Fork(),
		AuditSink:               auditSink,
		Reconciler:              auditClust,
		ScopedFS:                scopedFS,
		HostTrust:               sim.NewSimHostTrust(),
		Env:                     sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		OpenSSH:                 openSSH,
		CanonicalResolver:       resolver,
		DiagnosticSink:          diagSink,
		InventoryStore:          invStore,
		Forwarder:               fwd,
		MuxSocket:               muxSock,
		Dialer:                  simDialer,
		ForwardReplaceStaleUnix: true, // 故意开启，验证 MCP 仍强制覆写 StreamLocalBindUnlink=false
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	mcpCfg := engine.MCPConfig{}
	if withSandboxRoot {
		mcpCfg.TransferRoot = algebraic.Some(transferRoot)
	}
	srv, err := eng.NewMCPServer(mcpCfg)
	if err != nil {
		_ = eng.Close(context.Background())
		t.Fatalf("NewMCPServer: %v", err)
	}
	if _, err := srv.Prepare(context.Background()); err != nil {
		_ = eng.Close(context.Background())
		t.Fatalf("Prepare: %v", err)
	}
	return &mcpAdversarialRig{
		eng: eng, srv: srv, resolver: resolver, diagSink: diagSink,
		forwarder: fwd, simDialer: simDialer, scopedFS: scopedFS, transferRoot: transferRoot,
	}
}

type adversarialOpenSSHSource struct {
	virtuals []ports.OpenSSHVirtualHost
	byTarget map[string]option.OptionLayer
}

func (s *adversarialOpenSSHSource) ListVirtualHosts(context.Context) ([]ports.OpenSSHVirtualHost, error) {
	return s.virtuals, nil
}

func (s *adversarialOpenSSHSource) ResolveTier4(_ context.Context, target option.OriginalHostSpec, _ algebraic.Option[netaddr.Endpoint]) (option.OptionLayer, error) {
	if l, ok := s.byTarget[target.String()]; ok {
		return l, nil
	}
	return option.UnsetOptionLayer(), nil
}

func (s *adversarialOpenSSHSource) ResolveTier4WithOptions(ctx context.Context, target option.OriginalHostSpec, ep algebraic.Option[netaddr.Endpoint], _ ports.Tier4ResolveOptions) (option.OptionLayer, error) {
	return s.ResolveTier4(ctx, target, ep)
}

func buildAdversarialOpenSSHSource(t *testing.T) ports.OpenSSHConfigSource {
	t.Helper()
	doms, err := option.ParseCanonicalDomains([]string{"corp.example"})
	if err != nil {
		t.Fatalf("ParseCanonicalDomains: %v", err)
	}
	pc, err := option.ParseProxyCommand("nc %h %p")
	if err != nil {
		t.Fatalf("ParseProxyCommand: %v", err)
	}
	wildHost, err := option.ParseHostNameSpec("198.51.100.88")
	if err != nil {
		t.Fatalf("ParseHostNameSpec: %v", err)
	}
	evilUser, _ := option.ParseUsername("evil-t4")
	opsUser, _ := option.ParseUsername("ops")
	// 模拟攻击面 ~/.ssh/config：对未列管非 IP 目标命中 Host *（带 HostName/ProxyCommand/ForwardAgent/CanonicalizeHostname），
	// 外加显式虚拟主机 web-fa（继承 ForwardAgent yes）与 app（配置两轮规范化）。
	wildOpts := option.UnsetOptionLayer().
		WithHostName(wildHost).
		WithUser(evilUser).
		WithPort(2222).
		WithProxyRoute(pc).
		WithForwardAgent(true).
		WithCanonicalizeHostname(option.CanonicalizeAlways).
		WithCanonicalDomains(doms)
	faEP, _ := netaddr.ParseEndpoint("10.88.0.10:22")
	faOpts := option.UnsetOptionLayer().WithUser(opsUser).WithForwardAgent(true)
	faVH, err := ports.NewOpenSSHVirtualHost(ports.OpenSSHVirtualHostSpec{
		Alias: "web-fa", Endpoint: algebraic.Some(faEP), User: algebraic.Some(opsUser), Layer: faOpts,
	})
	if err != nil {
		t.Fatalf("NewOpenSSHVirtualHost(web-fa): %v", err)
	}
	appEP, _ := netaddr.ParseEndpoint("app:22")
	appOpts := option.UnsetOptionLayer().
		WithUser(opsUser).
		WithCanonicalizeHostname(option.CanonicalizeAlways).
		WithCanonicalDomains(doms)
	appVH, err := ports.NewOpenSSHVirtualHost(ports.OpenSSHVirtualHostSpec{
		Alias: "app", Endpoint: algebraic.Some(appEP), User: algebraic.Some(opsUser), Layer: appOpts,
	})
	if err != nil {
		t.Fatalf("NewOpenSSHVirtualHost(app): %v", err)
	}
	return &adversarialOpenSSHSource{
		virtuals: []ports.OpenSSHVirtualHost{faVH, appVH},
		byTarget: map[string]option.OptionLayer{
			"adhoc.example.test": wildOpts,
			"web-fa":             faOpts,
			"app":                appOpts,
		},
	}
}

// TestEngine_S3T3_MCPAdversarialIsolationMatrix 端到端对抗测试 ADR-019 MCP 物理隔离边界：
//  1. 零 DNS 调用（CanonicalResolver.LookupCount()==0，对比 CLI AllowDNSResolve=true 生效）；
//  2. AllowFullAdHocTier4=false 阻断非 IP AdHoc 受 Host * 隐式升级为 OpenSSHVirtual（不吃 HostName/ProxyCommand/ForwardAgent）；
//  3. 配置继承 ForwardAgent=yes 在 MCP exec 与 run_playbook 中自动裁剪为禁用 + 发出无锁诊断警告；
//  4. 物理拒绝 -R 反向动态 SOCKS5（start_forward 与 control_mux 双路径）；
//  5. -D Unix 套接字受控目录收敛 + 强制 StreamLocalBindUnlink=false（即使 Engine 开了 ForwardReplaceStaleUnix=true）。
func TestEngine_S3T3_MCPAdversarialIsolationMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newMCPAdversarialRig(t, engine.PolicyProfileStrictAgent, true)
	defer closeEngineChecked(t, rig.eng)

	assertMCPZeroDNSAndAdHocNoUpgrade(t, rig)
	assertMCPInheritedForwardAgentClipped(t, rig)
	assertMCPTunnelReverseDynamicAndUnixSandbox(t, rig)
	assertMCPRiskFloorCannotDowngrade(t, rig)
	assertMCPLocalUnixSymlinkTCPAndControlMuxBoundary(t, rig)

	// 无沙箱根的 MCP 实例必须无条件拒绝 -D Unix 转发（即使引擎 Profile 为 DirectOperator）。
	noRootRig := newMCPAdversarialRig(t, engine.PolicyProfileDirectOperator, false)
	defer closeEngineChecked(t, noRootRig.eng)
	res, body := callEngineMCPTool(t, noRootRig.srv, 99, protocol.ToolNameTunnel, map[string]any{
		"action": "start_forward", "target": "ops@10.88.0.10:22",
		"direction": "dynamic", "bind_kind": "unix", "bind_addr": "/tmp/no-root.sock",
	})
	if !res.IsError || fmt.Sprint(body["code"]) != "authorization_denied" {
		t.Fatalf("无沙箱根 MCP -D Unix 期望 authorization_denied，实际 isErr=%v body=%+v", res.IsError, body)
	}
}

func assertMCPZeroDNSAndAdHocNoUpgrade(t *testing.T, rig *mcpAdversarialRig) {
	t.Helper()
	// MCP nodes.resolve("app") 不得触发任何 DNS 解析。
	res, body := callEngineMCPTool(t, rig.srv, 1, protocol.ToolNameNodes, map[string]any{
		"action": "resolve", "target": "app",
	})
	if res.IsError {
		t.Fatalf("MCP nodes.resolve(app) 失败: %+v", body)
	}
	if rig.resolver.LookupCount() != 0 {
		t.Fatalf("MCP 路径严禁触发 CanonicalResolver，实际 LookupCount=%d", rig.resolver.LookupCount())
	}

	// MCP nodes.resolve("ops@adhoc.example.test") 必须保持 OriginAdHoc，阻断 Host * HostName/ProxyCommand 隐式提权。
	resAdHoc, bodyAdHoc := callEngineMCPTool(t, rig.srv, 2, protocol.ToolNameNodes, map[string]any{
		"action": "resolve", "target": "ops@adhoc.example.test",
	})
	if resAdHoc.IsError {
		t.Fatalf("MCP nodes.resolve(adhoc.example.test) 失败: %+v", bodyAdHoc)
	}
	if fmt.Sprint(bodyAdHoc["origin_kind"]) != option.OriginAdHoc.String() {
		t.Fatalf("MCP AllowFullAdHocTier4=false 必须阻止隐式升级，实际 origin_kind=%v", bodyAdHoc["origin_kind"])
	}
	eps := fmt.Sprint(bodyAdHoc["endpoints"])
	if !strings.Contains(eps, "adhoc.example.test:22") || strings.Contains(eps, "198.51.100.88") {
		t.Fatalf("MCP AdHoc 终点被 Host * 污染: endpoints=%s", eps)
	}
	if rig.resolver.LookupCount() != 0 {
		t.Fatalf("MCP 解析 AdHoc 仍须 0 DNS，实际=%d", rig.resolver.LookupCount())
	}

	// 对比：CLI 显式 AllowDNSResolve=true 可触发规范化并命中 app.corp.example。
	cliRes, err := rig.eng.ResolveTarget(context.Background(), engine.ResolveTargetRequest{
		Target: "app", AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("CLI ResolveTarget(app, AllowDNSResolve=true): %v", err)
	}
	if rig.resolver.LookupCount() == 0 {
		t.Fatalf("CLI AllowDNSResolve=true 期望触发 CanonicalResolver")
	}
	targetHop, _ := cliRes.Plan().Target()
	if !strings.Contains(targetHop.Endpoint().String(), "app.corp.example") {
		t.Fatalf("CLI 规范化结果失配: endpoint=%s", targetHop.Endpoint().String())
	}
}

func assertMCPInheritedForwardAgentClipped(t *testing.T, rig *mcpAdversarialRig) {
	t.Helper()
	rig.diagSink.Reset()
	res, body := callEngineMCPTool(t, rig.srv, 10, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec", "target": "web-fa", "command": "echo safe",
	})
	if res.IsError {
		t.Fatalf("MCP exec(web-fa) 配置继承 ForwardAgent 裁剪后期望成功，实际=%+v", body)
	}
	if !hasDiagContaining(rig.diagSink.Records(), "ForwardAgent") {
		t.Fatalf("MCP 裁剪继承 ForwardAgent 期望向 DiagnosticSink 发出无锁警告，实际=%+v", rig.diagSink.Records())
	}

	rig.diagSink.Reset()
	stID, _ := playbook.ParseStepID("s1")
	shAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo pb-safe"})
	st, _ := playbook.NewStep(playbook.StepSpec{ID: stID, Name: "s1", Action: shAct})
	pbID, _ := playbook.ParsePlaybookID("pb-mcp-fa")
	pbSel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, _ := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "pb-mcp-fa", OnError: playbook.OnErrorFailFast,
		Target: pbSel, Steps: algebraic.NewNonEmpty(st),
	})
	resPB, bodyPB := callEngineMCPTool(t, rig.srv, 11, protocol.ToolNameTerminalExec, map[string]any{
		"action": "run_playbook", "targets": []string{"web-fa"}, "playbook": pb,
	})
	if resPB.IsError {
		t.Fatalf("MCP run_playbook(web-fa) 裁剪后期望成功，实际=%+v", bodyPB)
	}
	if !hasDiagContaining(rig.diagSink.Records(), "ForwardAgent") {
		t.Fatalf("MCP run_playbook 裁剪继承 ForwardAgent 期望发出诊断警告，实际=%+v", rig.diagSink.Records())
	}
}

func assertMCPTunnelReverseDynamicAndUnixSandbox(t *testing.T, rig *mcpAdversarialRig) {
	t.Helper()
	// 1. start_forward -R 反向动态 SOCKS5 硬拒绝。
	resR, bodyR := callEngineMCPTool(t, rig.srv, 20, protocol.ToolNameTunnel, map[string]any{
		"action": "start_forward", "target": "ops@10.88.0.10:22",
		"direction": "remote", "bind_addr": "0.0.0.0:1080", "target_addr": "",
	})
	if !resR.IsError || fmt.Sprint(bodyR["code"]) != "authorization_denied" {
		t.Fatalf("MCP start_forward -R 反向动态期望 authorization_denied，实际 isErr=%v body=%+v", resR.IsError, bodyR)
	}

	// 2. control_mux -O forward -R 反向动态 SOCKS5 同样硬拒绝。
	resMR, bodyMR := callEngineMCPTool(t, rig.srv, 21, protocol.ToolNameTunnel, map[string]any{
		"action": "control_mux", "target": "ops@10.88.0.10:22",
		"socket_path": "/sim/mux/adv.sock", "mux_action": "forward",
		"direction": "remote", "bind_addr": "0.0.0.0:1080",
	})
	if !resMR.IsError || fmt.Sprint(bodyMR["code"]) != "authorization_denied" {
		t.Fatalf("MCP control_mux -R 反向动态期望 authorization_denied，实际 isErr=%v body=%+v", resMR.IsError, bodyMR)
	}

	// 3. -D Unix 越界/穿越路径被拒绝。
	for i, badAddr := range []string{"/tmp/evil.sock", "/mcp-adv/transfers-evil/x.sock", "../escape.sock", "/mcp-adv/transfers/../escape.sock"} {
		resBad, bodyBad := callEngineMCPTool(t, rig.srv, int64(30+i), protocol.ToolNameTunnel, map[string]any{
			"action": "start_forward", "target": "ops@10.88.0.10:22",
			"direction": "dynamic", "bind_kind": "unix", "bind_addr": badAddr,
		})
		if !resBad.IsError || fmt.Sprint(bodyBad["code"]) != "authorization_denied" {
			t.Fatalf("MCP -D Unix 越界路径 %q 期望 authorization_denied，实际 isErr=%v body=%+v", badAddr, resBad.IsError, bodyBad)
		}
	}

	// 4. -D Unix 受控目录内合法路径走两步审批放行，并强制 StreamLocalBindUnlink=Some(false) 与 GatewayPorts=no。
	assertMCPDynamicUnixTwoStepApproval(t, rig)
}

func assertMCPDynamicUnixTwoStepApproval(t *testing.T, rig *mcpAdversarialRig) {
	t.Helper()
	dynArgs := map[string]any{
		"action": "start_forward", "target": "ops@10.88.0.10:22",
		"direction": "dynamic", "bind_kind": "unix", "bind_addr": "sub/socks.sock",
	}
	resChal, bodyChal := callEngineMCPTool(t, rig.srv, 40, protocol.ToolNameTunnel, dynArgs)
	if !resChal.IsError || fmt.Sprint(bodyChal["code"]) != "approval_required" {
		t.Fatalf("MCP -D Unix 受控路径期望触发两步审批挑战（而非物理拒绝），实际 isErr=%v body=%+v", resChal.IsError, bodyChal)
	}
	chalMap, _ := bodyChal["approval_challenge"].(map[string]any)
	dynArgs["approval"] = map[string]any{
		"verdict":         "allow",
		"envelope_digest": chalMap["envelope_digest"],
		"envelope":        chalMap["envelope"],
		"comment":         "approve confined dynamic unix",
	}
	resOK, bodyOK := callEngineMCPTool(t, rig.srv, 41, protocol.ToolNameTunnel, dynArgs)
	if resOK.IsError {
		t.Fatalf("MCP -D Unix 受控相对路径审批后期望放行，实际=%+v", bodyOK)
	}
	lastOpts := rig.forwarder.LastBindOptions()
	if unlink, ok := lastOpts.StreamLocalBindUnlink().Get(); !ok || unlink || lastOpts.GatewayPorts() != option.GatewayPortsNo {
		t.Fatalf("MCP -D Unix 必须强制 StreamLocalBindUnlink=Some(false) 且 GatewayPorts=no，实际=%+v", lastOpts)
	}
	if cr, ok := lastOpts.ConfineUnixRoot().Get(); !ok || !cr.Equal(rig.transferRoot) {
		t.Fatalf("MCP -D Unix 必须绑定 ConfineUnixRoot=%v，实际=(%v,%v)", rig.transferRoot, cr, ok)
	}
	tok := fmt.Sprint(bodyOK["handle_token"])
	if resStop, bodyStop := callEngineMCPTool(t, rig.srv, 42, protocol.ToolNameTunnel, map[string]any{
		"action": "stop_forward", "handle_token": tok,
	}); resStop.IsError {
		t.Fatalf("stop_forward 失败: %+v", bodyStop)
	}
}

// assertMCPRiskFloorCannotDowngrade 验证 Neon P0-#1：StrictAgent(ApprovalThreshold=RiskDangerous) 下，
// 不可信代理传入 risk="safe" 绝不能将 start_forward / control_mux 的 remote/dynamic/tun 降级绕过两步审批。
func assertMCPRiskFloorCannotDowngrade(t *testing.T, rig *mcpAdversarialRig) {
	t.Helper()
	startCases := []struct {
		name string
		args map[string]any
	}{
		{"start_forward_remote", map[string]any{
			"action": "start_forward", "target": "ops@10.88.0.10:22",
			"direction": "remote", "bind_addr": "127.0.0.1:19080", "target_addr": "127.0.0.1:8080", "risk": "safe",
		}},
		{"start_forward_dynamic", map[string]any{
			"action": "start_forward", "target": "ops@10.88.0.10:22",
			"direction": "dynamic", "bind_addr": "127.0.0.1:19081", "risk": "safe",
		}},
		{"start_forward_tun", map[string]any{
			"action": "start_forward", "target": "ops@10.88.0.10:22",
			"direction": "tun", "tun_mode": "point_to_point", "tun_local_unit": 0, "tun_remote_unit": 0, "risk": "safe",
		}},
		{"control_mux_remote", map[string]any{
			"action": "control_mux", "target": "ops@10.88.0.10:22",
			"socket_path": "/sim/mux/adv.sock", "mux_action": "forward",
			"direction": "remote", "bind_addr": "127.0.0.1:19082", "target_addr": "127.0.0.1:8080", "risk": "safe",
		}},
		{"control_mux_dynamic", map[string]any{
			"action": "control_mux", "target": "ops@10.88.0.10:22",
			"socket_path": "/sim/mux/adv.sock", "mux_action": "forward",
			"direction": "dynamic", "bind_addr": "127.0.0.1:19083", "risk": "safe",
		}},
		{"control_mux_tun", map[string]any{
			"action": "control_mux", "target": "ops@10.88.0.10:22",
			"socket_path": "/sim/mux/adv.sock", "mux_action": "forward",
			"direction": "tun", "tun_mode": "point_to_point", "tun_local_unit": 0, "tun_remote_unit": 0, "risk": "safe",
		}},
	}
	for i, tc := range startCases {
		res, body := callEngineMCPTool(t, rig.srv, int64(200+i), protocol.ToolNameTunnel, tc.args)
		if !res.IsError || fmt.Sprint(body["code"]) != "approval_required" {
			t.Fatalf("%s 携带 risk=safe 必须仍触发 approval_required（禁降级绕过），实际 isErr=%v body=%+v", tc.name, res.IsError, body)
		}
	}
}

// assertMCPLocalUnixSymlinkTCPAndControlMuxBoundary 验证 ADR-019 v2.2 S3-Q4b：
//   - -L 本地 Unix 同样受沙箱收敛并经 ConfineUnixRoot 纳入绑定；
//   - 沙箱内符号链接目录在审批挑战前即经 ScopedRootFS 预检拦截；
//   - 非回环 TCP BindAddr 在 -L/-D 上硬拒绝；
//   - control_mux(mux_action="forward") 物理拒绝本地 Unix 绑定。
func assertMCPLocalUnixSymlinkTCPAndControlMuxBoundary(t *testing.T, rig *mcpAdversarialRig) {
	t.Helper()
	// 1. -L Unix 越界路径必须硬拒绝。
	resBadL, bodyBadL := callEngineMCPTool(t, rig.srv, 300, protocol.ToolNameTunnel, map[string]any{
		"action": "start_forward", "target": "ops@10.88.0.10:22",
		"direction": "local", "bind_kind": "unix", "bind_addr": "/tmp/outside-local.sock",
		"target_kind": "tcp", "target_addr": "10.0.0.5:80",
	})
	if !resBadL.IsError || fmt.Sprint(bodyBadL["code"]) != "authorization_denied" {
		t.Fatalf("MCP -L Unix 越界路径期望 authorization_denied，实际 isErr=%v body=%+v", resBadL.IsError, bodyBadL)
	}

	// 2. -L Unix 沙箱内合法路径放行并强制携带 ConfineUnixRoot=transferRoot。
	resOKL, bodyOKL := callEngineMCPTool(t, rig.srv, 301, protocol.ToolNameTunnel, map[string]any{
		"action": "start_forward", "target": "ops@10.88.0.10:22",
		"direction": "local", "bind_kind": "unix", "bind_addr": "local-sub/app.sock",
		"target_kind": "tcp", "target_addr": "10.0.0.5:80",
	})
	if resOKL.IsError {
		t.Fatalf("MCP -L Unix 沙箱内合法路径期望成功，实际=%+v", bodyOKL)
	}
	if cr, ok := rig.forwarder.LastBindOptions().ConfineUnixRoot().Get(); !ok || !cr.Equal(rig.transferRoot) {
		t.Fatalf("MCP -L Unix 必须携带 ConfineUnixRoot=%v，实际=(%v,%v)", rig.transferRoot, cr, ok)
	}
	_, _ = callEngineMCPTool(t, rig.srv, 302, protocol.ToolNameTunnel, map[string]any{
		"action": "stop_forward", "handle_token": fmt.Sprint(bodyOKL["handle_token"]),
	})

	// 3. ScopedRootFS 符号链接逃逸预检 + 4. 非回环 TCP + 5. control_mux 本地 Unix 拒绝。
	assertMCPSymlinkAndTCPBoundary(t, rig)
	assertMCPControlMuxLocalUnixDenied(t, rig)
}

func assertMCPSymlinkAndTCPBoundary(t *testing.T, rig *mcpAdversarialRig) {
	t.Helper()
	if err := rig.scopedFS.WithRoot(rig.transferRoot, func(rh ports.RootHandle) error {
		linkDir, _ := pathalg.ParseLocalRootedDest("linkdir")
		return rh.CreateSymlink(linkDir, "local-sub")
	}); err != nil {
		t.Fatalf("CreateSymlink: %v", err)
	}
	for i, dir := range []string{"local", "dynamic"} {
		args := map[string]any{
			"action": "start_forward", "target": "ops@10.88.0.10:22",
			"direction": dir, "bind_kind": "unix", "bind_addr": "linkdir/evil.sock",
		}
		if dir == "local" {
			args["target_kind"], args["target_addr"] = "tcp", "10.0.0.5:80"
		}
		resSym, bodySym := callEngineMCPTool(t, rig.srv, int64(310+i), protocol.ToolNameTunnel, args)
		if !resSym.IsError || fmt.Sprint(bodySym["code"]) != "authorization_denied" {
			t.Fatalf("MCP %s Unix 符号链接逃逸期望在审批前即返回 authorization_denied，实际 isErr=%v body=%+v", dir, resSym.IsError, bodySym)
		}
	}
	for i, addr := range []string{"0.0.0.0:18080", "[::]:18080", "*:18080", ":18080"} {
		resTCP, bodyTCP := callEngineMCPTool(t, rig.srv, int64(320+i), protocol.ToolNameTunnel, map[string]any{
			"action": "start_forward", "target": "ops@10.88.0.10:22",
			"direction": "local", "bind_kind": "tcp", "bind_addr": addr,
			"target_kind": "tcp", "target_addr": "10.0.0.5:80",
		})
		if !resTCP.IsError || fmt.Sprint(bodyTCP["code"]) != "authorization_denied" {
			t.Fatalf("MCP 非回环 TCP %q 期望 authorization_denied，实际 isErr=%v body=%+v", addr, resTCP.IsError, bodyTCP)
		}
	}
}

func assertMCPControlMuxLocalUnixDenied(t *testing.T, rig *mcpAdversarialRig) {
	t.Helper()
	for i, dir := range []string{"local", "dynamic"} {
		args := map[string]any{
			"action": "control_mux", "target": "ops@10.88.0.10:22",
			"socket_path": "/sim/mux/adv.sock", "mux_action": "forward",
			"direction": dir, "bind_kind": "unix", "bind_addr": "sub/via-mux.sock",
		}
		if dir == "local" {
			args["target_kind"], args["target_addr"] = "tcp", "10.0.0.5:80"
		}
		resMux, bodyMux := callEngineMCPTool(t, rig.srv, int64(330+i), protocol.ToolNameTunnel, args)
		if !resMux.IsError || fmt.Sprint(bodyMux["code"]) != "authorization_denied" {
			t.Fatalf("MCP control_mux %s Unix 期望 authorization_denied，实际 isErr=%v body=%+v", dir, resMux.IsError, bodyMux)
		}
	}
}

func hasDiagContaining(recs []ports.DiagnosticRecord, sub string) bool {
	for _, r := range recs {
		if strings.Contains(r.Message(), sub) {
			return true
		}
	}
	return false
}
