package engine_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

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
	resolver     *sim.SimDNSResolver
	diagSink     *sim.SimDiagnosticSink
	forwarder    *sim.SimForwarder
	simDialer    *sim.SimDialer
	fileImporter *sim.SimFileFormatImporter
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
	invStore, adHocRules := buildAdversarialManagedAndAdHocRules(t)
	fileImporter := sim.NewSimFileFormatImporter("openssh")
	rootImportPath, _ := pathalg.ParseLocalSourcePath("/sim/ssh/config")
	subImportPath, _ := pathalg.ParseLocalSourcePath("/sim/ssh/conf.d/prod.conf")
	_ = fileImporter.PutFile(rootImportPath, []byte("include /sim/ssh/conf.d/prod.conf\nimp-root,10.89.0.1,22,ops\n"))
	_ = fileImporter.PutFile(subImportPath, []byte("imp-sub,10.89.0.2,22,ops\n"))

	resolver := sim.NewSimDNSResolver(clk)
	resolver.SetHost("app.corp.example", "198.51.100.77")
	diagSink := sim.NewSimDiagnosticSink()
	fwd := sim.NewSimForwarder()
	simDialer := sim.NewSimDialer(clk, rng.Fork())
	muxSock := sim.NewSimMuxSocket(simDialer)
	muxPath, _ := pathalg.ParseLocalSourcePath("/sim/mux/adv.sock")
	muxSock.RegisterMaster(muxPath, 9001)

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
		AllowAdHocRules:         true, // 故意开启，验证 MCP 仍经 ForMCPSandbox() 物理禁用 AdHocRules
		AdHocRules:              adHocRules,
		Importers:               []ports.FormatImporter{fileImporter},
		DNSResolver:             resolver,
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
		forwarder: fwd, simDialer: simDialer, fileImporter: fileImporter,
		scopedFS: scopedFS, transferRoot: transferRoot,
	}
}

func buildAdversarialManagedAndAdHocRules(t *testing.T) (*sim.SimInventoryStore, inventory.AdHocRuleSet) {
	t.Helper()
	opsUser, _ := option.ParseUsername("ops")
	ruleUser, _ := option.ParseUsername("ruleops")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idOpsID, _ := inventory.ParseIdentityID("id-ops")
	idRuleID, _ := inventory.ParseIdentityID("id-rule-ops")
	hFAID, _ := inventory.ParseHostID("h-web-fa")
	profFAID, _ := inventory.ParseProfileID("prof-web-fa")
	profAdHocID, _ := inventory.ParseProfileID("prof-adhoc-guarded")
	nFAID, _ := inventory.ParseNodeID("web-fa")
	tagAdHoc, _ := inventory.ParseTag("adhoc-corp")

	faEP, _ := netaddr.ParseEndpoint("10.88.0.10:22")
	hFA, _ := inventory.NewHost(inventory.HostSpec{ID: hFAID, Endpoint: faEP})
	idOps, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOpsID, User: opsUser, Auth: agentAuth})
	idRule, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idRuleID, User: ruleUser, Auth: agentAuth})
	profFA, _ := inventory.NewProfile(inventory.ProfileSpec{ID: profFAID, Options: option.UnsetOptionLayer().WithForwardAgent(true)})
	profAdHoc, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: profAdHocID, IdentityRef: algebraic.Some(idRuleID),
		Options: option.UnsetOptionLayer().WithForwardAgent(true).WithServerAliveInterval(algebraic.FromStdDuration(15 * time.Second)),
		Tags:    []inventory.Tag{tagAdHoc},
	})
	nFA, _ := inventory.NewNode(inventory.NodeSpec{ID: nFAID, HostRef: hFAID, Profiles: []inventory.ProfileID{profFAID}, Origin: inventory.NewOriginManaged()})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hFA}, Identities: []inventory.Identity{idOps, idRule},
		Profiles: []inventory.Profile{profFA, profAdHoc}, DefaultIdentity: algebraic.Some(idOpsID), Nodes: []inventory.Node{nFA},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	invStore, err := sim.NewSimInventoryStore(g)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	cidr, _ := netaddr.ParseIPPrefix("10.77.0.0/16")
	rule, _ := inventory.NewAdHocRule(inventory.AdHocRuleSpec{
		Name: "corp-adhoc-rule", CIDRs: []netaddr.IPPrefix{cidr}, Domains: []string{"corp.example"}, Profile: profAdHocID,
	})
	rules, err := inventory.NewAdHocRuleSet([]inventory.AdHocRule{rule})
	if err != nil {
		t.Fatalf("NewAdHocRuleSet: %v", err)
	}
	return invStore, rules
}

// TestEngine_S3T3_MCPAdversarialIsolationMatrix 端到端对抗测试 ADR-019 / ADR-021 MCP 物理隔离边界：
//  1. 零 DNS 调用（LookupCount()==0）与 ForMCPSandbox() 物理禁用 AdHocRules（对比父 Engine 显式 AllowAdHocRules=true 命中）；
//  2. 配置继承 ForwardAgent=yes（经 Profile 继承）在 MCP exec 与 run_playbook 中自动裁剪为禁用 + 发出无锁诊断警告；
//  3. 物理拒绝 -R 反向动态 SOCKS5（start_forward 与 control_mux 双路径）；
//  4. -D Unix 套接字受控目录收敛 + 强制 StreamLocalBindUnlink=false（即使 Engine 开了 ForwardReplaceStaleUnix=true）；
//  5. 审批风险地板不可降级、-L Unix 符号链接预检、非回环 TCP 阻断与 control_mux 本地 Unix 禁令。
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
	// MCP nodes.resolve("ops@app.corp.example") 不得触发 DNS 解析且严禁命中 AdHocRules。
	res, body := callEngineMCPTool(t, rig.srv, 1, protocol.ToolNameNodes, map[string]any{
		"action": "resolve", "target": "ops@app.corp.example",
	})
	if res.IsError {
		t.Fatalf("MCP nodes.resolve(ops@app.corp.example) 失败: %+v", body)
	}
	if rig.resolver.LookupCount() != 0 {
		t.Fatalf("MCP 路径严禁触发 DNSResolver，实际 LookupCount=%d", rig.resolver.LookupCount())
	}
	if fmt.Sprint(body["origin_kind"]) != option.OriginAdHoc.String() {
		t.Fatalf("MCP 解析 AdHoc 必须保持 ad_hoc，实际=%+v", body)
	}
	if _, hasMatched := body["matched_adhoc_profile"]; hasMatched && fmt.Sprint(body["matched_adhoc_profile"]) != "" {
		t.Fatalf("MCP 路径物理禁 AdHocRules，实际 matched_adhoc_profile=%v", body["matched_adhoc_profile"])
	}

	// MCP nodes.resolve("ops@10.77.0.5:22") 同样不得命中 CIDR AdHocRule（不得继承 ruleops / prof-adhoc-guarded）。
	resCIDR, bodyCIDR := callEngineMCPTool(t, rig.srv, 2, protocol.ToolNameNodes, map[string]any{
		"action": "resolve", "target": "ops@10.77.0.5:22",
	})
	if resCIDR.IsError {
		t.Fatalf("MCP nodes.resolve(ops@10.77.0.5:22) 失败: %+v", bodyCIDR)
	}
	if fmt.Sprint(bodyCIDR["origin_kind"]) != option.OriginAdHoc.String() {
		t.Fatalf("MCP CIDR AdHoc 必须保持 ad_hoc，实际=%+v", bodyCIDR)
	}
	if strings.Contains(fmt.Sprint(bodyCIDR), "ruleops") || strings.Contains(fmt.Sprint(bodyCIDR), "prof-adhoc-guarded") {
		t.Fatalf("MCP 解析 AdHoc 被 AdHocRules 污染: body=%+v", bodyCIDR)
	}
	if rig.resolver.LookupCount() != 0 {
		t.Fatalf("MCP 解析 AdHoc 仍须 0 DNS，实际=%d", rig.resolver.LookupCount())
	}

	// 对比：父 Engine 显式 AllowAdHocRules=true 命中 prof-adhoc-guarded，且 ProbeDNSAddress=true 可触发只读 DNS 探测。
	cliRes, err := rig.eng.ResolveTarget(context.Background(), engine.ResolveTargetRequest{
		Target: "app.corp.example", AllowDNSResolve: true, ProbeDNSAddress: true, AllowAdHocRules: true,
	})
	if err != nil {
		t.Fatalf("CLI ResolveTarget(app.corp.example, AllowAdHocRules=true): %v", err)
	}
	if profID, ok := cliRes.MatchedAdHocProfile().Get(); !ok || profID.String() != "prof-adhoc-guarded" {
		t.Fatalf("父 Engine 显式 AllowAdHocRules=true 期望命中 prof-adhoc-guarded，实际=(%v,%v)", profID, ok)
	}
	if rig.resolver.LookupCount() == 0 {
		t.Fatalf("父 Engine ProbeDNSAddress=true 期望触发只读 DNS 探测")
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
