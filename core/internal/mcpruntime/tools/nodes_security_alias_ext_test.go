package tools_test

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

type nodesSecurityFixture struct {
	g       *gate.Gate
	cluster *sim.SimAuditCluster
	sink    *sim.SimAuditSink
	invSvc  *ucinv.Service
	reg     *tools.Registry
}

func newNodesSecurityFixture(t *testing.T, graph inventory.Graph, maxJumpDepth int) nodesSecurityFixture {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261203)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })

	ruleDenyProd, err := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	if err != nil {
		t.Fatalf("NewNodeOverrideRuleWithFloor: %v", err)
	}
	overrides, err := security.NewNodeOverrides(ruleDenyProd)
	if err != nil {
		t.Fatalf("NewNodeOverrides: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
		NodeOverrides:     algebraic.Some(overrides),
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	st, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: st, Gate: g, Clock: clk, Entropy: rng.Fork(), MaxJumpDepth: maxJumpDepth,
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{Gate: g, Inventory: invSvc})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return nodesSecurityFixture{g: g, cluster: cluster, sink: sink, invSvc: invSvc, reg: reg}
}

func buildNodesSecurityGraph(t *testing.T) inventory.Graph {
	t.Helper()
	hProdID, _ := inventory.ParseHostID("h-prod")
	hProdAlias, _ := inventory.ParseAlias("hp")
	hProdEP, _ := netaddr.ParseEndpoint("10.10.0.10:22")
	hProd, _ := inventory.NewHost(inventory.HostSpec{ID: hProdID, Endpoint: hProdEP, Aliases: []inventory.Alias{hProdAlias}})

	hDevID, _ := inventory.ParseHostID("h-dev")
	hDevAlias, _ := inventory.ParseAlias("hd")
	hDevEP, _ := netaddr.ParseEndpoint("10.10.0.20:22")
	hDev, _ := inventory.NewHost(inventory.HostSpec{ID: hDevID, Endpoint: hDevEP, Aliases: []inventory.Alias{hDevAlias}})

	idOps, _ := inventory.ParseIdentityID("id-ops")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOps, User: uOps, Auth: authAg})

	nDevID, _ := inventory.ParseNodeID("dev-web")
	nDevAlias, _ := inventory.ParseAlias("dw")
	nDev, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nDevID, HostRef: hDevID, IdentityRef: algebraic.Some(idOps), Aliases: []inventory.Alias{nDevAlias}, Origin: inventory.NewOriginManaged(),
	})

	nProdID, _ := inventory.ParseNodeID("prod-web")
	nProdAlias, _ := inventory.ParseAlias("pw")
	hop1, _ := option.ParseProxyJump("dev-web")
	nProd, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nProdID, HostRef: hProdID, IdentityRef: algebraic.Some(idOps), Aliases: []inventory.Alias{nProdAlias}, Proxy: hop1, Origin: inventory.NewOriginManaged(),
	})

	// prod-broken 经 prod-web -> dev-web 构成 2 跳链，在 MaxJumpDepth=1 下触发 ResolveTarget 报错，
	// 用于验证报错路径仍离线归约至规范 NodeID prod-broken 并被 prod-*=deny 拦截。
	nBrokenID, _ := inventory.ParseNodeID("prod-broken")
	nBrokenAlias, _ := inventory.ParseAlias("pb")
	hop2, _ := option.ParseProxyJump("prod-web")
	nBroken, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nBrokenID, HostRef: hProdID, IdentityRef: algebraic.Some(idOps), Aliases: []inventory.Alias{nBrokenAlias}, Proxy: hop2, Origin: inventory.NewOriginManaged(),
	})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hProd, hDev}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{nProd, nBroken, nDev},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

// TestMCPNodes_GetNodeGuardrailAndHaltedIsolation 验证 nodes(action="get_node")
// 在门控前将别名归约为规范 NodeID 并绑定 CapInspect：
//  1. prod-web 与其别名 pw 均被 node_overrides["prod-*"]=deny 阻断；
//  2. 非受限节点 dev-web 可按别名 dw 正常查询；
//  3. Gate 熔断后 get_node 立即返回 gate.ErrGateHalted。
func TestMCPNodes_GetNodeGuardrailAndHaltedIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodesSecurityFixture(t, buildNodesSecurityGraph(t), 0)

	for _, id := range []string{"prod-web", "pw"} {
		_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"`+id+`"}`))
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("get_node(%q) 必须被 prod-*=deny 拦截，实际=%v", id, err)
		}
	}

	res, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"dw"}`))
	if err != nil || !strings.Contains(string(res.StructuredContent), `"dev-web"`) {
		t.Fatalf("get_node(dw) 期望返回 dev-web，实际 res=%+v err=%v", res, err)
	}

	triggerStrictAgentHalt(t, fx.g, fx.cluster, fx.sink)
	if _, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"dw"}`)); !errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("Halted 态下 get_node 必须立即返回 ErrGateHalted，实际=%v", err)
	}
}

// TestMCPNodes_UpdateNodeAndHost_AliasPayloadDecoupling 验证 update_node 与 update_host
// 先读取原始 JSON "id" 归约为规范 ID 并剔除 aliases 中的规范 ID 再严格反序列化：
//  1. 按别名 dw 更新 dev-web 且保留 aliases=["dw","dev-web","web"] 成功落盘并保留 dw 与 web；
//  2. 按别名 hd 更新 h-dev 且保留 aliases=["hd","h-dev","h-extra"] 成功落盘并保留 hd 与 h-extra；
//  3. 原始 JSON 中的未知字段在改写后仍被 protocol.UnmarshalStrict 严格拒绝。
func TestMCPNodes_UpdateNodeAndHost_AliasPayloadDecoupling(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodesSecurityFixture(t, buildNodesSecurityGraph(t), 0)

	updNodePayload := `{"action":"update_node","node":{"id":"dw","host":"h-dev","identity":"id-ops","aliases":["dw","dev-web","web"],"origin":{"kind":"managed"},"description":"updated-by-alias"}}`
	resNode, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(updNodePayload))
	if err != nil || !strings.Contains(string(resNode.StructuredContent), `"committed"`) {
		t.Fatalf("update_node(id=dw, aliases=[dw,dev-web,web]) 失败: res=%+v err=%v", resNode, err)
	}
	gotNode, _, err := fx.invSvc.LookupNode(ctx, "dw", ucinv.QueryRequest{})
	if err != nil || gotNode.ID().String() != "dev-web" || gotNode.Description() != "updated-by-alias" {
		t.Fatalf("更新后按原别名 dw 查回节点失配: node=%+v err=%v", gotNode, err)
	}
	if len(gotNode.Aliases()) != 2 || gotNode.Aliases()[0].String() != "dw" || gotNode.Aliases()[1].String() != "web" {
		t.Fatalf("期望保留 [dw web] 并剔除 dev-web，实际 aliases=%v", gotNode.Aliases())
	}

	updHostPayload := `{"action":"update_host","host":{"id":"hd","endpoint":"10.10.0.21:22","aliases":["hd","h-dev","h-extra"],"description":"host-by-alias"}}`
	resHost, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(updHostPayload))
	if err != nil || !strings.Contains(string(resHost.StructuredContent), `"committed"`) {
		t.Fatalf("update_host(id=hd, aliases=[hd,h-dev,h-extra]) 失败: res=%+v err=%v", resHost, err)
	}
	gotHost, _, err := fx.invSvc.LookupHost(ctx, "hd", ucinv.QueryRequest{})
	if err != nil || gotHost.ID().String() != "h-dev" || gotHost.Endpoint().String() != "10.10.0.21:22" {
		t.Fatalf("更新后按原别名 hd 查回主机失配: host=%+v err=%v", gotHost, err)
	}
	if len(gotHost.Aliases()) != 2 || gotHost.Aliases()[0].String() != "h-extra" || gotHost.Aliases()[1].String() != "hd" {
		t.Fatalf("期望保留 [h-extra hd] 并剔除 h-dev，实际 aliases=%v", gotHost.Aliases())
	}

	// 未知成员在改写后仍必须被 RejectUnknownMembers 拒绝。
	badUnknown := `{"action":"update_node","node":{"id":"dw","host":"h-dev","identity":"id-ops","aliases":["dw"],"origin":{"kind":"managed"},"rogue_field":1}}`
	if _, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(badUnknown)); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("包含未知字段的 update_node 必须返回 ErrInvalidParams，实际=%v", err)
	}
}

// TestMCPNodes_Resolve_BrokenAliasDenyAndInvalidProbeAudited 验证 nodes.resolve 预解析报错闭包：
//  1. 指向损坏跳板但属受限节点别名（pb / managed:pb）的报错仍离线绑定规范 NodeID prod-broken 并被 prod-*=deny 拦截；
//  2. 超 128 字节或含空白/控制字符的非法探测目标仍经安全占位 NodeID "invalid-target" 送入 Gate 落盘审计。
func TestMCPNodes_Resolve_BrokenAliasDenyAndInvalidProbeAudited(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodesSecurityFixture(t, buildNodesSecurityGraph(t), 1)

	if _, rErr := fx.invSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "pb"}); rErr == nil {
		t.Fatal("前置条件失配：prod-broken 跳板深度超限应导致 ResolveTarget 失败")
	}
	for _, target := range []string{"pb", "managed:pb", "ops@pb"} {
		_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"`+target+`"}`))
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("nodes(resolve, %q) 损坏跳板仍须按 prod-broken 被 deny 拦截，实际=%v", target, err)
		}
	}

	longTarget := strings.Repeat("a", 200)
	for _, tc := range []struct {
		name   string
		target string
	}{
		{"overlong_200b", longTarget},
		{"control_nul_and_space", `bad\u0000target with space`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertInvalidResolveProbeAudited(t, ctx, fx, tc.name, tc.target)
		})
	}
}

func assertInvalidResolveProbeAudited(t *testing.T, ctx context.Context, fx nodesSecurityFixture, name, rawTargetJSON string) {
	t.Helper()
	before := len(fx.cluster.Entries())
	_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"`+rawTargetJSON+`"}`))
	if err == nil {
		t.Fatalf("非法目标 %s 必须返回错误", name)
	}
	for _, e := range fx.cluster.Entries()[before:] {
		b := e.Binding()
		if b.Tool() == protocol.ToolNameNodes && b.Action() == "resolve" && b.NodeID() == "invalid-target" {
			return
		}
	}
	t.Fatalf("非法探测 %s 必须经 invalid-target 占位 ID 写入 Gate 审计", name)
}

// TestMCPNodes_Resolve_AmbiguousTargetBindsAllCandidatesNoDisclosure 验证 nodes.resolve 命中歧义目标时：
//  1. 任一候选节点命中 guardrail.node_overrides deny（如 prod-shared）时，Gate 绑定全部候选至 NodeIDs
//     并立即 fail-closed 返回 ErrAuthorizationDenied，且错误消息绝不泄露候选节点名称；
//  2. 全部候选均放行时，Gate 在审计绑定全量 NodeIDs（主 NodeID=""）后透传原始 ErrAmbiguousTarget。
func TestMCPNodes_Resolve_AmbiguousTargetBindsAllCandidatesNoDisclosure(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodesSecurityFixture(t, buildAmbiguousNodesSecurityGraph(t), 0)

	// 1. 共享主机 h-shared（10.10.0.99:22 / 别名 hs）同时绑定 dev-shared 与 prod-shared，必须 fail-closed 拒绝且零泄露。
	for _, target := range []string{"10.10.0.99:22", "h-shared", "hs"} {
		_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"`+target+`"}`))
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("歧义目标 %q 含被拒候选 prod-shared，必须 fail-closed 返回 ErrAuthorizationDenied，实际=%v", target, err)
		}
		if strings.Contains(err.Error(), "prod-shared") || strings.Contains(err.Error(), "dev-shared") {
			t.Fatalf("拒绝错误绝不可泄露候选节点清单: err=%q", err.Error())
		}
	}

	// 2. 共享主机 h-open（10.10.0.88:22）仅绑定 dev-open-a 与 dev-open-b，Gate 审计绑定全部候选并透传 ErrAmbiguousTarget。
	before := len(fx.cluster.Entries())
	_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"10.10.0.88:22"}`))
	if !errors.Is(err, ucinv.ErrAmbiguousTarget) {
		t.Fatalf("非受限歧义目标期望返回 ErrAmbiguousTarget，实际=%v", err)
	}
	wantCands := []string{"dev-open-a", "dev-open-b"}
	foundBinding := false
	for _, e := range fx.cluster.Entries()[before:] {
		b := e.Binding()
		if b.Tool() == protocol.ToolNameNodes && b.Action() == "resolve" && b.NodeID() == "" && slices.Equal(b.NodeIDs(), wantCands) {
			foundBinding = true
			break
		}
	}
	if !foundBinding {
		t.Fatalf("歧义目标审计记录必须绑定主 NodeID=\"\" 且 NodeIDs=%v", wantCands)
	}
}

func buildAmbiguousNodesSecurityGraph(t *testing.T) inventory.Graph {
	t.Helper()
	hSharedID, _ := inventory.ParseHostID("h-shared")
	hSharedAlias, _ := inventory.ParseAlias("hs")
	hSharedEP, _ := netaddr.ParseEndpoint("10.10.0.99:22")
	hShared, _ := inventory.NewHost(inventory.HostSpec{ID: hSharedID, Endpoint: hSharedEP, Aliases: []inventory.Alias{hSharedAlias}})

	hOpenID, _ := inventory.ParseHostID("h-open")
	hOpenEP, _ := netaddr.ParseEndpoint("10.10.0.88:22")
	hOpen, _ := inventory.NewHost(inventory.HostSpec{ID: hOpenID, Endpoint: hOpenEP})

	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idOps, _ := inventory.ParseIdentityID("id-ops")
	uOps, _ := option.ParseUsername("ops")
	identOps, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOps, User: uOps, Auth: authAg})
	idDev, _ := inventory.ParseIdentityID("id-dev")
	uDev, _ := option.ParseUsername("dev")
	identDev, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idDev, User: uDev, Auth: authAg})

	nProdShID, _ := inventory.ParseNodeID("prod-shared")
	nProdSh, _ := inventory.NewNode(inventory.NodeSpec{ID: nProdShID, HostRef: hSharedID, IdentityRef: algebraic.Some(idOps), Origin: inventory.NewOriginManaged()})
	nDevShID, _ := inventory.ParseNodeID("dev-shared")
	nDevSh, _ := inventory.NewNode(inventory.NodeSpec{ID: nDevShID, HostRef: hSharedID, IdentityRef: algebraic.Some(idDev), Origin: inventory.NewOriginManaged()})

	nOpenAID, _ := inventory.ParseNodeID("dev-open-a")
	nOpenA, _ := inventory.NewNode(inventory.NodeSpec{ID: nOpenAID, HostRef: hOpenID, IdentityRef: algebraic.Some(idOps), Origin: inventory.NewOriginManaged()})
	nOpenBID, _ := inventory.ParseNodeID("dev-open-b")
	nOpenB, _ := inventory.NewNode(inventory.NodeSpec{ID: nOpenBID, HostRef: hOpenID, IdentityRef: algebraic.Some(idDev), Origin: inventory.NewOriginManaged()})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{hShared, hOpen},
		Identities: []inventory.Identity{identOps, identDev},
		Nodes:      []inventory.Node{nProdSh, nDevSh, nOpenA, nOpenB},
	})
	if err != nil {
		t.Fatalf("NewGraph(ambiguous): %v", err)
	}
	return g
}

// TestMCPNodes_GetNode_RiskSafeApprovalSingleGateAndNoDoubleAudit 验证 nodes(action="get_node") 经
// LookupNodeOffline 消除嵌套门控后：
//  1. 在 ApprovalThreshold=RiskSafe 下，按别名 dw 查询触发绑定规范 NodeID dev-web 的单次审批挑战；
//  2. 提交审批回执后一次通过并返回 dev-web，审计日志零 inventory.get_snapshot 嵌套双写；
//  3. 不存在的受限模式 prod-missing 仍直接 fail-closed 返回 ErrAuthorizationDenied（零存在性预言机）。
func TestMCPNodes_GetNode_RiskSafeApprovalSingleGateAndNoDoubleAudit(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodesRiskSafeApprovalFixture(t, buildNodesSecurityGraph(t))

	// 1. 不存在的 prod-missing 命中 prod-*=deny，不暴露 ErrAssetNotFound。
	if _, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"prod-missing"}`)); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("get_node(prod-missing) 必须直接返回 ErrAuthorizationDenied，实际=%v", err)
	}

	// 2. 首次按别名 dw 查询触发绑定 dev-web 的审批挑战。
	before := len(fx.cluster.Entries())
	_, _, challErr := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"dw"}`))
	var chErr *gate.ApprovalChallengeError
	if !errors.Is(challErr, gate.ErrApprovalRequired) || !errors.As(challErr, &chErr) {
		t.Fatalf("ApprovalThreshold=RiskSafe 下 get_node(dw) 期望 ApprovalChallengeError，实际=%v", challErr)
	}
	env := chErr.Envelope()
	if b := env.Binding(); b.Tool() != protocol.ToolNameNodes || b.Action() != "get_node" || b.NodeID() != "dev-web" {
		t.Fatalf("审批信封绑定失配: tool=%q action=%q node=%q", b.Tool(), b.Action(), b.NodeID())
	}

	// 3. 携带单次审批回执重放一次通过，且审计日志无任何嵌套 inventory.get_snapshot 记录。
	dig, err := env.Digest()
	if err != nil {
		t.Fatalf("env.Digest: %v", err)
	}
	approvedPayload, err := jsonv2.Marshal(map[string]any{
		"action": "get_node",
		"id":     "dw",
		"approval": protocol.ApprovalSubmissionDTO{
			Verdict:        security.VerdictAllow,
			EnvelopeDigest: dig,
			Envelope:       algebraic.Some(env),
		},
	})
	if err != nil {
		t.Fatalf("Marshal approved get_node payload: %v", err)
	}
	res, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(approvedPayload))
	if err != nil || !strings.Contains(string(res.StructuredContent), `"dev-web"`) {
		t.Fatalf("带审批回执的 get_node(dw) 必须一次通过，实际 res=%+v err=%v", res, err)
	}
	for _, e := range fx.cluster.Entries()[before:] {
		if e.Binding().Tool() == "inventory" && e.Binding().Action() == "get_snapshot" {
			t.Fatalf("get_node 绝不可触发嵌套 inventory.get_snapshot 双写审计: %+v", e)
		}
	}
}

func newNodesRiskSafeApprovalFixture(t *testing.T, graph inventory.Graph) nodesSecurityFixture {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261206)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })

	ruleDenyProd, err := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	if err != nil {
		t.Fatalf("NewNodeOverrideRuleWithFloor: %v", err)
	}
	overrides, err := security.NewNodeOverrides(ruleDenyProd)
	if err != nil {
		t.Fatalf("NewNodeOverrides: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskSafe,
		NoElicitFallback:  gate.NoElicitFallbackChallenge,
		NodeOverrides:     algebraic.Some(overrides),
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	st, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: st, Gate: g, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{Gate: g, Inventory: invSvc})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return nodesSecurityFixture{g: g, cluster: cluster, sink: sink, invSvc: invSvc, reg: reg}
}
