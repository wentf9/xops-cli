package tools_test

import (
	"context"
	"encoding/json/jsontext"
	"errors"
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

// TestMCPNodes_RenameGetAliasSyncDerivedAndStrictAgentGuard 验证 MCP nodes 工具：
//  1. get_node 与 get_host 支持按别名查询；
//  2. action="rename_node" 在单次 CAS 内级联更新下游 ProxyJump；
//  3. update_host 透传 sync_derived_node_ids 自动同步派生 NodeID；
//  4. strict_agent 下企图重命名削弱 node_overrides 护栏时 fail-closed 返回 gate.ErrScopeEscalated。
func TestMCPNodes_RenameGetAliasSyncDerivedAndStrictAgentGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260601)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	defer func() { _ = sink.Close() }()

	ruleProd, _ := security.NewNodeOverrideRuleWithFloor("prod-10.0.0.9-*", security.RiskSafe, security.DecisionKindNeedApproval)
	overrides, _ := security.NewNodeOverrides(ruleProd)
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
	store, err := sim.NewSimInventoryStore(buildMCPSeedGraph(t))
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{Store: store, Gate: g, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{Gate: g, Inventory: invSvc})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	// 1. get_node 与 get_host 按别名命中。
	resGetN, _, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"gw-al"}`))
	if err != nil || !strings.Contains(string(resGetN.StructuredContent), `"bastion"`) {
		t.Fatalf("get_node(gw-al) 失败: res=%+v err=%v", resGetN, err)
	}
	resGetH, _, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_host","id":"h-al"}`))
	if err != nil || !strings.Contains(string(resGetH.StructuredContent), `"10.0.0.1-10039"`) {
		t.Fatalf("get_host(h-al) 失败: res=%+v err=%v", resGetH, err)
	}

	// 2. rename_node 单次 CAS 重命名 bastion -> gw-01 并级联更新下游 app。
	resRen, _, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"rename_node","old_id":"bastion","new_id":"gw-01"}`))
	if err != nil || !strings.Contains(string(resRen.StructuredContent), `"gw-01"`) || !strings.Contains(string(resRen.StructuredContent), `"root-10.0.0.1-10039"`) {
		t.Fatalf("rename_node(bastion->gw-01) 失败: res=%+v err=%v", resRen, err)
	}

	// 3. update_host + sync_derived_node_ids 自动将 root-10.0.0.1-10039 同步为 root-10.0.0.2-20022。
	resUpdH, _, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"update_host","sync_derived_node_ids":true,"host":{"id":"10.0.0.1-10039","endpoint":"10.0.0.2:20022"}}`))
	if err != nil || !strings.Contains(string(resUpdH.StructuredContent), `"root-10.0.0.2-20022"`) {
		t.Fatalf("update_host(sync_derived_node_ids) 失败: res=%+v err=%v", resUpdH, err)
	}

	// 4. strict_agent 下试图通过 update_host sync_derived_node_ids 重命名削弱护栏必须被拒绝。
	// （此处对未保护节点改名进入 prod-* 允许，反之把 prod-10.0.0.9-22 同步改出 prod-* 必然触发 ErrScopeEscalated）
	_, _, err = reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"update_host","sync_derived_node_ids":true,"host":{"id":"h-prod","endpoint":"10.0.0.99:22"}}`))
	if !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("strict_agent 下削弱 prod-* 护栏期望 gate.ErrScopeEscalated，实际=%v", err)
	}
}

// TestMCPNodes_RiskSafeCannotBypassModerateThreshold 验证 MCP nodes 写动作显式传入 "risk":"safe"
// 无法降级绕过 ApprovalThreshold=RiskModerate，必触发审批挑战（P0 单调风险下界不变量）。
func TestMCPNodes_RiskSafeCannotBypassModerateThreshold(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260602)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	defer func() { _ = sink.Close() }()

	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		NoElicitFallback:  gate.NoElicitFallbackChallenge,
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
	store, err := sim.NewSimInventoryStore(buildMCPSeedGraph(t))
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{Store: store, Gate: g, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{Gate: g, Inventory: invSvc})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	_, _, callErr := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"delete_node","id":"prod-10.0.0.9-22","risk":"safe"}`))
	if !errors.Is(callErr, gate.ErrApprovalRequired) {
		t.Fatalf("MCP delete_node 传入 risk=safe 必须仍触发审批挑战，实际=%v", callErr)
	}
}

func buildMCPSeedGraph(t *testing.T) inventory.Graph {
	t.Helper()
	hID, _ := inventory.ParseHostID("10.0.0.1-10039")
	hAl, _ := inventory.ParseAlias("h-al")
	ep1, _ := netaddr.ParseEndpoint("10.0.0.1:10039")
	h1, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep1, Aliases: []inventory.Alias{hAl}})

	hProdID, _ := inventory.ParseHostID("h-prod")
	epProd, _ := netaddr.ParseEndpoint("10.0.0.9:22")
	hProd, _ := inventory.NewHost(inventory.HostSpec{ID: hProdID, Endpoint: epProd})

	idID, _ := inventory.ParseIdentityID("id-root")
	uRoot, _ := option.ParseUsername("root")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: uRoot, Auth: auth})

	idProdU, _ := inventory.ParseIdentityID("id-prod")
	uProd, _ := option.ParseUsername("prod")
	identProd, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idProdU, User: uProd, Auth: auth})

	gwID, _ := inventory.ParseNodeID("bastion")
	gwAl, _ := inventory.ParseAlias("gw-al")
	nGW, _ := inventory.NewNode(inventory.NodeSpec{ID: gwID, HostRef: hID, IdentityRef: algebraic.Some(idID), Aliases: []inventory.Alias{gwAl}, Origin: inventory.NewOriginManaged()})

	appID, _ := inventory.ParseNodeID("root-10.0.0.1-10039")
	pj, _ := option.ParseProxyJump("bastion")
	nApp, _ := inventory.NewNode(inventory.NodeSpec{ID: appID, HostRef: hID, IdentityRef: algebraic.Some(idID), Proxy: pj, Origin: inventory.NewOriginManaged()})

	prodID, _ := inventory.ParseNodeID("prod-10.0.0.9-22")
	nProd, _ := inventory.NewNode(inventory.NodeSpec{ID: prodID, HostRef: hProdID, IdentityRef: algebraic.Some(idProdU), Origin: inventory.NewOriginManaged()})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h1, hProd}, Identities: []inventory.Identity{ident, identProd}, Nodes: []inventory.Node{nGW, nApp, nProd},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}
