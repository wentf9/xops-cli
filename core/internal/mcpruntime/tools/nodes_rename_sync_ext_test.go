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

	resGetN, _, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"gw-al"}`), nil)
	if err != nil || !strings.Contains(string(resGetN.StructuredContent), `"bastion"`) {
		t.Fatalf("get_node(gw-al) 失败: res=%+v err=%v", resGetN, err)
	}
	resGetH, _, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_host","id":"h-al"}`), nil)
	if err != nil || !strings.Contains(string(resGetH.StructuredContent), `"10.0.0.1-10039"`) {
		t.Fatalf("get_host(h-al) 失败: res=%+v err=%v", resGetH, err)
	}

	resRen, _, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"rename_node","old_id":"bastion","new_id":"gw-01"}`), nil)
	if err != nil || !strings.Contains(string(resRen.StructuredContent), `"gw-01"`) || !strings.Contains(string(resRen.StructuredContent), `"root-10.0.0.1-10039"`) {
		t.Fatalf("rename_node(bastion->gw-01) 失败: res=%+v err=%v", resRen, err)
	}

	resUpdH, _, err := reg.CallTool(
		ctx,
		protocol.ToolNameNodes,
		jsontext.Value(`{"action":"update_host","sync_derived_node_ids":true,"host":{"id":"10.0.0.1-10039","endpoint":"10.0.0.2:20022"}}`),
		nil,
	)
	if err != nil || !strings.Contains(string(resUpdH.StructuredContent), `"root-10.0.0.2-20022"`) {
		t.Fatalf("update_host(sync_derived_node_ids) 失败: res=%+v err=%v", resUpdH, err)
	}

	_, _, err = reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"update_host","sync_derived_node_ids":true,"host":{"id":"h-prod","endpoint":"10.0.0.99:22"}}`), nil)
	if !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("strict_agent 下削弱 prod-* 护栏期望 gate.ErrScopeEscalated，实际=%v", err)
	}
}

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
	_, code, callErr := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"delete_node","id":"prod-10.0.0.9-22","risk":"safe"}`), nil)
	if !errors.Is(callErr, gate.ErrApprovalRequired) || code != protocol.CodeApprovalRequired {
		t.Fatalf("MCP delete_node 传入 risk=safe 无通道必须触发 ErrApprovalRequired(-32002)，实际 code=%d err=%v", code, callErr)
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
