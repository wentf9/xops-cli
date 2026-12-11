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

func TestMCPNodes_UnifiedCanonicalGuardrailAndHaltedIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261202)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	defer func() { _ = sink.Close() }()

	ruleDenyProd, _ := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	overrides, _ := security.NewNodeOverrides(ruleDenyProd)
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

	gGraph := buildUnifiedMCPTestGraph(t)
	st, err := sim.NewSimInventoryStore(gGraph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: st, Gate: g, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{Gate: g, Inventory: invSvc})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	for _, target := range []string{"10.0.0.9:22", "h-prod-alias", "prod-db-alias"} {
		_, _, callErr := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"`+target+`"}`), nil)
		if !errors.Is(callErr, gate.ErrAuthorizationDenied) {
			t.Fatalf("nodes(resolve, %q) 必须被 prod-*=deny 拦截，实际 err=%v", target, callErr)
		}
	}

	resDev, _, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"dev-alias"}`), nil)
	if err != nil || !strings.Contains(string(resDev.StructuredContent), `"dev-box"`) {
		t.Fatalf("nodes(resolve, dev-alias) 失败: res=%+v err=%v", resDev, err)
	}
	resDel, _, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"delete_node","id":"dev-alias"}`), nil)
	if err != nil || !strings.Contains(string(resDel.StructuredContent), `"committed"`) {
		t.Fatalf("nodes(delete_node, dev-alias) 失败: res=%+v err=%v", resDel, err)
	}

	assertMCPUnifiedHaltedIsolation(t, ctx, g, cluster, sink, reg)
}

func assertMCPUnifiedHaltedIsolation(
	t *testing.T,
	ctx context.Context,
	g *gate.Gate,
	cluster *sim.SimAuditCluster,
	sink *sim.SimAuditSink,
	reg *tools.Registry,
) {
	t.Helper()
	triggerStrictAgentHalt(t, g, cluster, sink)
	for _, payload := range []string{
		`{"action":"resolve","target":"nonexistent-oracle-target"}`,
		`{"action":"delete_node","id":"nonexistent-oracle-node"}`,
	} {
		_, _, hErr := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(payload), nil)
		if !errors.Is(hErr, gate.ErrGateHalted) {
			t.Fatalf("Halted 态下 %s 必须直接返回 ErrGateHalted，实际=%v", payload, hErr)
		}
	}
}

func buildUnifiedMCPTestGraph(t *testing.T) inventory.Graph {
	t.Helper()
	hProdID, _ := inventory.ParseHostID("h-prod")
	hProdAlias, _ := inventory.ParseAlias("h-prod-alias")
	hProdEP, _ := netaddr.ParseEndpoint("10.0.0.9:22")
	hProd, err := inventory.NewHost(inventory.HostSpec{ID: hProdID, Endpoint: hProdEP, Aliases: []inventory.Alias{hProdAlias}})
	if err != nil {
		t.Fatalf("NewHost(h-prod): %v", err)
	}
	hDevID, _ := inventory.ParseHostID("h-dev")
	hDevEP, _ := netaddr.ParseEndpoint("10.0.0.20:22")
	hDev, err := inventory.NewHost(inventory.HostSpec{ID: hDevID, Endpoint: hDevEP})
	if err != nil {
		t.Fatalf("NewHost(h-dev): %v", err)
	}
	idOps, _ := inventory.ParseIdentityID("id-ops")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: idOps, User: uOps, Auth: authAg})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	nProdID, _ := inventory.ParseNodeID("prod-db")
	nProdAlias, _ := inventory.ParseAlias("prod-db-alias")
	nProd, err := inventory.NewNode(inventory.NodeSpec{
		ID: nProdID, HostRef: hProdID, IdentityRef: algebraic.Some(idOps), Aliases: []inventory.Alias{nProdAlias}, Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(prod-db): %v", err)
	}
	nDevID, _ := inventory.ParseNodeID("dev-box")
	nDevAlias, _ := inventory.ParseAlias("dev-alias")
	nDev, err := inventory.NewNode(inventory.NodeSpec{
		ID: nDevID, HostRef: hDevID, IdentityRef: algebraic.Some(idOps), Aliases: []inventory.Alias{nDevAlias}, Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(dev-box): %v", err)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{hProd, hDev},
		Identities: []inventory.Identity{ident},
		Nodes:      []inventory.Node{nProd, nDev},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}
