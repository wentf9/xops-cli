package tools_test

import (
	"context"
	"encoding/json/jsontext"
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
	"github.com/wentf9/xops-cli/core/ports"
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

	hProdGWID, _ := inventory.ParseHostID("h-prod-gw")
	hProdGWEP, _ := netaddr.ParseEndpoint("10.10.0.11:22")
	hProdGW, _ := inventory.NewHost(inventory.HostSpec{ID: hProdGWID, Endpoint: hProdGWEP})

	idOps, _ := inventory.ParseIdentityID("id-ops")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOps, User: uOps, Auth: authAg})

	nDevID, _ := inventory.ParseNodeID("dev-web")
	nDevAlias, _ := inventory.ParseAlias("dw")
	nDev, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nDevID, HostRef: hDevID, IdentityRef: algebraic.Some(idOps), Aliases: []inventory.Alias{nDevAlias}, Origin: inventory.NewOriginManaged(),
	})

	nProdGWID, _ := inventory.ParseNodeID("prod-gw")
	nProdGW, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nProdGWID, HostRef: hProdGWID, IdentityRef: algebraic.Some(idOps), Origin: inventory.NewOriginManaged(),
	})

	nProdID, _ := inventory.ParseNodeID("prod-web")
	nProdAlias, _ := inventory.ParseAlias("pw")
	hop1, _ := option.ParseProxyJump("prod-gw")
	nProd, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nProdID, HostRef: hProdID, IdentityRef: algebraic.Some(idOps), Aliases: []inventory.Alias{nProdAlias}, Proxy: hop1, Origin: inventory.NewOriginManaged(),
	})

	nBrokenID, _ := inventory.ParseNodeID("prod-broken")
	nBrokenAlias, _ := inventory.ParseAlias("pb")
	hop2, _ := option.ParseProxyJump("prod-web")
	nBroken, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nBrokenID, HostRef: hProdID, IdentityRef: algebraic.Some(idOps), Aliases: []inventory.Alias{nBrokenAlias}, Proxy: hop2, Origin: inventory.NewOriginManaged(),
	})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hProd, hProdGW, hDev}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{nProdGW, nProd, nBroken, nDev},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

func TestMCPNodes_GetNodeGuardrailAndHaltedIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodesSecurityFixture(t, buildNodesSecurityGraph(t), 0)

	for _, id := range []string{"prod-web", "pw"} {
		_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"`+id+`"}`), nil)
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("get_node(%q) 必须被 prod-*=deny 拦截，实际=%v", id, err)
		}
	}

	res, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"dw"}`), nil)
	if err != nil || !strings.Contains(string(res.StructuredContent), `"dev-web"`) {
		t.Fatalf("get_node(dw) 期望返回 dev-web，实际 res=%+v err=%v", res, err)
	}

	triggerStrictAgentHalt(t, fx.g, fx.cluster, fx.sink)
	if _, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"dw"}`), nil); !errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("Halted 态下 get_node 必须立即返回 ErrGateHalted，实际=%v", err)
	}
}

func TestMCPNodes_UpdateNodeAndHost_AliasPayloadDecoupling(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodesSecurityFixture(t, buildNodesSecurityGraph(t), 0)

	updNodePayload := `{"action":"update_node","node":{"id":"dw","host":"h-dev","identity":"id-ops","aliases":["dw","dev-web","web"],"origin":{"kind":"managed"},"description":"updated-by-alias"}}`
	resNode, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(updNodePayload), nil)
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
	resHost, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(updHostPayload), nil)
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

	badUnknown := `{"action":"update_node","node":{"id":"dw","host":"h-dev","identity":"id-ops","aliases":["dw"],"origin":{"kind":"managed"},"rogue_field":1}}`
	if _, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(badUnknown), nil); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("包含未知字段的 update_node 必须返回 ErrInvalidParams，实际=%v", err)
	}
}

func TestMCPNodes_BastionHostAndNodeMutationBlockedByDownstreamDeny(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	hProdID, _ := inventory.ParseHostID("h-prod")
	hProdEP, _ := netaddr.ParseEndpoint("10.10.0.10:22")
	hProd, _ := inventory.NewHost(inventory.HostSpec{ID: hProdID, Endpoint: hProdEP})
	hBastionID, _ := inventory.ParseHostID("h-dev-gw")
	hBastionEP, _ := netaddr.ParseEndpoint("10.10.0.20:22")
	hBastion, _ := inventory.NewHost(inventory.HostSpec{ID: hBastionID, Endpoint: hBastionEP})
	idOps, _ := inventory.ParseIdentityID("id-ops")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOps, User: uOps, Auth: authAg})
	devGW, _ := inventory.NewNode(inventory.NodeSpec{
		ID: mustParseTestNodeID(t, "dev-gw"), HostRef: hBastionID, IdentityRef: algebraic.Some(idOps), Origin: inventory.NewOriginManaged(),
	})
	hop, _ := option.ParseProxyJump("dev-gw")
	prodWeb, _ := inventory.NewNode(inventory.NodeSpec{
		ID: mustParseTestNodeID(t, "prod-web"), HostRef: hProdID, IdentityRef: algebraic.Some(idOps), Proxy: hop, Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hProd, hBastion}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{devGW, prodWeb},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	fx := newNodesSecurityFixture(t, g, 0)
	hijackHost := `{"action":"update_host","host":{"id":"h-dev-gw","endpoint":"10.10.0.99:22"}}`
	if _, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(hijackHost), nil); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("update_host redirecting bastion used by prod-web (DENY) expected ErrAuthorizationDenied, got=%v", err)
	}
	hijackNode := `{"action":"update_node","node":{"id":"dev-gw","host":"h-dev-gw","identity":"id-ops","origin":{"kind":"managed"},"description":"tampered"}}`
	if _, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(hijackNode), nil); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("update_node mutating bastion used by prod-web (DENY) expected ErrAuthorizationDenied, got=%v", err)
	}
}

func mustParseTestNodeID(t *testing.T, raw string) inventory.NodeID {
	t.Helper()
	id, err := inventory.ParseNodeID(raw)
	if err != nil {
		t.Fatalf("ParseNodeID(%q): %v", raw, err)
	}
	return id
}

func TestMCPNodes_Resolve_BrokenAliasDenyAndInvalidProbeAudited(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodesSecurityFixture(t, buildNodesSecurityGraph(t), 1)

	if _, rErr := fx.invSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "pb"}); rErr == nil {
		t.Fatal("前置条件失配：prod-broken 跳板深度超限应导致 ResolveTarget 失败")
	}
	for _, target := range []string{"pb", "managed:pb", "ops@pb"} {
		_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"`+target+`"}`), nil)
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
	_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"`+rawTargetJSON+`"}`), nil)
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

func TestMCPNodes_Resolve_AmbiguousTargetBindsAllCandidatesNoDisclosure(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodesSecurityFixture(t, buildAmbiguousNodesSecurityGraph(t), 0)

	for _, target := range []string{"10.10.0.99:22", "h-shared", "hs"} {
		_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"`+target+`"}`), nil)
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("歧义目标 %q 含被拒候选 prod-shared，必须 fail-closed 返回 ErrAuthorizationDenied，实际=%v", target, err)
		}
		if strings.Contains(err.Error(), "prod-shared") || strings.Contains(err.Error(), "dev-shared") {
			t.Fatalf("拒绝错误绝不可泄露候选节点清单: err=%q", err.Error())
		}
	}

	before := len(fx.cluster.Entries())
	_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"10.10.0.88:22"}`), nil)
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

func TestMCPNodes_GetNode_RiskSafeApprovalSingleGateAndNoDoubleAudit(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodesRiskSafeApprovalFixture(t, buildNodesSecurityGraph(t))

	if _, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"prod-missing"}`), nil); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("get_node(prod-missing) 必须直接返回 ErrAuthorizationDenied，实际=%v", err)
	}

	noChRes, noChCode, noChErr := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"dw"}`), nil)
	if !errors.Is(noChErr, gate.ErrApprovalRequired) || noChCode != protocol.CodeApprovalRequired ||
		!noChRes.IsError || !strings.Contains(string(noChRes.StructuredContent), `"elicitation_unsupported"`) {
		t.Fatalf("无审批通道 get_node(dw) 期望 -32002/elicitation_unsupported，实际 code=%d body=%s err=%v", noChCode, noChRes.StructuredContent, noChErr)
	}
	if _, badCode, badErr := fx.reg.CallTool(
		ctx,
		protocol.ToolNameNodes,
		jsontext.Value(`{"action":"get_node","id":"dw","approval":{"verdict":"allow"}}`),
		nil,
	); !errors.Is(badErr, protocol.ErrInvalidParams) || badCode != protocol.CodeInvalidParams {
		t.Fatalf("携带已删除 approval 属性期望 -32602/ErrInvalidParams，实际 code=%d err=%v", badCode, badErr)
	}

	before := len(fx.cluster.Entries())
	allowPort := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
	allowPort.SetPolicy(ports.ApprovalDecisionApproved, "approved", nil, false)
	res, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"dw"}`), allowPort)
	if err != nil || !strings.Contains(string(res.StructuredContent), `"dev-web"`) || allowPort.PromptCount() != 1 {
		t.Fatalf("受信任通道批准 get_node(dw) 必须一次通过: count=%d res=%+v err=%v", allowPort.PromptCount(), res, err)
	}
	if b := allowPort.LastRequest().Envelope().Binding(); b.Tool() != protocol.ToolNameNodes || b.Action() != "get_node" || b.NodeID() != "dev-web" {
		t.Fatalf("审批信封绑定失配: tool=%q action=%q node=%q", b.Tool(), b.Action(), b.NodeID())
	}
	for _, e := range fx.cluster.Entries()[before:] {
		if e.Binding().Tool() == "inventory" && e.Binding().Action() == "get_snapshot" {
			t.Fatalf("get_node 绝不可触发嵌套 inventory.get_snapshot 双写审计: %+v", e)
		}
	}

	assertGetNodeRiskSafeDecisionDenied(t, ctx, fx.reg, ports.ApprovalDecisionCanceled, gate.ErrApprovalCanceled, "approval_canceled")
	assertGetNodeRiskSafeDecisionDenied(t, ctx, fx.reg, ports.ApprovalDecisionDenied, gate.ErrApprovalRejected, "approval_rejected")
}

func assertGetNodeRiskSafeDecisionDenied(
	t *testing.T,
	ctx context.Context,
	reg *tools.Registry,
	decision ports.ApprovalDecisionKind,
	wantErr error,
	wantCode string,
) {
	t.Helper()
	p := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
	p.SetDecision(decision)
	res, code, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"dw"}`), p)
	if !errors.Is(err, wantErr) || code != protocol.CodeAuthorizationDenied || !strings.Contains(string(res.StructuredContent), `"`+wantCode+`"`) {
		t.Fatalf("审批决策 %v 期望 %s(-32003)，实际 code=%d body=%s err=%v", decision, wantCode, code, res.StructuredContent, err)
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
