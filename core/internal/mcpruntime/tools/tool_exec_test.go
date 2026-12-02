package tools

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func newTestExecRegistry(t *testing.T) *Registry {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261128)
	auditSink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = auditSink.Close() })
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	reg, err := NewRegistry(RegistryConfig{Gate: g})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg
}

func assertOutcomeUnknownError(t *testing.T, got error, wantKey domi18n.MessageID, wantSubs []string) {
	t.Helper()
	if !errors.Is(got, protocol.ErrOutcomeUnknown) {
		t.Fatalf("期望 errors.Is(protocol.ErrOutcomeUnknown)，实际=%v", got)
	}
	if id, ok := domi18n.ErrorID(got); !ok || id != wantKey {
		t.Fatalf("ErrorID 期望 %q，实际 ok=%v id=%q", wantKey, ok, id)
	}
	code, payload := protocol.ClassifyError(got)
	if code != protocol.CodeUncertainOutcome || !payload.Uncertain {
		t.Fatalf("ClassifyError 期望 CodeUncertainOutcome & Uncertain=true，实际 code=%d payload=%+v", code, payload)
	}
	for _, sub := range wantSubs {
		if !strings.Contains(got.Error(), sub) || !strings.Contains(payload.Message, sub) {
			t.Fatalf("缺少禁止自动重试语义 %q: err=%q payload=%q", sub, got.Error(), payload.Message)
		}
	}
}

func TestCheckExecOutcomeError_PreservesOutcomeUnknownNoRetrySemantics(t *testing.T) {
	reg := newTestExecRegistry(t)
	unkWithReason, err := execution.NewOutcomeUnknown(execution.ExecPhaseRunning, "disconnect_mid_flight", "peer closed channel")
	if err != nil {
		t.Fatalf("NewOutcomeUnknown(reason): %v", err)
	}
	unkNoReason, err := execution.NewOutcomeUnknown(execution.ExecPhaseRunning, "timeout_after_start", "")
	if err != nil {
		t.Fatalf("NewOutcomeUnknown(no reason): %v", err)
	}
	cases := []struct {
		name     string
		out      execution.ExecutionOutcome
		execErr  error
		wantKey  domi18n.MessageID
		wantSubs []string
	}{
		{
			name:     "with_exec_err",
			out:      unkWithReason,
			execErr:  ports.ErrDialFailed,
			wantKey:  domi18n.KeyMCPProtoOutcomeUnkDetail,
			wantSubs: []string{"remote execution outcome is unknown", "automatic retry is forbidden", "disconnect_mid_flight", ports.ErrDialFailed.Error()},
		},
		{
			name:     "without_exec_err_with_reason",
			out:      unkWithReason,
			execErr:  nil,
			wantKey:  domi18n.KeyMCPProtoOutcomeUnkReason,
			wantSubs: []string{"remote execution outcome is unknown", "automatic retry is forbidden", "disconnect_mid_flight", "peer closed channel"},
		},
		{
			name:     "without_exec_err_no_reason",
			out:      unkNoReason,
			execErr:  nil,
			wantKey:  domi18n.KeyMCPProtoOutcomeUnkDetail,
			wantSubs: []string{"remote execution outcome is unknown", "automatic retry is forbidden", "timeout_after_start"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertOutcomeUnknownError(t, reg.checkExecOutcomeError(tc.out, tc.execErr), tc.wantKey, tc.wantSubs)
		})
	}
}

// TestBuildMCPSelectionRequest_PreservesNodeMetaAndPlaybookSelector 验证 MCP terminal_exec 经
// buildMCPSelectionRequest + ResolveSelection 完整保留受管与 Profile 继承节点的
// Privilege / PrivilegePasswordRef / NodeExecution / Profile.Tags，同时透传调用方 Selector 与排除项并物理禁 DNS/AdHocRules。
func TestBuildMCPSelectionRequest_PreservesNodeMetaAndPlaybookSelector(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	reg, sudoPol, doasPol, privRef, nodeCshProf := mustBuildTargetNodesTestRegistry(t)
	selReq := buildMCPSelectionRequest(
		algebraic.None[playbook.TargetSelector](),
		[]string{"priv-managed", "plain-managed", "priv-profiled", "ops@10.20.0.99"},
		nil,
		nil,
	)
	if selReq.AllowDNSResolve || selReq.AllowAdHocRules {
		t.Fatalf("MCP SelectionRequest 必须物理禁止 DNS 与 AdHocRules: %+v", selReq)
	}
	selRes, err := reg.inventory.ResolveSelection(ctx, selReq)
	if err != nil {
		t.Fatalf("ResolveSelection: %v", err)
	}
	items := selRes.Items()
	if len(items) != 4 {
		t.Fatalf("期望解析 4 个目标节点，实际=%d", len(items))
	}
	byID := make(map[string]ucinv.ResolvedTarget, len(items))
	for _, it := range items {
		rt, ok := it.Summary.Payload.(ucinv.ResolvedTarget)
		if !ok {
			t.Fatalf("SelectionItem %s 缺少 ResolvedTarget 载荷", it.NodeID)
		}
		byID[it.NodeID.String()] = rt
	}
	assertResolvedTargetMeta(t, "priv-managed", byID["priv-managed"], algebraic.Some(nodeCshProf), algebraic.Some(sudoPol), algebraic.Some(privRef), []string{"prod"})
	assertResolvedTargetMeta(t, "plain-managed", byID["plain-managed"], algebraic.None[execution.LaunchProfile](), algebraic.None[inventory.PrivilegePolicy](), algebraic.None[secret.Ref](), nil)
	assertResolvedTargetMeta(t, "priv-profiled", byID["priv-profiled"], algebraic.Some(nodeCshProf), algebraic.Some(doasPol), algebraic.Some(privRef), []string{"doas-prof"})
	assertResolvedTargetMeta(t, "adhoc", byID["adhoc-10.20.0.99-22"], algebraic.None[execution.LaunchProfile](), algebraic.None[inventory.PrivilegePolicy](), algebraic.None[secret.Ref](), nil)

	// 验证 run_playbook 路径透传 args.Selector 时，可按标签缩窄范围且 Playbook 内置排除仍强制生效。
	tagProd, _ := inventory.ParseTag("prod")
	nidProfiled, _ := inventory.ParseNodeID("priv-profiled")
	agentSel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		Tags:  []inventory.Tag{tagProd},
		Nodes: []inventory.NodeID{nidProfiled},
	})
	if err != nil {
		t.Fatalf("NewTargetSelector(agent): %v", err)
	}
	pbSel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		All:          true,
		ExcludeNodes: []inventory.NodeID{nidProfiled},
	})
	if err != nil {
		t.Fatalf("NewTargetSelector(pb): %v", err)
	}
	pbReq := buildMCPSelectionRequest(algebraic.Some(agentSel), nil, nil, nil)
	pbReq.PlaybookSelector = algebraic.Some(pbSel)
	pbRes, err := reg.inventory.ResolveSelection(ctx, pbReq)
	if err != nil {
		t.Fatalf("ResolveSelection(playbook selector): %v", err)
	}
	if len(pbRes.Items()) != 1 || pbRes.Items()[0].NodeID.String() != "priv-managed" {
		t.Fatalf("Playbook Selector 叠加内置排除期望仅剩 priv-managed，实际=%+v", pbRes.Items())
	}
}

func assertResolvedTargetMeta(
	t *testing.T,
	label string,
	got ucinv.ResolvedTarget,
	wantProf algebraic.Option[execution.LaunchProfile],
	wantPriv algebraic.Option[inventory.PrivilegePolicy],
	wantRef algebraic.Option[secret.Ref],
	wantTags []string,
) {
	t.Helper()
	assertOptEqual(t, label+".NodeExecution", got.NodeExecution(), wantProf)
	assertOptEqual(t, label+".Privilege", got.Privilege(), wantPriv)
	assertOptEqual(t, label+".PrivilegePasswordRef", got.PrivilegePasswordRef(), wantRef)
	if len(got.EffectiveTags()) != len(wantTags) {
		t.Fatalf("%s Tags 长度失配: got=%v want=%v", label, got.EffectiveTags(), wantTags)
	}
	for i, w := range wantTags {
		if got.EffectiveTags()[i].String() != w {
			t.Fatalf("%s Tags[%d] 失配: got=%s want=%s", label, i, got.EffectiveTags()[i], w)
		}
	}
}

func assertOptEqual[T interface{ Equal(T) bool }](t *testing.T, field string, got, want algebraic.Option[T]) {
	t.Helper()
	wv, wOK := want.Get()
	gv, gOK := got.Get()
	if gOK != wOK || (wOK && !gv.Equal(wv)) {
		t.Fatalf("%s 失配: got=(%+v,%v) want=(%+v,%v)", field, gv, gOK, wv, wOK)
	}
}

func mustBuildTargetNodesTestRegistry(t *testing.T) (
	*Registry,
	inventory.PrivilegePolicy,
	inventory.PrivilegePolicy,
	secret.Ref,
	execution.LaunchProfile,
) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261129)
	auditSink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = auditSink.Close() })
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	globalFish, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterFish, Login: execution.LoginModeInherit,
	})
	nodeCsh, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectCsh), Interpreter: execution.InterpreterCsh, Login: execution.LoginModeInherit,
	})
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	doasPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas, NonInteractive: true})
	privRef, _ := secret.ParseRef("sim-aes256gcm/mcp-priv-pw")

	hid, _ := inventory.ParseHostID("h-mcp")
	ch, _ := netaddr.ParseCanonicalHost("10.20.0.10")
	ep, _ := netaddr.NewEndpoint(ch, 22)
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	iid, _ := inventory.ParseIdentityID("id-mcp")
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	tagProd, _ := inventory.ParseTag("prod")

	tagDoasProf, _ := inventory.ParseTag("doas-prof")
	pidDoas, _ := inventory.ParseProfileID("p-doas")
	profDoas, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: pidDoas, IdentityRef: algebraic.Some(iid), Execution: algebraic.Some(nodeCsh),
		Privilege: algebraic.Some(doasPol), PrivilegePasswordRef: algebraic.Some(privRef),
		Tags: []inventory.Tag{tagDoasProf},
	})

	nidPriv, _ := inventory.ParseNodeID("priv-managed")
	nPriv, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidPriv, HostRef: hid, IdentityRef: algebraic.Some(iid), Tags: []inventory.Tag{tagProd},
		Execution: algebraic.Some(nodeCsh), Privilege: algebraic.Some(sudoPol),
		PrivilegePasswordRef: algebraic.Some(privRef), Origin: inventory.NewOriginManaged(),
	})
	nidPlain, _ := inventory.ParseNodeID("plain-managed")
	nPlain, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidPlain, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: inventory.NewOriginManaged(),
	})
	nidProfiled, _ := inventory.ParseNodeID("priv-profiled")
	nProfiled, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidProfiled, HostRef: hid, Profiles: []inventory.ProfileID{pidDoas}, Origin: inventory.NewOriginManaged(),
	})

	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
		Profiles: []inventory.Profile{profDoas}, Nodes: []inventory.Node{nPriv, nPlain, nProfiled},
		KnownStores: []string{"sim-aes256gcm"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	store, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	idInfo, _ := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{LocalHost: "ws", LocalUser: "ops", LocalUID: "1000", HomeDir: "/home/ops"})
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: sim.NewSimEnvPort(nil, idInfo), Store: store, Gate: g, Clock: clk, Entropy: rng.Fork(),
		DefaultExecution: algebraic.Some(globalFish), KnownStores: []string{"sim-aes256gcm"},
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	reg, err := NewRegistry(RegistryConfig{Gate: g, Inventory: invSvc})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg, sudoPol, doasPol, privRef, nodeCsh
}

// TestMCPExecAndSelection_EnforceAllowAdHocRulesFalseAndZeroDNS 验证 MCP terminal_exec
// 单命令（exec）、提权（exec_privileged）与批量选择（buildMCPSelectionRequest）在宿主存在活跃 AdHocRules 与 DNSResolver 时，
// 全部强制 AllowAdHocRules=false & AllowDNSResolve=false，绝不命中规则、绝不注入跳板或提权凭据、零 DNS 查询。
func TestMCPExecAndSelection_EnforceAllowAdHocRulesFalseAndZeroDNS(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	reg, hostSvc, dnsRes := mustBuildAdHocRuleExecRegistry(t)
	// 先证实宿主显式 AllowAdHocRules=true 确实命中规则（2 跳 + 提权策略），杜绝空测。
	rtHost, err := hostSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "10.91.0.5", AllowAdHocRules: true})
	if err != nil || !rtHost.MatchedAdHocProfile().IsSome() || len(rtHost.Plan().Hops().Slice()) != 2 || !rtHost.Privilege().IsSome() {
		t.Fatalf("前置条件失配：hostSvc 应命中 AdHocRule 产出 2 跳 + 提权策略，实际 err=%v prof=%v hops=%d priv=%v",
			err, rtHost.MatchedAdHocProfile(), len(rtHost.Plan().Hops().Slice()), rtHost.Privilege())
	}

	dnsBefore := dnsRes.LookupCount()
	// 1. exec 单命令与提权路径：绝不命中 AdHocRule、绝不继承提权策略。
	assertMCPExecTargetNoAdHocRule(t, ctx, reg, "ops@10.91.0.5")
	assertMCPExecTargetNoAdHocRule(t, ctx, reg, "ops@app.rule.internal")
	if _, pErr := reg.buildExecPrivilegedRequest(ctx, terminalExecArgs{
		Action: "exec_privileged", Target: "ops@10.91.0.5", Command: "id",
	}, algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), io.Discard, io.Discard); !errors.Is(pErr, protocol.ErrInvalidParams) {
		t.Fatalf("MCP exec_privileged(ops@10.91.0.5) 严禁继承 AdHocRule 提权策略，期望 ErrInvalidParams，实际=%v", pErr)
	}

	// 2. batch_exec / run_playbook 选择路径：强制 AllowAdHocRules=false & AllowDNSResolve=false，零规则命中。
	selReq := buildMCPSelectionRequest(algebraic.None[playbook.TargetSelector](), []string{"ops@10.91.0.5"}, nil, nil)
	if selReq.AllowAdHocRules || selReq.AllowDNSResolve {
		t.Fatalf("buildMCPSelectionRequest 必须物理关闭 AllowAdHocRules 与 AllowDNSResolve: %+v", selReq)
	}
	selRes, err := reg.inventory.ResolveSelection(ctx, selReq)
	if err != nil || len(selRes.Items()) != 1 {
		t.Fatalf("ResolveSelection(ops@10.91.0.5) 失败: res=%+v err=%v", selRes, err)
	}
	rtSel, ok := selRes.Items()[0].Summary.Payload.(ucinv.ResolvedTarget)
	if !ok || rtSel.MatchedAdHocProfile().IsSome() || len(rtSel.Plan().Hops().Slice()) != 1 || rtSel.Privilege().IsSome() {
		t.Fatalf("MCP ResolveSelection 严禁命中 AdHocRule: rt=%+v", rtSel)
	}
	if dnsRes.LookupCount() != dnsBefore {
		t.Fatalf("MCP exec/selection 全路径必须零 DNS 查询: before=%d after=%d", dnsBefore, dnsRes.LookupCount())
	}
}

func assertMCPExecTargetNoAdHocRule(t *testing.T, ctx context.Context, reg *Registry, target string) {
	t.Helper()
	req, err := reg.buildExecSingleRequest(ctx, terminalExecArgs{
		Action: "exec", Target: target, Command: "id",
	}, algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("buildExecSingleRequest(%s): %v", target, err)
	}
	hops := req.Plan.Hops().Slice()
	if len(hops) != 1 || hops[0].Username().String() != "ops" {
		t.Fatalf("MCP exec(%s) 严禁命中 AdHocRule（期望 1 跳 user=ops），实际 hops=%d user=%s", target, len(hops), hops[0].Username())
	}
}

func mustBuildAdHocRuleExecRegistry(t *testing.T) (*Registry, *ucinv.Service, *sim.SimDNSResolver) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(202612033)
	sink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	hID, _ := inventory.ParseHostID("h-jump")
	ep, _ := netaddr.ParseEndpoint("10.91.0.1:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	iID, _ := inventory.ParseIdentityID("id-rule")
	uRule, _ := option.ParseUsername("ruleops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: uRule, Auth: auth})
	nID, _ := inventory.ParseNodeID("jump-gw")
	nJump, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(iID), Origin: inventory.NewOriginManaged(),
	})
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	privRef, _ := secret.ParseRef("sim-aes256gcm/rule-sudo")
	pj, _ := option.ParseProxyJump("jump-gw")
	pID, _ := inventory.ParseProfileID("p-rule-exec")
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: pID, IdentityRef: algebraic.Some(iID), Proxy: pj,
		Privilege: algebraic.Some(sudoPol), PrivilegePasswordRef: algebraic.Some(privRef),
	})
	cidr, _ := netaddr.ParseIPPrefix("10.91.0.0/24")
	rule, _ := inventory.NewAdHocRule(inventory.AdHocRuleSpec{
		Name: "r-exec", CIDRs: []netaddr.IPPrefix{cidr}, Domains: []string{"rule.internal"}, Profile: pID,
	})
	rules, _ := inventory.NewAdHocRuleSet([]inventory.AdHocRule{rule})
	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
		Profiles: []inventory.Profile{prof}, Nodes: []inventory.Node{nJump},
		KnownStores: []string{"sim-aes256gcm"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	store, _ := sim.NewSimInventoryStore(graph)
	dnsRes := sim.NewSimDNSResolver(nil)
	dnsRes.SetHost("app.rule.internal", "10.91.0.5")
	idInfo, _ := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{LocalHost: "ws", LocalUser: "ops", LocalUID: "1000", HomeDir: "/home/ops"})
	hostSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: sim.NewSimEnvPort(nil, idInfo), Store: store, Gate: g, DNSResolver: dnsRes,
		Clock: clk, Entropy: rng.Fork(), KnownStores: []string{"sim-aes256gcm"},
		AllowAdHocRules: true, AdHocRules: rules,
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	reg, err := NewRegistry(RegistryConfig{Gate: g, Inventory: hostSvc.ForMCPSandbox()})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg, hostSvc, dnsRes
}
