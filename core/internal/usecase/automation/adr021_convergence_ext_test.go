package automation_test

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

type adr021RecordingDialer struct {
	inner   *scriptedDialer
	mu      sync.Mutex
	hops    []plan.HopSpec
	interps []execution.Interpreter
}

func newADR021RecordingDialer(clk ports.Clock) *adr021RecordingDialer {
	d := &adr021RecordingDialer{inner: newScriptedDialer(clk)}
	d.inner.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		d.mu.Lock()
		d.interps = append(d.interps, cmd.Profile().Interpreter())
		d.mu.Unlock()
		_, _ = io.WriteString(stdout, "ok\n")
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	return d
}

func (d *adr021RecordingDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	d.mu.Lock()
	d.hops = append(d.hops, hop)
	d.mu.Unlock()
	return d.inner.DialHop(ctx, hop, dig, parent)
}

func (d *adr021RecordingDialer) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.hops = nil
	d.interps = nil
}

func (d *adr021RecordingDialer) snapshot() ([]plan.HopSpec, []execution.Interpreter) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.hops), slices.Clone(d.interps)
}

type adr021RigOpts struct {
	graph                inventory.Graph
	allowAdHocRules      bool
	adHocRules           inventory.AdHocRuleSet
	disallowForwardAgent bool
	useMCPSandboxInv     bool
	overrides            algebraic.Option[security.NodeOverrides]
	escalator            ports.PrivilegeEscalationPort
}

type adr021Rig struct {
	svc     *automation.Service
	invSvc  *ucinv.Service
	dialer  *adr021RecordingDialer
	dnsRes  *sim.SimDNSResolver
	cleanup func()
}

func newADR021Rig(t *testing.T, opts adr021RigOpts) *adr021Rig {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261203)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	mustOK(t, err, "NewSinkFromEntropy")
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NoElicitFallback: gate.NoElicitFallbackDeny, NodeOverrides: opts.overrides,
	})
	mustOK(t, err, "NewGuardrailPolicy")
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	mustOK(t, err, "NewGate")
	dialer := newADR021RecordingDialer(clk)
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork()})
	mustOK(t, err, "NewPool")
	store, err := sim.NewSimInventoryStore(opts.graph)
	mustOK(t, err, "NewSimInventoryStore")
	dnsRes := sim.NewSimDNSResolver(clk)
	localID, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "workstation", LocalUser: "ops", HomeDir: "/home/ops",
	})
	mustOK(t, err, "NewLocalIdentityInfo")
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: store, Gate: g, Env: sim.NewSimEnvPort(map[string]string{"USER": "ops"}, localID),
		DNSResolver: dnsRes, AllowAdHocRules: opts.allowAdHocRules, AdHocRules: opts.adHocRules,
		Clock: clk, Entropy: rng.Fork(),
	})
	mustOK(t, err, "ucinv.NewService")
	wiredInv := invSvc
	if opts.useMCPSandboxInv {
		wiredInv = invSvc.ForMCPSandbox()
	}
	svc, err := automation.NewService(automation.ServiceConfig{
		Gate: g, Pool: p, Inventory: wiredInv, Escalator: opts.escalator, ScopedFS: sim.NewSimScopedRootFS(clk),
		Clock: clk, Entropy: rng.Fork(), DisallowForwardAgent: opts.disallowForwardAgent,
	})
	mustOK(t, err, "automation.NewService")
	return &adr021Rig{
		svc: svc, invSvc: wiredInv, dialer: dialer, dnsRes: dnsRes,
		cleanup: func() { _ = p.Close(); _ = auditSink.Close() },
	}
}

func mustBuildAdHocProfileGraphAndRules(t *testing.T, cidrStr, domainSuffix string) (inventory.Graph, inventory.AdHocRuleSet) {
	t.Helper()
	idAdHoc, _ := inventory.ParseIdentityID("id-adhoc")
	uAdHoc, _ := option.ParseUsername("adhoc-user")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	identAdHoc, err := inventory.NewIdentity(inventory.IdentitySpec{ID: idAdHoc, User: uAdHoc, Auth: authAg})
	mustOK(t, err, "NewIdentity adhoc")
	bashProf, err := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeInherit)
	mustOK(t, err, "POSIXLaunchProfile bash")
	tagAdHoc, _ := inventory.ParseTag("adhoc-profile-tag")
	profID, _ := inventory.ParseProfileID("prof-adhoc")
	profObj, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: profID, IdentityRef: algebraic.Some(idAdHoc), Execution: algebraic.Some(bashProf), Tags: []inventory.Tag{tagAdHoc},
	})
	mustOK(t, err, "NewProfile adhoc")
	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Identities: []inventory.Identity{identAdHoc}, Profiles: []inventory.Profile{profObj},
	})
	mustOK(t, err, "NewGraph adhoc")
	cidr, err := netaddr.ParseIPPrefix(cidrStr)
	mustOK(t, err, "ParseIPPrefix")
	rule, err := inventory.NewAdHocRule(inventory.AdHocRuleSpec{
		Name: "adhoc-net", CIDRs: []netaddr.IPPrefix{cidr}, Domains: []string{domainSuffix}, Profile: profID,
	})
	mustOK(t, err, "NewAdHocRule")
	rules, err := inventory.NewAdHocRuleSet([]inventory.AdHocRule{rule})
	mustOK(t, err, "NewAdHocRuleSet")
	return graph, rules
}

func mustBuildShellPlaybook(t *testing.T, pbIDRaw string, sel playbook.TargetSelector, whenTags ...string) playbook.Playbook {
	t.Helper()
	pbID, _ := playbook.ParsePlaybookID(pbIDRaw)
	act, err := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo ok"})
	mustOK(t, err, "NewStepShell")
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: pbIDRaw, OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(mustStep(t, "s1", act, whenTags...)),
	})
	mustOK(t, err, "NewPlaybook")
	return pb
}

func assertNoAdHocProfileApplied(t *testing.T, label string, dialer *adr021RecordingDialer, dnsRes *sim.SimDNSResolver) {
	t.Helper()
	hops, interps := dialer.snapshot()
	if len(hops) == 0 {
		t.Fatalf("%s: 期望至少完成一次拨号", label)
	}
	for _, h := range hops {
		if h.Username().String() != "ops" {
			t.Fatalf("%s: 沙箱必须阻止 AdHocRule Profile 注入身份，期望 ops，实际=%s", label, h.Username())
		}
	}
	for _, interp := range interps {
		if interp == execution.InterpreterBash {
			t.Fatalf("%s: 沙箱不得继承 AdHocRule Profile.Execution(bash)", label)
		}
	}
	if dnsRes.LookupCount() != 0 {
		t.Fatalf("%s: 沙箱必须强关 AllowDNSResolve，期望 DNS 次数=0，实际=%d", label, dnsRes.LookupCount())
	}
}

// TestADR021_DisallowForwardAgentClampsAdHocRulesAndDNS 验证 ADR-021 R-B4：
// 在 DisallowForwardAgent=true（MCP 沙箱）下，即便底层 inventory 配置了 AllowAdHocRules=true 与匹配规则，
// 且调用方在请求顶层与 Selection 内均显式置 AllowAdHocRules=true 与 AllowDNSResolve=true，
// BatchExec 与 RunPlaybook 的全部解析路径均强制关断为 false，零 AdHocRule 命中且零 DNS 解析调用。
func TestADR021_DisallowForwardAgentClampsAdHocRulesAndDNS(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	graph, rules := mustBuildAdHocProfileGraphAndRules(t, "10.21.0.0/16", "adhoc.internal")
	rig := newADR021Rig(t, adr021RigOpts{
		graph: graph, allowAdHocRules: true, adHocRules: rules, disallowForwardAgent: true,
	})
	defer rig.cleanup()
	rig.dnsRes.SetHost("box.adhoc.internal", "10.21.9.9")

	cmdPlan := makeCmdPlan(t, "echo ok")

	// 1. BatchExec + Selection（顶层与 Selection 均置 AllowAdHocRules=true & AllowDNSResolve=true）。
	_, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Selection: algebraic.Some(resolver.SelectionRequest{
			Targets: []string{"10.21.1.5"}, AllowAdHocRules: true, AllowDNSResolve: true,
		}),
		AllowAdHocRules: true, AllowDNSResolve: true, Command: cmdPlan,
	})
	mustOK(t, err, "BatchExec(Selection) under DisallowForwardAgent")
	assertNoAdHocProfileApplied(t, "BatchExec(Selection)", rig.dialer, rig.dnsRes)

	// 2. BatchExec + Selector（域名后缀目标叠加 AllowAdHocRules=true & AllowDNSResolve=true）。
	rig.dialer.reset()
	domNodeID, _ := inventory.ParseNodeID("box.adhoc.internal")
	selDom, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: []inventory.NodeID{domNodeID}})
	mustOK(t, err, "NewTargetSelector domain")
	_, err = rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Selector: algebraic.Some(selDom), AllowAdHocRules: true, AllowDNSResolve: true, Command: cmdPlan,
	})
	mustOK(t, err, "BatchExec(Selector) under DisallowForwardAgent")
	assertNoAdHocProfileApplied(t, "BatchExec(Selector)", rig.dialer, rig.dnsRes)

	// 3. RunPlaybook + Selection 与 RunPlaybook + Playbook.Target 双路径。
	rig.dialer.reset()
	pbDom := mustBuildShellPlaybook(t, "pb-sandbox-clamp", selDom)
	_, err = rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pbDom,
		Selection: algebraic.Some(resolver.SelectionRequest{
			Targets: []string{"10.21.1.7"}, AllowAdHocRules: true, AllowDNSResolve: true,
		}),
		AllowAdHocRules: true, AllowDNSResolve: true,
	})
	mustOK(t, err, "RunPlaybook(Selection) under DisallowForwardAgent")
	assertNoAdHocProfileApplied(t, "RunPlaybook(Selection)", rig.dialer, rig.dnsRes)

	rig.dialer.reset()
	domNodeID2, _ := inventory.ParseNodeID("box2.adhoc.internal")
	selDom2, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: []inventory.NodeID{domNodeID2}})
	mustOK(t, err, "NewTargetSelector domain2")
	pbDom2 := mustBuildShellPlaybook(t, "pb-sandbox-clamp-2", selDom2)
	_, err = rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pbDom2, AllowAdHocRules: true, AllowDNSResolve: true,
	})
	mustOK(t, err, "RunPlaybook(Selector) under DisallowForwardAgent")
	assertNoAdHocProfileApplied(t, "RunPlaybook(Selector)", rig.dialer, rig.dnsRes)

	// 4. 纵深防线：使用 invSvc.ForMCPSandbox() 时即便非受限 automation.Service 置 AllowAdHocRules=true 亦无法触发规则。
	mcpRig := newADR021Rig(t, adr021RigOpts{
		graph: graph, allowAdHocRules: true, adHocRules: rules, disallowForwardAgent: false, useMCPSandboxInv: true,
	})
	defer mcpRig.cleanup()
	_, err = mcpRig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Selection:       algebraic.Some(resolver.SelectionRequest{Targets: []string{"10.21.1.8"}, AllowAdHocRules: true}),
		AllowAdHocRules: true, Command: cmdPlan,
	})
	mustOK(t, err, "BatchExec with ForMCPSandbox")
	assertNoAdHocProfileApplied(t, "ForMCPSandbox", mcpRig.dialer, mcpRig.dnsRes)
}

func mustBuildProfilesAndDefaultIdentityGraph(t *testing.T) inventory.Graph {
	t.Helper()
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idDef, _ := inventory.ParseIdentityID("id-default")
	uDef, _ := option.ParseUsername("default-ops")
	identDef, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idDef, User: uDef, Auth: authAg})
	idProf, _ := inventory.ParseIdentityID("id-prof")
	uProf, _ := option.ParseUsername("prof-ops")
	identProf, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idProf, User: uProf, Auth: authAg})

	bashProf, _ := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeInherit)
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	tagProfWeb, _ := inventory.ParseTag("prof-web-tag")
	tagProfDB, _ := inventory.ParseTag("prof-db-tag")
	profWebID, _ := inventory.ParseProfileID("prof-web")
	profWeb, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: profWebID, IdentityRef: algebraic.Some(idProf), Execution: algebraic.Some(bashProf),
		Privilege: algebraic.Some(sudoPol), Tags: []inventory.Tag{tagProfWeb},
	})
	mustOK(t, err, "NewProfile prof-web")
	profDBID, _ := inventory.ParseProfileID("prof-db")
	profDB, err := inventory.NewProfile(inventory.ProfileSpec{ID: profDBID, Tags: []inventory.Tag{tagProfDB}})
	mustOK(t, err, "NewProfile prof-db")

	mustHost := func(idStr, epStr string) inventory.Host {
		hid, _ := inventory.ParseHostID(idStr)
		ep, _ := netaddr.ParseEndpoint(epStr)
		h, hErr := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
		mustOK(t, hErr, "NewHost "+idStr)
		return h
	}
	mustNode := func(idStr string, hid inventory.HostID, pid inventory.ProfileID) inventory.Node {
		nid, _ := inventory.ParseNodeID(idStr)
		n, nErr := inventory.NewNode(inventory.NodeSpec{
			ID: nid, HostRef: hid, Profiles: []inventory.ProfileID{pid}, Origin: inventory.NewOriginManaged(),
		})
		mustOK(t, nErr, "NewNode "+idStr)
		return n
	}
	hWeb, hDB, hDeny := mustHost("h-web", "10.22.0.1:22"), mustHost("h-db", "10.22.0.2:22"), mustHost("h-deny", "10.22.0.3:22")
	nWeb := mustNode("n-prof-web", hWeb.ID(), profWebID)
	nDB := mustNode("n-default-id", hDB.ID(), profDBID)
	nDeny := mustNode("n-denied", hDeny.ID(), profWebID)

	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hWeb, hDB, hDeny}, Identities: []inventory.Identity{identDef, identProf},
		Profiles: []inventory.Profile{profWeb, profDB}, DefaultIdentity: algebraic.Some(idDef),
		Nodes: []inventory.Node{nWeb, nDB, nDeny},
	})
	mustOK(t, err, "NewGraph profiles+default_identity")
	return graph
}

// TestADR021_ProfilesDefaultIdentityProfileTagsAndNodeOverrides 验证 ADR-021 R-B6：
// 批量执行与 Playbook 命中带 Profiles 与 DefaultIdentity 的托管节点时，正确继承身份、Execution、Privilege 与 Profile.Tags，
// 支持按 Profile.Tags 选择与 Playbook WhenTags 过滤、按继承身份 user@host 排除，且严格执行 node_overrides 门控防绕过。
func TestADR021_ProfilesDefaultIdentityProfileTagsAndNodeOverrides(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	graph := mustBuildProfilesAndDefaultIdentityGraph(t)
	denyRule, err := security.NewNodeOverrideRuleWithFloor("n-denied", security.RiskSafe, security.DecisionKindDeny)
	mustOK(t, err, "NewNodeOverrideRuleWithFloor")
	ov, err := security.NewNodeOverrides(denyRule)
	mustOK(t, err, "NewNodeOverrides")
	esc := &recordingEscalator{inner: sim.NewSimPrivilegeEscalator()}
	rig := newADR021Rig(t, adr021RigOpts{graph: graph, overrides: algebraic.Some(ov), escalator: esc})
	defer rig.cleanup()

	tagProfWeb, _ := inventory.ParseTag("prof-web-tag")
	tagProfDB, _ := inventory.ParseTag("prof-db-tag")
	nDenyID, _ := inventory.ParseNodeID("n-denied")
	cmdPlan := makeCmdPlan(t, "echo ok")

	// 1. BatchExec 按 Profile.Tags=prof-web-tag 选择（排除 n-denied），继承 Profile 的身份 prof-ops、bash 与 sudo 提权。
	repWeb, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Selection: algebraic.Some(resolver.SelectionRequest{
			Tags: []inventory.Tag{tagProfWeb}, ExcludeNodes: []string{"n-denied"},
		}),
		Command: cmdPlan,
	})
	mustOK(t, err, "BatchExec Profile.Tags prof-web")
	if repWeb.SucceededCount() != 1 || repWeb.Results()[0].NodeID().String() != "n-prof-web" {
		t.Fatalf("期望命中 n-prof-web，实际=%+v", repWeb.Results())
	}
	hops, _ := rig.dialer.snapshot()
	if len(hops) != 1 || hops[0].Username().String() != "prof-ops" {
		t.Fatalf("期望继承 Profile 身份 prof-ops，实际=%+v", hops)
	}
	if calls := esc.snapshot(); len(calls) != 1 || calls[0].Method() != ports.PrivilegeMethodSudo {
		t.Fatalf("期望继承 Profile sudo 提权，实际=%+v", calls)
	}

	// 2. BatchExec 按 Profile.Tags=prof-db-tag 选择，节点与 Profile 均无显式 IdentityRef -> 回落 Graph.DefaultIdentity(default-ops)。
	rig.dialer.reset()
	repDB, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Selection: algebraic.Some(resolver.SelectionRequest{Tags: []inventory.Tag{tagProfDB}}),
		Command:   cmdPlan,
	})
	mustOK(t, err, "BatchExec DefaultIdentity via Profile.Tags")
	if repDB.SucceededCount() != 1 || repDB.Results()[0].NodeID().String() != "n-default-id" {
		t.Fatalf("期望命中 n-default-id，实际=%+v", repDB.Results())
	}
	if hopsDB, _ := rig.dialer.snapshot(); len(hopsDB) != 1 || hopsDB[0].Username().String() != "default-ops" {
		t.Fatalf("期望继承 DefaultIdentity 用户 default-ops，实际=%+v", hopsDB)
	}

	// 3. --all 叠加按继承身份的 --exclude default-ops@10.22.0.2（以及 n-denied）仅余 n-prof-web。
	repExcl, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Selection: algebraic.Some(resolver.SelectionRequest{
			All: true, ExcludeNodes: []string{"default-ops@10.22.0.2", "n-denied"},
		}),
		Command: cmdPlan,
	})
	mustOK(t, err, "BatchExec exclude by inherited DefaultIdentity user@host")
	if len(repExcl.Results()) != 1 || repExcl.Results()[0].NodeID().String() != "n-prof-web" {
		t.Fatalf("按继承身份排除后期望仅余 n-prof-web，实际=%+v", repExcl.Results())
	}

	// 4. RunPlaybook 命中 Profile.Tags + WhenTags 匹配 Profile.Tags，以及 node_overrides 防绕过。
	assertADR021ProfilePlaybookAndNodeOverridesDeny(t, ctx, rig, tagProfWeb, nDenyID, cmdPlan)
}

func assertADR021ProfilePlaybookAndNodeOverridesDeny(
	t *testing.T,
	ctx context.Context,
	rig *adr021Rig,
	tagProfWeb inventory.Tag,
	nDenyID inventory.NodeID,
	cmdPlan execution.CommandPlan,
) {
	t.Helper()
	selWebExcl, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		Tags: []inventory.Tag{tagProfWeb}, ExcludeNodes: []inventory.NodeID{nDenyID},
	})
	pbWeb := mustBuildShellPlaybook(t, "pb-prof-tags", selWebExcl, "prof-web-tag")
	pbRes, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pbWeb})
	mustOK(t, err, "RunPlaybook Profile.Tags + WhenTags")
	if len(pbRes.Report().Nodes()) != 1 || pbRes.Report().Nodes()[0].Status() != playbook.NodeStatusChanged {
		t.Fatalf("Playbook WhenTags 应匹配 Profile.Tags 并执行步骤，实际=%+v", pbRes.Report().Nodes())
	}

	// node_overrides 防绕过：通过 Profile.Tags 选入 n-denied 时，BatchExec 与 RunPlaybook 均须被门控拒绝且零新拨号。
	rig.dialer.reset()
	if _, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Selection: algebraic.Some(resolver.SelectionRequest{Tags: []inventory.Tag{tagProfWeb}}),
		Command:   cmdPlan,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("BatchExec 按 Profile.Tags 选中 n-denied 必须被 node_overrides 拒绝，实际=%v", err)
	}
	selWebAll, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Tags: []inventory.Tag{tagProfWeb}})
	pbDenied := mustBuildShellPlaybook(t, "pb-prof-denied", selWebAll, "prof-web-tag")
	if _, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pbDenied}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("RunPlaybook 按 Profile.Tags 选中 n-denied 必须被 node_overrides 拒绝，实际=%v", err)
	}
	if deniedHops, _ := rig.dialer.snapshot(); len(deniedHops) != 0 {
		t.Fatalf("node_overrides 拒绝路径不得产生拨号，实际=%+v", deniedHops)
	}
}

// TestADR021_AllowAdHocRulesNonSandboxAndNodeOverridesGuard 验证 ADR-021 R-B3 / R-B4：
// 非沙箱视图下默认零值 AllowAdHocRules=false 保持失败关闭；显式置 AllowAdHocRules=true 后命中 AdHocRule -> Profile
// （身份/Execution/Profile.Tags 全链路生效），且严格受 guardrail.node_overrides 门控约束不得绕过。
func TestADR021_AllowAdHocRulesNonSandboxAndNodeOverridesGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	graph, rules := mustBuildAdHocProfileGraphAndRules(t, "10.23.0.0/16", "adhoc.internal")
	denyIP, _ := security.NewNodeOverrideRuleWithFloor("10.23.0.99", security.RiskSafe, security.DecisionKindDeny)
	denyDom, _ := security.NewNodeOverrideRuleWithFloor("deny.adhoc.internal", security.RiskSafe, security.DecisionKindDeny)
	ov, err := security.NewNodeOverrides(denyIP, denyDom)
	mustOK(t, err, "NewNodeOverrides")
	rig := newADR021Rig(t, adr021RigOpts{
		graph: graph, allowAdHocRules: true, adHocRules: rules, disallowForwardAgent: false, overrides: algebraic.Some(ov),
	})
	defer rig.cleanup()
	cmdPlan := makeCmdPlan(t, "echo ok")

	// 1. 零值失败关闭：未置 AllowAdHocRules=true 时不命中 AdHocRule（沿用 env ops 与默认 server 解释器）。
	_, err = rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Selection: algebraic.Some(resolver.SelectionRequest{Targets: []string{"10.23.0.10"}}),
		Command:   cmdPlan,
	})
	mustOK(t, err, "BatchExec default AllowAdHocRules=false")
	assertNoAdHocProfileApplied(t, "AllowAdHocRules=false", rig.dialer, rig.dnsRes)

	// 2. 非沙箱显式置 AllowAdHocRules=true：命中 prof-adhoc，继承 adhoc-user 与 bash 解释器。
	rig.dialer.reset()
	_, err = rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Selection:       algebraic.Some(resolver.SelectionRequest{Targets: []string{"10.23.0.11"}}),
		AllowAdHocRules: true, Command: cmdPlan,
	})
	mustOK(t, err, "BatchExec AllowAdHocRules=true")
	hops, interps := rig.dialer.snapshot()
	if len(hops) != 1 || hops[0].Username().String() != "adhoc-user" || !slices.Contains(interps, execution.InterpreterBash) {
		t.Fatalf("非沙箱 AllowAdHocRules=true 期望命中 prof-adhoc(adhoc-user/bash)，实际 hops=%+v interps=%+v", hops, interps)
	}

	// 3. RunPlaybook 非沙箱 AllowAdHocRules=true：命中 prof-adhoc 且 WhenTags 匹配 Profile.Tags。
	rig.dialer.reset()
	selAll, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pbAdHoc := mustBuildShellPlaybook(t, "pb-adhoc-allow", selAll, "adhoc-profile-tag")
	pbRes, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pbAdHoc, Selection: algebraic.Some(resolver.SelectionRequest{Targets: []string{"10.23.0.12"}}), AllowAdHocRules: true,
	})
	mustOK(t, err, "RunPlaybook AllowAdHocRules=true")
	if len(pbRes.Report().Nodes()) != 1 || pbRes.Report().Nodes()[0].Status() != playbook.NodeStatusChanged {
		t.Fatalf("Playbook AllowAdHocRules=true 期望 WhenTags 命中 Profile.Tags 并执行，实际=%+v", pbRes.Report().Nodes())
	}
	if hopsPB, interpsPB := rig.dialer.snapshot(); len(hopsPB) != 1 || hopsPB[0].Username().String() != "adhoc-user" || !slices.Contains(interpsPB, execution.InterpreterBash) {
		t.Fatalf("Playbook AllowAdHocRules=true 期望命中 prof-adhoc，实际 hops=%+v interps=%+v", hopsPB, interpsPB)
	}

	// 4. AllowAdHocRules=true 绝不可越过 node_overrides（覆盖裸 IP、非 22 端口、多用户与大写域名后缀）。
	rig.dialer.reset()
	for _, target := range []string{"10.23.0.99", "10.23.0.99:2222", "other@10.23.0.99", "DENY.ADHOC.INTERNAL"} {
		sel := algebraic.Some(resolver.SelectionRequest{Targets: []string{target}, AllowAdHocRules: true})
		if _, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{Selection: sel, AllowAdHocRules: true, Command: cmdPlan}); !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("BatchExec AllowAdHocRules=true 目标 %q 不得越过 node_overrides，实际=%v", target, err)
		}
		if _, err := rig.svc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pbAdHoc, Selection: sel, AllowAdHocRules: true}); !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("RunPlaybook AllowAdHocRules=true 目标 %q 不得越过 node_overrides，实际=%v", target, err)
		}
	}
	if deniedHops, _ := rig.dialer.snapshot(); len(deniedHops) != 0 {
		t.Fatalf("node_overrides 拒绝路径不得产生任何拨号，实际=%+v", deniedHops)
	}
}
