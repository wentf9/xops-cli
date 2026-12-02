package automation_test

import (
	"context"
	"errors"
	"slices"
	"strings"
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

type forwardAgentRecordingDialer struct {
	inner     *sim.SimDialer
	mu        sync.Mutex
	lastHops  []plan.HopSpec
	dialCount int
}

func (d *forwardAgentRecordingDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	d.mu.Lock()
	d.dialCount++
	d.lastHops = append(d.lastHops, hop)
	d.mu.Unlock()
	return d.inner.DialHop(ctx, hop, dig, parent)
}

func (d *forwardAgentRecordingDialer) snapshotHops() []plan.HopSpec {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.lastHops)
}

func (d *forwardAgentRecordingDialer) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dialCount
}

func (d *forwardAgentRecordingDialer) resetHops() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastHops = nil
}

func newPlaybookForwardAgentRig(t *testing.T, disallowFA bool) (*automation.Service, *ucinv.Service, *sim.SimDiagnosticSink, *forwardAgentRecordingDialer, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261129)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile:   gate.PolicyProfileDirectOperator,
		Policy:    pol,
		AuditSink: auditSink,
		Clock:     clk,
		Entropy:   rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	recDialer := &forwardAgentRecordingDialer{inner: sim.NewSimDialer(clk, rng.Fork())}
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: recDialer, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	hID, _ := inventory.ParseHostID("h-fa")
	ep, _ := netaddr.ParseEndpoint("10.90.0.10:22")
	hostObj, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	idID, _ := inventory.ParseIdentityID("id-fa")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	identObj, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: uOps, Auth: authAg})
	nID, _ := inventory.ParseNodeID("web-fa")
	tagWeb, _ := inventory.ParseTag("web")
	nodeObj, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idID), Tags: []inventory.Tag{tagWeb}, Origin: inventory.NewOriginManaged(),
	})
	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hostObj}, Identities: []inventory.Identity{identObj}, Nodes: []inventory.Node{nodeObj},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	invStore, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	diagSink := sim.NewSimDiagnosticSink()
	var zeroLocalID ports.LocalIdentityInfo
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store:          invStore,
		Gate:           g,
		Env:            sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		GlobalOptions:  option.UnsetOptionLayer().WithForwardAgent(true),
		Clock:          clk,
		Entropy:        rng.Fork(),
		DiagnosticSink: diagSink,
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	autoSvc, err := automation.NewService(automation.ServiceConfig{
		Gate:                 g,
		Pool:                 p,
		Inventory:            invSvc,
		ScopedFS:             sim.NewSimScopedRootFS(clk),
		Clock:                clk,
		Entropy:              rng.Fork(),
		DiagnosticSink:       diagSink,
		DisallowForwardAgent: disallowFA,
	})
	if err != nil {
		t.Fatalf("automation.NewService: %v", err)
	}
	cleanup := func() { _ = p.Close() }
	return autoSvc, invSvc, diagSink, recDialer, cleanup
}

func mustSimplePlaybook(t *testing.T) playbook.Playbook {
	t.Helper()
	stID, _ := playbook.ParseStepID("check")
	act, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo ok"})
	st, _ := playbook.NewStep(playbook.StepSpec{ID: stID, Name: "check", Action: act})
	pbID, _ := playbook.ParsePlaybookID("pb-fa")
	tagWeb, _ := inventory.ParseTag("web")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Tags: []inventory.Tag{tagWeb}})
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "pb-fa", OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(st),
	})
	if err != nil {
		t.Fatalf("NewPlaybook: %v", err)
	}
	return pb
}

func hasForwardAgentClipDiag(recs []ports.DiagnosticRecord) bool {
	for _, r := range recs {
		if strings.Contains(r.Message(), "ForwardAgent") && strings.Contains(r.Message(), "clipped") {
			return true
		}
	}
	return false
}

// TestAutomation_S3T3_PlaybookForwardAgentClipAndExplicitReject 验证 ADR-019 A2：
//   - Playbook 始终将配置继承的 ForwardAgent 裁剪为禁用并发出无锁诊断警告（含资产选择器解析与预解析 TargetNode 双路径）；
//   - Playbook 若收到显式 CLIOptions ForwardAgent（默认或自定义路径）必须硬拒绝 ErrInvalidRequest+ErrUnsupported 且零拨号；
//   - BatchExec 在 DisallowForwardAgent=true（MCP 视图）下执行对称裁剪与显式拒绝。
func TestAutomation_S3T3_PlaybookForwardAgentClipAndExplicitReject(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	autoSvc, invSvc, diagSink, dialer, cleanup := newPlaybookForwardAgentRig(t, false)
	defer cleanup()

	pb := mustSimplePlaybook(t)
	// 1. 显式 CLIOptions 请求开启 ForwardAgent（yes / 自定义路径）必须在 Playbook 中硬拒绝且零拨号。
	customFA, err := option.ParseForwardAgent("/run/custom-agent.sock")
	if err != nil {
		t.Fatalf("ParseForwardAgent: %v", err)
	}
	for _, cliOpts := range []option.OptionLayer{
		option.UnsetOptionLayer().WithForwardAgent(true),
		option.UnsetOptionLayer().WithForwardAgentSpec(customFA),
	} {
		if _, err := autoSvc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pb, CLIOptions: cliOpts}); !errors.Is(err, automation.ErrInvalidRequest) || !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("Playbook 显式 ForwardAgent 期望 ErrInvalidRequest+ErrUnsupported，实际=%v", err)
		}
	}
	if dialer.count() != 0 {
		t.Fatalf("Playbook 显式 ForwardAgent 拒绝路径不得拨号，实际=%d", dialer.count())
	}

	// 2. 配置继承 ForwardAgent=true（通过 GlobalOptions 注入）：Playbook 裁剪为禁用并成功执行 + 发出无锁诊断警告。
	res, err := autoSvc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pb})
	if err != nil || !res.IsValid() || res.Aborted() || res.HasUnknownOutcome() {
		t.Fatalf("Playbook 继承 ForwardAgent 裁剪后期望成功，实际 err=%v res=%+v", err, res)
	}
	if hops := dialer.snapshotHops(); len(hops) == 0 || hops[0].Transport().ForwardAgent() {
		t.Fatalf("Playbook 拨号跳板必须已剥离 ForwardAgent，实际 hops=%+v", hops)
	}
	if !hasForwardAgentClipDiag(diagSink.Records()) {
		t.Fatalf("期望向 DiagnosticSink 发出 ForwardAgent 裁剪警告，实际=%+v", diagSink.Records())
	}

	// 3. 预解析 TargetNode 已携带 ForwardAgent=true：Playbook 必须剥离计划内 ForwardAgent、发出诊断警告且拨号跳板 ForwardAgent==false。
	assertPreResolvedPlaybookForwardAgentClip(t, ctx, autoSvc, invSvc, diagSink, dialer, pb)

	// 4. BatchExec 在 DisallowForwardAgent=true 下执行对称裁剪与显式拒绝。
	assertBatchExecDisallowForwardAgent(t, ctx)
}

func assertPreResolvedPlaybookForwardAgentClip(
	t *testing.T,
	ctx context.Context,
	autoSvc *automation.Service,
	invSvc *ucinv.Service,
	diagSink *sim.SimDiagnosticSink,
	dialer *forwardAgentRecordingDialer,
	pb playbook.Playbook,
) {
	t.Helper()
	diagSink.Reset()
	dialer.resetHops()
	preResolved, err := invSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "web-fa"})
	if err != nil || !preResolved.Policy().ForwardAgent() {
		t.Fatalf("预解析节点期望继承 ForwardAgent=true，实际 err=%v fa=%v", err, preResolved.Policy().ForwardAgent())
	}
	nid, _ := inventory.ParseNodeID("web-fa")
	tagWeb, _ := inventory.ParseTag("web")
	tn, err := automation.NewTargetNode(automation.TargetNodeSpec{NodeID: nid, Plan: preResolved.Plan(), Tags: []inventory.Tag{tagWeb}})
	if err != nil {
		t.Fatalf("NewTargetNode: %v", err)
	}
	resPre, err := autoSvc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pb, Targets: []automation.TargetNode{tn}})
	if err != nil || !resPre.IsValid() || resPre.Aborted() || resPre.HasUnknownOutcome() {
		t.Fatalf("预解析 TargetNode Playbook 期望成功，实际 err=%v", err)
	}
	if !hasForwardAgentClipDiag(diagSink.Records()) {
		t.Fatalf("预解析 TargetNode 携带 ForwardAgent 时须发出裁剪警告，实际=%+v", diagSink.Records())
	}
	// Neon P2-#8 / Carbon P2-2：预解析计划必须经 WithoutForwardAgent 实际剥离 ForwardAgent，
	// 池内不会命中带 ForwardAgent=true 的跳板规格。
	hops := dialer.snapshotHops()
	for i, h := range hops {
		if h.Transport().ForwardAgent() {
			t.Fatalf("预解析 TargetNode 剥离后拨号跳板[%d] 仍携带 ForwardAgent=true: %+v", i, h)
		}
	}
	if len(hops) == 0 {
		// 即使复用前置同一不含 ForwardAgent 的池连接（0 新拨号），也已证明跳板 PlanDigest 已与剥离态一致；
		// 再用全新目标验证真实拨号跳板 ForwardAgent==false。
		assertFreshPreResolvedDialStripped(t, ctx, pb)
	}
}

func assertFreshPreResolvedDialStripped(t *testing.T, ctx context.Context, pb playbook.Playbook) {
	t.Helper()
	autoSvc, invSvc, diagSink, dialer, cleanup := newPlaybookForwardAgentRig(t, false)
	defer cleanup()
	preResolved, err := invSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "web-fa"})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	preHop, _ := preResolved.Plan().Target()
	if !preHop.Transport().ForwardAgent() {
		t.Fatalf("预解析计划末跳期望携带 ForwardAgent=true")
	}
	nid, _ := inventory.ParseNodeID("web-fa")
	tagWeb, _ := inventory.ParseTag("web")
	tn, err := automation.NewTargetNode(automation.TargetNodeSpec{NodeID: nid, Plan: preResolved.Plan(), Tags: []inventory.Tag{tagWeb}})
	if err != nil {
		t.Fatalf("NewTargetNode: %v", err)
	}
	res, err := autoSvc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pb, Targets: []automation.TargetNode{tn}})
	if err != nil || !res.IsValid() || res.Aborted() {
		t.Fatalf("全新连接池预解析 TargetNode Playbook 期望成功，实际 err=%v", err)
	}
	if hops := dialer.snapshotHops(); len(hops) == 0 || hops[0].Transport().ForwardAgent() {
		t.Fatalf("预解析 TargetNode 实际拨号跳板必须已剥离 ForwardAgent=false，实际 hops=%+v", hops)
	}
	if !hasForwardAgentClipDiag(diagSink.Records()) {
		t.Fatalf("预解析 TargetNode 期望发出裁剪诊断，实际=%+v", diagSink.Records())
	}
}

func assertBatchExecDisallowForwardAgent(t *testing.T, ctx context.Context) {
	t.Helper()
	autoSvc, _, diagSink, dialer, cleanup := newPlaybookForwardAgentRig(t, true)
	defer cleanup()

	tagWeb, _ := inventory.ParseTag("web")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Tags: []inventory.Tag{tagWeb}})
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	if _, err := autoSvc.BatchExec(ctx, automation.BatchExecRequest{
		Selector:   algebraic.Some(sel),
		CLIOptions: option.UnsetOptionLayer().WithForwardAgent(true),
		Command:    cmdPlan,
	}); !errors.Is(err, automation.ErrInvalidRequest) || !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("DisallowForwardAgent BatchExec 显式 ForwardAgent 期望 ErrInvalidRequest+ErrUnsupported，实际=%v", err)
	}
	if dialer.count() != 0 {
		t.Fatalf("显式拒绝路径不得拨号，实际=%d", dialer.count())
	}
	rep, err := autoSvc.BatchExec(ctx, automation.BatchExecRequest{
		Selector: algebraic.Some(sel),
		Command:  cmdPlan,
	})
	if err != nil || rep.FailedCount() != 0 {
		t.Fatalf("DisallowForwardAgent BatchExec 裁剪继承 ForwardAgent 期望成功，实际 err=%v failed=%d", err, rep.FailedCount())
	}
	if hops := dialer.snapshotHops(); len(hops) == 0 || hops[0].Transport().ForwardAgent() {
		t.Fatalf("DisallowForwardAgent BatchExec 跳板须已裁剪 ForwardAgent，实际=%+v", hops)
	}
	if !hasForwardAgentClipDiag(diagSink.Records()) {
		t.Fatalf("DisallowForwardAgent BatchExec 期望发出裁剪诊断，实际=%+v", diagSink.Records())
	}
	// ADR-021 R-B4：即使调用方显式置 AllowDNSResolve=true / AllowAdHocRules=true，
	// 在 DisallowForwardAgent=true（MCP 视图）下必须强制裁剪为 false，零 DNS 探测且不命中顶层 AdHocRules。
	assertBatchExecDisallowDNSAndAdHocClamp(t, ctx, cmdPlan)
}

func assertBatchExecDisallowDNSAndAdHocClamp(t *testing.T, ctx context.Context, cmdPlan execution.CommandPlan) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261224)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NoElicitFallback: gate.NoElicitFallbackDeny,
	})
	g, _ := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	recDialer := &forwardAgentRecordingDialer{inner: sim.NewSimDialer(clk, rng.Fork())}
	p, _ := pool.NewPool(ctx, pool.PoolConfig{Dialer: recDialer, Clock: clk, Entropy: rng.Fork()})
	defer func() { _ = p.Close() }()
	dnsRes := sim.NewSimDNSResolver(clk)
	dnsRes.SetHost("app.corp.example", "198.51.100.88")
	hID, _ := inventory.ParseHostID("h-app")
	ep, _ := netaddr.ParseEndpoint("app.corp.example:22")
	hostObj, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	idID, _ := inventory.ParseIdentityID("id-app")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	identObj, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: uOps, Auth: authAg})
	idRule, _ := inventory.ParseIdentityID("id-adhoc-rule")
	uRule, _ := option.ParseUsername("adhoc-rule-user")
	identRule, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idRule, User: uRule, Auth: authAg})
	profID, _ := inventory.ParseProfileID("prof-adhoc-clamp")
	profObj, err := inventory.NewProfile(inventory.ProfileSpec{ID: profID, IdentityRef: algebraic.Some(idRule)})
	if err != nil {
		t.Fatalf("NewProfile: %v", err)
	}
	nID, _ := inventory.ParseNodeID("app-node")
	nodeObj, _ := inventory.NewNode(inventory.NodeSpec{ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idID), Origin: inventory.NewOriginManaged()})
	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hostObj}, Identities: []inventory.Identity{identObj, identRule},
		Profiles: []inventory.Profile{profObj}, Nodes: []inventory.Node{nodeObj},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	invStore, _ := sim.NewSimInventoryStore(graph)
	cidr, _ := netaddr.ParseIPPrefix("198.51.100.0/24")
	rule, _ := inventory.NewAdHocRule(inventory.AdHocRuleSpec{
		Name: "clamp-net", CIDRs: []netaddr.IPPrefix{cidr}, Profile: profID,
	})
	rules, _ := inventory.NewAdHocRuleSet([]inventory.AdHocRule{rule})
	localID, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "workstation", LocalUser: "ops", HomeDir: "/home/ops",
	})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store:           invStore,
		Gate:            g,
		Env:             sim.NewSimEnvPort(map[string]string{"USER": "ops"}, localID),
		DNSResolver:     dnsRes,
		AllowAdHocRules: true,
		AdHocRules:      rules,
		Clock:           clk,
		Entropy:         rng.Fork(),
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	autoSvc, err := automation.NewService(automation.ServiceConfig{
		Gate: g, Pool: p, Inventory: invSvc, ScopedFS: sim.NewSimScopedRootFS(clk),
		Clock: clk, Entropy: rng.Fork(), DisallowForwardAgent: true,
	})
	if err != nil {
		t.Fatalf("automation.NewService: %v", err)
	}
	if _, err := autoSvc.BatchExec(ctx, automation.BatchExecRequest{
		Selection: algebraic.Some(resolver.SelectionRequest{
			Nodes:           []string{nID.String()},
			Targets:         []string{"198.51.100.88"},
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		}),
		Command:         cmdPlan,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	}); err != nil {
		t.Fatalf("BatchExec(DisallowFA): %v", err)
	}
	if dnsRes.LookupCount() != 0 {
		t.Fatalf("DisallowForwardAgent=true 下 AllowDNSResolve 必须被强制裁剪为 false，实际 DNS 次数=%d", dnsRes.LookupCount())
	}
	for _, hop := range recDialer.snapshotHops() {
		if hop.Username().String() == "adhoc-rule-user" {
			t.Fatalf("DisallowForwardAgent=true 下 AllowAdHocRules 必须被强制裁剪为 false，不得命中 AdHocRule Profile: %+v", hop)
		}
	}
}
