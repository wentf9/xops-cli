package automation_test

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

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
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
)

func buildAutoSelectorGraph(t *testing.T) inventory.Graph {
	t.Helper()
	tagWeb, _ := inventory.ParseTag("web")
	tagCanary, _ := inventory.ParseTag("canary")
	tagProd, _ := inventory.ParseTag("prod")
	hAlVIP, _ := inventory.ParseAlias("vip-10")
	nAlWeb, _ := inventory.ParseAlias("web-al")

	hWebID, _ := inventory.ParseHostID("h-web")
	epWeb, _ := netaddr.ParseEndpoint("10.10.0.1:22")
	hWeb, _ := inventory.NewHost(inventory.HostSpec{ID: hWebID, Endpoint: epWeb, Aliases: []inventory.Alias{hAlVIP}})

	hCanID, _ := inventory.ParseHostID("h-canary")
	epCan, _ := netaddr.ParseEndpoint("10.10.0.2:22")
	hCan, _ := inventory.NewHost(inventory.HostSpec{ID: hCanID, Endpoint: epCan})

	hProdID, _ := inventory.ParseHostID("h-prod")
	epProd, _ := netaddr.ParseEndpoint("10.10.0.3:22")
	hProd, _ := inventory.NewHost(inventory.HostSpec{ID: hProdID, Endpoint: epProd})

	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idOps, _ := inventory.ParseIdentityID("id-ops")
	uOps, _ := option.ParseUsername("ops")
	identOps, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOps, User: uOps, Auth: auth})

	nWebID, _ := inventory.ParseNodeID("web-1")
	nWeb, _ := inventory.NewNode(inventory.NodeSpec{ID: nWebID, HostRef: hWebID, IdentityRef: algebraic.Some(idOps), Aliases: []inventory.Alias{nAlWeb}, Tags: []inventory.Tag{tagWeb}, Origin: inventory.NewOriginManaged()})
	nCanID, _ := inventory.ParseNodeID("canary-1")
	nCan, _ := inventory.NewNode(inventory.NodeSpec{ID: nCanID, HostRef: hCanID, IdentityRef: algebraic.Some(idOps), Tags: []inventory.Tag{tagCanary}, Origin: inventory.NewOriginManaged()})
	nProdID, _ := inventory.ParseNodeID("prod-1")
	nProd, _ := inventory.NewNode(inventory.NodeSpec{ID: nProdID, HostRef: hProdID, IdentityRef: algebraic.Some(idOps), Tags: []inventory.Tag{tagProd}, Origin: inventory.NewOriginManaged()})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hWeb, hCan, hProd}, Identities: []inventory.Identity{identOps}, Nodes: []inventory.Node{nWeb, nCan, nProd},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

func newAutoSelectorRig(t *testing.T, g inventory.Graph, denyPattern string) (*automation.Service, *ucinv.Service, func()) {
	t.Helper()
	clk := sim.NewSimClock(time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))
	rng := sim.NewSeededRand(61)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	var ovOpt algebraic.Option[security.NodeOverrides]
	if denyPattern != "" {
		r, rErr := security.NewNodeOverrideRuleWithFloor(denyPattern, security.RiskSafe, security.DecisionKindDeny)
		if rErr != nil {
			t.Fatalf("NewNodeOverrideRuleWithFloor: %v", rErr)
		}
		ov, oErr := security.NewNodeOverrides(r)
		if oErr != nil {
			t.Fatalf("NewNodeOverrides: %v", oErr)
		}
		ovOpt = algebraic.Some(ov)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
		NodeOverrides:     ovOpt,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	gAuth, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: pol, Clock: clk, Entropy: rng.Fork(),
		AuditSink: sink,
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	dialer := newScriptedDialer(clk)
	dialer.onCmd = func(_ context.Context, _ string, _ execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		_, _ = stdout.Write([]byte("ok\n"))
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), true)
	}
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	store, err := sim.NewSimInventoryStore(g)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{Gate: gAuth, Store: store, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	autoSvc, err := automation.NewService(automation.ServiceConfig{
		Gate: gAuth, Pool: p, Clock: clk, Entropy: rng.Fork(), Inventory: invSvc,
	})
	if err != nil {
		t.Fatalf("automation.NewService: %v", err)
	}
	return autoSvc, invSvc, func() { _ = p.Close() }
}

func makeAutoTargetNode(t *testing.T, idRaw, hostIP string, tags []inventory.Tag, hostID algebraic.Option[inventory.HostID], hostAliases []inventory.Alias) automation.TargetNode {
	t.Helper()
	nid, err := inventory.ParseNodeID(idRaw)
	if err != nil {
		t.Fatalf("ParseNodeID(%q): %v", idRaw, err)
	}
	ep, _ := netaddr.ParseEndpoint(hostIP + ":22")
	unset := option.UnsetOptionLayer()
	pol, _ := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop, _ := plan.NewHopSpecFromAuth(0, idRaw, u, auth, pol)
	pl, _ := plan.SealConnectionPlan(hop)
	tn, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: nid, HostID: hostID, HostAliases: hostAliases, Plan: pl, Tags: tags,
	})
	if err != nil {
		t.Fatalf("NewTargetNode(%q): %v", idRaw, err)
	}
	return tn
}

// TestAutoplan_MergeUnifiedSelectionRequest_MonotonicIdempotentAndFailClosed 验证根因四选择器组合代数：
//  1. P2-5：调用方已有窄 PlaybookSelector（Tags=[canary]）绝不被外层宽 Selector（All=true）覆写，同时单调吸收外层排除集；
//  2. 幂等律：Merge(Merge(x)) == Merge(x)；
//  3. Some(zero PlaybookSelector) 与 Some(zero TargetSelector) 严格返回 ErrInvalidRequest；
//  4. HasDirectSelectionInclusion 与 HasCallerSelectionInclusion 严格区分直接包含与 PlaybookSelector。
func TestAutoplan_MergeUnifiedSelectionRequest_MonotonicIdempotentAndFailClosed(t *testing.T) {
	tagCanary, _ := inventory.ParseTag("canary")
	tagFrozen, _ := inventory.ParseTag("frozen")
	exA, _ := inventory.ParseNodeID("node-ex-a")
	exB, _ := inventory.ParseNodeID("node-ex-b")

	narrowSel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		Tags: []inventory.Tag{tagCanary}, ExcludeNodes: []inventory.NodeID{exA},
	})
	if err != nil {
		t.Fatalf("NewTargetSelector(narrow): %v", err)
	}
	wideSel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		All: true, ExcludeNodes: []inventory.NodeID{exB}, ExcludeTags: []inventory.Tag{tagFrozen},
	})
	if err != nil {
		t.Fatalf("NewTargetSelector(wide): %v", err)
	}

	inSpec := autoplan.SelectionMergeSpec{
		Selection: resolver.SelectionRequest{
			PlaybookSelector: algebraic.Some(narrowSel),
			ExcludeNodes:     []string{"node-ex-b", " node-ex-a "},
		},
		Selector: algebraic.Some(wideSel),
	}
	m1, err := autoplan.MergeUnifiedSelectionRequest(inSpec)
	if err != nil {
		t.Fatalf("MergeUnifiedSelectionRequest #1: %v", err)
	}
	gotPB, ok := m1.PlaybookSelector.Get()
	if !ok || gotPB.All() || len(gotPB.Tags()) != 1 || !gotPB.Tags()[0].Equal(tagCanary) {
		t.Fatalf("P2-5 违例：窄 PlaybookSelector 不得被宽 Selector(All=true) 覆写，实际=%+v", gotPB)
	}
	if !slices.Equal(m1.ExcludeNodes, []string{"node-ex-a", "node-ex-b"}) || len(m1.ExcludeTags) != 1 || !m1.ExcludeTags[0].Equal(tagFrozen) {
		t.Fatalf("排除并半格结果不符: nodes=%v tags=%v", m1.ExcludeNodes, m1.ExcludeTags)
	}

	// 幂等律：以 m1 再次归并同一外层 Selector 必须得到完全一致的结果。
	inSpec.Selection = m1
	m2, err := autoplan.MergeUnifiedSelectionRequest(inSpec)
	if err != nil {
		t.Fatalf("MergeUnifiedSelectionRequest #2: %v", err)
	}
	if !slices.Equal(m1.ExcludeNodes, m2.ExcludeNodes) || len(m1.ExcludeTags) != len(m2.ExcludeTags) {
		t.Fatalf("MergeUnifiedSelectionRequest 违反幂等律: m1=%+v m2=%+v", m1, m2)
	}

	assertAutoplanMergeFailClosedAndPredicates(t, narrowSel)
}

func assertAutoplanMergeFailClosedAndPredicates(t *testing.T, narrowSel playbook.TargetSelector) {
	t.Helper()
	var zeroSel playbook.TargetSelector
	if _, err := autoplan.MergeUnifiedSelectionRequest(autoplan.SelectionMergeSpec{
		Selection: resolver.SelectionRequest{PlaybookSelector: algebraic.Some(zeroSel)},
	}); !errors.Is(err, autoplan.ErrInvalidRequest) {
		t.Fatalf("Some(zero PlaybookSelector) 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := autoplan.MergeUnifiedSelectionRequest(autoplan.SelectionMergeSpec{
		Selector: algebraic.Some(zeroSel),
	}); !errors.Is(err, autoplan.ErrInvalidRequest) {
		t.Fatalf("Some(zero TargetSelector) 期望 ErrInvalidRequest，实际=%v", err)
	}

	emptyReq := resolver.SelectionRequest{}
	pbOnlyReq := resolver.SelectionRequest{PlaybookSelector: algebraic.Some(narrowSel)}
	directReq := resolver.SelectionRequest{Targets: []string{"web-1"}}
	if autoplan.HasDirectSelectionInclusion(emptyReq) || autoplan.HasCallerSelectionInclusion(emptyReq) {
		t.Fatal("空 SelectionRequest 均须返回 false")
	}
	if autoplan.HasDirectSelectionInclusion(pbOnlyReq) || !autoplan.HasCallerSelectionInclusion(pbOnlyReq) {
		t.Fatal("仅含 PlaybookSelector 时 HasDirect=false 且 HasCaller=true")
	}
	if !autoplan.HasDirectSelectionInclusion(directReq) || !autoplan.HasCallerSelectionInclusion(directReq) {
		t.Fatal("含 Targets 时 HasDirect=true 且 HasCaller=true")
	}
}

// TestAutomation_SelectorIdentityLaw_P25_NumericID_AndHostAliasExclusion 验证根因四运行期行为：
//  1. 单位元律（Selection=Some(∅) ≡ Selection=None）且在 pb.Target(All:true) 下绝不静默展开库存；
//  2. Selection.PlaybookSelector(Tags=[canary]) 叠加 explicit Targets 时同时展开 canary 且不被外层 All=true 覆写；
//  3. 预解析显式 TargetNode 支持纯数字 NodeID("1001") 与 HostAliases("vip-num") 排除，绝不误报 ErrInvalidTarget。
func TestAutomation_SelectorIdentityLaw_P25_NumericID_AndHostAliasExclusion(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	g := buildAutoSelectorGraph(t)
	svc, _, cleanup := newAutoSelectorRig(t, g, "")
	defer cleanup()

	cmdPlan, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "echo ok",
	})
	tagWeb, _ := inventory.ParseTag("web")
	tagProd, _ := inventory.ParseTag("prod")
	tagCanary, _ := inventory.ParseTag("canary")
	selWeb, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Tags: []inventory.Tag{tagWeb}})
	selAll, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	selCanary, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Tags: []inventory.Tag{tagCanary}})

	tnWeb := makeAutoTargetNode(t, "web-1", "10.10.0.1", []inventory.Tag{tagWeb}, algebraic.None[inventory.HostID](), nil)
	tnProd := makeAutoTargetNode(t, "prod-1", "10.10.0.3", []inventory.Tag{tagProd}, algebraic.None[inventory.HostID](), nil)

	// 1. 单位元律：Selection=None 与 Selection=Some(∅) 均仅保留命中 outerSel(Tags=[web]) 的 web-1。
	repNone, err := svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{tnWeb, tnProd}, Selector: algebraic.Some(selWeb), Command: cmdPlan,
	})
	if err != nil || len(repNone.Results()) != 1 || repNone.Results()[0].NodeID().String() != "web-1" {
		t.Fatalf("Selection=None 期望仅命中 web-1，实际=%+v err=%v", repNone.Results(), err)
	}
	repEmpty, err := svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{tnWeb, tnProd}, Selector: algebraic.Some(selWeb),
		Selection: algebraic.Some(resolver.SelectionRequest{}), Command: cmdPlan,
	})
	if err != nil || len(repEmpty.Results()) != 1 || repEmpty.Results()[0].NodeID().String() != "web-1" {
		t.Fatalf("Selection=Some(∅) 违反单位元律，期望仅命中 web-1，实际=%+v err=%v", repEmpty.Results(), err)
	}

	// 外层 Selector=All:true + 仅提供 explicit=[web-1] + Selection=Some(∅) 不得展开库存中的 canary-1/prod-1。
	repNoExpand, err := svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{tnWeb}, Selector: algebraic.Some(selAll),
		Selection: algebraic.Some(resolver.SelectionRequest{}), Command: cmdPlan,
	})
	if err != nil || len(repNoExpand.Results()) != 1 || repNoExpand.Results()[0].NodeID().String() != "web-1" {
		t.Fatalf("Selection=Some(∅) + All=true 不得静默展开库存，实际=%d err=%v", len(repNoExpand.Results()), err)
	}

	// 2. P2-5 + line 194：explicit=[web-1] + Selection.PlaybookSelector(Tags=[canary]) + outerSel(All=true) -> 展开 canary-1 与 web-1（不含 prod-1）。
	repP25, err := svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets:   []automation.TargetNode{tnWeb},
		Selector:  algebraic.Some(selAll),
		Selection: algebraic.Some(resolver.SelectionRequest{PlaybookSelector: algebraic.Some(selCanary)}),
		Command:   cmdPlan,
	})
	if err != nil {
		t.Fatalf("P2-5 窄 PlaybookSelector + explicit 失败: %v", err)
	}
	gotIDs := make([]string, len(repP25.Results()))
	for i, r := range repP25.Results() {
		gotIDs[i] = r.NodeID().String()
	}
	if !slices.Equal(gotIDs, []string{"canary-1", "web-1"}) {
		t.Fatalf("P2-5 期望 [canary-1 web-1]（不含 prod-1），实际=%v", gotIDs)
	}

	// 3. 纯数字 NodeID("1001") 与 HostAliases("vip-num") 排除不误报 ErrInvalidTarget。
	hidNum, _ := inventory.ParseHostID("h-num")
	hAlNum, _ := inventory.ParseAlias("vip-num")
	tnNum := makeAutoTargetNode(t, "1001", "10.10.0.4", nil, algebraic.Some(hidNum), []inventory.Alias{hAlNum})
	for _, exExpr := range []string{"1001", "vip-num"} {
		repEx, exErr := svc.BatchExec(ctx, automation.BatchExecRequest{
			Targets:   []automation.TargetNode{tnNum, tnWeb},
			Selection: algebraic.Some(resolver.SelectionRequest{ExcludeNodes: []string{exExpr}}),
			Command:   cmdPlan,
		})
		if exErr != nil || len(repEx.Results()) != 1 || repEx.Results()[0].NodeID().String() != "web-1" {
			t.Fatalf("显式 TargetNode 排除 %q 失配: res=%+v err=%v", exExpr, repEx.Results(), exErr)
		}
	}
}

// TestAutomation_NewTargetNode_DerivesAdHocPolicySubjects_AndCrudQueryContracts 验证：
//  1. 方案一：直调 automation.NewTargetNode 省略 PolicySubjects 时仍强制由 plan.DeriveTargetPolicyBinding 补算并命中 deny；
//  2. 方案五 + 方案一：ucinv.Service 的 ResolveAssetCanonicalID / LookupNodeOffline / ResolveAssetRef 拒首尾空白，
//     ResolveTargetAuthSubjectsOffline 在线命中托管节点与空存储退化纯语法提取。
func TestAutomation_NewTargetNode_DerivesAdHocPolicySubjects_AndCrudQueryContracts(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	g := buildAutoSelectorGraph(t)
	svc, invSvc, cleanup := newAutoSelectorRig(t, g, "prod.example.com")
	defer cleanup()

	// 1. 直调 NewTargetNode 不传 PolicySubjects，仍自动补算 prod.example.com 并被 Gate 拦截。
	orig, _ := option.ParseOriginalHost("PROD.EXAMPLE.COM")
	unset := option.UnsetOptionLayer()
	pol, _ := option.ResolveEffectivePolicyWithOriginalHost(option.OriginAdHoc, orig, 2222, unset, unset, unset, unset)
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop, _ := plan.NewHopSpecFromAuth(0, "adhoc-direct-2222", u, auth, pol)
	pl, _ := plan.SealConnectionPlan(hop)
	slotID, _ := inventory.ParseNodeID("adhoc-direct-2222")
	tn, err := automation.NewTargetNode(automation.TargetNodeSpec{NodeID: slotID, Plan: pl})
	if err != nil {
		t.Fatalf("NewTargetNode(AdHoc): %v", err)
	}
	if !slices.Contains(tn.PolicySubjects(), "prod.example.com") {
		t.Fatalf("NewTargetNode 须自动派生 prod.example.com，实际=%v", tn.PolicySubjects())
	}
	cmdPlan, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})
	if _, err := svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{tn}, Command: cmdPlan,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("直调 NewTargetNode AdHoc 必须命中 prod.example.com=deny，实际=%v", err)
	}

	// 2. crud_query.go 空白对称性校验（ResolveAssetCanonicalID / LookupNodeOffline / ResolveAssetRef）。
	if canon, ok, err := invSvc.ResolveAssetCanonicalID(ctx, resolver.AssetKindNode, " web-1 "); err != nil || ok || canon != "" {
		t.Fatalf("ResolveAssetCanonicalID 首尾空白须返回 (\"\", false, nil)，实际=(%q,%v,%v)", canon, ok, err)
	}
	if _, _, err := invSvc.LookupNodeOffline(ctx, " web-al "); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("LookupNodeOffline 首尾空白期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, _, err := invSvc.ResolveAssetRef(ctx, resolver.AssetKindNode, " web-1 ", ucinv.QueryRequest{}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("Service.ResolveAssetRef 首尾空白期望 ErrInvalidRequest，实际=%v", err)
	}

	// 3. ResolveTargetAuthSubjectsOffline：正常查图命中托管节点；空存储/取消 ctx 退化空图纯语法提取。
	resManaged := invSvc.ResolveTargetAuthSubjectsOffline(ctx, "ops@vip-10:2222")
	if !resManaged.IsValid() || resManaged.Kind() != resolver.TargetAuthSubjectManagedSingle || resManaged.PrimaryID() != "web-1" {
		t.Fatalf("ResolveTargetAuthSubjectsOffline(vip-10) 失配: kind=%s primary=%q subjects=%v", resManaged.Kind(), resManaged.PrimaryID(), resManaged.Subjects())
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	resFallback := invSvc.ResolveTargetAuthSubjectsOffline(canceledCtx, "ops@EDGE.PROD.INTERNAL:2222")
	if !resFallback.IsValid() || resFallback.Kind() != resolver.TargetAuthSubjectNonManaged || resFallback.PrimaryID() != "edge.prod.internal" {
		t.Fatalf("ResolveTargetAuthSubjectsOffline 读盘退化失配: kind=%s primary=%q subjects=%v", resFallback.Kind(), resFallback.PrimaryID(), resFallback.Subjects())
	}
}
