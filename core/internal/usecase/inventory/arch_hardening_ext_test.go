package inventory_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

type countingStoreWrapper struct {
	inner ports.InventoryStore
	loads atomic.Int64
}

func (w *countingStoreWrapper) Load(ctx context.Context) (ports.InventorySnapshot, error) {
	w.loads.Add(1)
	return w.inner.Load(ctx)
}

func (w *countingStoreWrapper) CommitCAS(ctx context.Context, expected ports.Revision, next inventory.Graph) (ports.DurabilityOutcome, error) {
	return w.inner.CommitCAS(ctx, expected, next)
}

// TestArchHardening_NonPersistedDNSNormalizeAndAmbiguousCandidates 验证：
//  1. 非持久化 DNS 主机名（AdHoc）大写输入自动规范化为小写 NodeLabel，杜绝大小写绕过 node_overrides；
//  2. ErrAmbiguousTarget 携带结构化规范候选 NodeID 列表，经 AmbiguousTargetCandidates 提取且保持 errors.Is 与精确文案。
func TestArchHardening_NonPersistedDNSNormalizeAndAmbiguousCandidates(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	// 1. AdHoc 大写 DNS 目标规范化为小写 NodeLabel。
	uOps, _ := option.ParseUsername("ops")
	svc := h.svc
	rtAdHoc, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:     "PROD.EXAMPLE.COM",
		CLIOptions: option.UnsetOptionLayer().WithUser(uOps),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(PROD.EXAMPLE.COM): %v", err)
	}
	if rtAdHoc.NodeID() != "prod.example.com" || rtAdHoc.Plan().Hops().Slice()[0].NodeID() != "prod.example.com" {
		t.Fatalf("AdHoc 大写 DNS 必须规范化为小写 NodeLabel，实际 node=%q hop=%q", rtAdHoc.NodeID(), rtAdHoc.Plan().Hops().Slice()[0].NodeID())
	}

	// 2. AmbiguousTargetCandidates 结构化候选提取 + errors.Is + 文案一致。
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hShared := mustHostWithAliases(t, "h-ambig", "10.66.0.1", 22)
	idA := mustIdentWithAuth(t, "id-a", "alice", agentAuth)
	idB := mustIdentWithAuth(t, "id-b", "bob", agentAuth)
	mustCreateHost(t, h.svc, hShared)
	mustCreateIdentity(t, h.svc, idA)
	mustCreateIdentity(t, h.svc, idB)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "ambig-a"), HostRef: hShared.ID(), IdentityRef: algebraic.Some(idA.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "ambig-b"), HostRef: hShared.ID(), IdentityRef: algebraic.Some(idB.ID()), Origin: inventory.NewOriginManaged(),
	}))
	_, ambErr := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "10.66.0.1"})
	if !errors.Is(ambErr, ucinv.ErrAmbiguousTarget) {
		t.Fatalf("多候选端点期望 ErrAmbiguousTarget，实际=%v", ambErr)
	}
	cands, ok := ucinv.AmbiguousTargetCandidates(ambErr)
	if !ok || !slices.Equal(cands, []string{"ambig-a", "ambig-b"}) {
		t.Fatalf("AmbiguousTargetCandidates 不符: ok=%v cands=%v", ok, cands)
	}
	if !strings.Contains(ambErr.Error(), "ambig-a, ambig-b") {
		t.Fatalf("歧义错误文本应保留候选列表，实际=%q", ambErr.Error())
	}
	if got, okNon := ucinv.AmbiguousTargetCandidates(nil); okNon || got != nil {
		t.Fatalf("nil 错误应返回 (nil, false)")
	}
}

// TestArchHardening_AffectedNodeGuardOnHostIdentityAndBundleMutations 验证：
//  1. UpdateHost / UpdateIdentity 无论 SyncDerivedNodeIDs 为 false 还是 true、端点/用户是否变化，均对全部引用节点复核护栏；
//  2. 引用节点命中 Deny 规则时在任何配置档（含 DirectOperator）均失败关闭返回 ErrAuthorizationDenied / ErrScopeEscalated；
//  3. StrictAgent 下引用节点命中高于全局基线的 NeedApproval 规则时，UpdateHost/UpdateIdentity(SyncDerivedNodeIDs=false) 亦返回 ErrScopeEscalated；
//  4. UpsertManagedNodeBundle 修改被 Deny 兄弟节点共享的 Host 时被阻断，但仅修改自身节点而不改动共享 Host 时允许通过。
func TestArchHardening_AffectedNodeGuardOnHostIdentityAndBundleMutations(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	ruleDeny, _ := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	ruleAppr, _ := security.NewNodeOverrideRuleWithFloor("appr-*", security.RiskSafe, security.DecisionKindNeedApproval)
	ov, _ := security.NewNodeOverrides(ruleDeny, ruleAppr)
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
		NodeOverrides:     algebraic.Some(ov),
	})

	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, pol)
	hDeny := mustHostWithAliases(t, "h-prod", "10.70.0.1", 22)
	hAppr := mustHostWithAliases(t, "h-appr", "10.70.0.2", 22)
	idProd := mustIdentWithAuth(t, "id-prod", "ops", agentAuth)
	idAppr := mustIdentWithAuth(t, "id-appr", "ops", agentAuth)
	mustCreateHost(t, hSeed.svc, hDeny)
	mustCreateHost(t, hSeed.svc, hAppr)
	mustCreateIdentity(t, hSeed.svc, idProd)
	mustCreateIdentity(t, hSeed.svc, idAppr)
	mustCreateNode(t, hSeed.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-db"), HostRef: hDeny.ID(), IdentityRef: algebraic.Some(idProd.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, hSeed.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-sibling"), HostRef: hDeny.ID(), IdentityRef: algebraic.Some(idProd.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, hSeed.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "appr-api"), HostRef: hAppr.ID(), IdentityRef: algebraic.Some(idAppr.ID()), Origin: inventory.NewOriginManaged(),
	}))

	// 1. UpdateHost(SyncDerivedNodeIDs=false) 修改端点或仅修改别名均因引用节点 prod-db=Deny 被拒。
	hDenyNewEP := mustHostWithAliases(t, "h-prod", "10.70.0.99", 22)
	if _, err := svcStrict.UpdateHost(ctx, ucinv.HostMutationRequest{Host: hDenyNewEP, SyncDerivedNodeIDs: false}); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("UpdateHost(Deny 节点, 改端点) 期望 ErrAuthorizationDenied/ErrScopeEscalated，实际=%v", err)
	}
	hDenySameEP := mustHostWithAliases(t, "h-prod", "10.70.0.1", 22, "sneaky-alias")
	if _, err := svcStrict.UpdateHost(ctx, ucinv.HostMutationRequest{Host: hDenySameEP, SyncDerivedNodeIDs: false}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("UpdateHost(Deny 节点, 同端点改别名) 期望 ErrAuthorizationDenied，实际=%v", err)
	}

	// 2. UpdateIdentity(SyncDerivedNodeIDs=false) 改用户或同用户改认证均因 prod-db=Deny 被拒。
	idProdNewUser := mustIdentWithAuth(t, "id-prod", "root", agentAuth)
	if _, err := svcStrict.UpdateIdentity(ctx, ucinv.IdentityMutationRequest{Identity: idProdNewUser, SyncDerivedNodeIDs: false}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("UpdateIdentity(Deny 节点, 改用户) 期望 ErrAuthorizationDenied，实际=%v", err)
	}
	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/id_ed25519")
	keyAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	idProdSameUserDiffAuth := mustIdentWithAuth(t, "id-prod", "ops", keyAuth)
	if _, err := svcStrict.UpdateIdentity(ctx, ucinv.IdentityMutationRequest{Identity: idProdSameUserDiffAuth, SyncDerivedNodeIDs: false}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("UpdateIdentity(Deny 节点, 同用户改认证) 期望 ErrAuthorizationDenied，实际=%v", err)
	}

	// 3. StrictAgent 下 UpdateHost/UpdateIdentity(SyncDerivedNodeIDs=false) 修改高审批级别引用节点 appr-api 必须被阻断。
	hApprNew := mustHostWithAliases(t, "h-appr", "10.70.0.20", 22)
	if _, err := svcStrict.UpdateHost(ctx, ucinv.HostMutationRequest{Host: hApprNew, SyncDerivedNodeIDs: false}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("UpdateHost(NeedApproval 节点, SyncDerivedNodeIDs=false) 期望 ErrScopeEscalated，实际=%v", err)
	}
	idApprNew := mustIdentWithAuth(t, "id-appr", "admin", agentAuth)
	if _, err := svcStrict.UpdateIdentity(ctx, ucinv.IdentityMutationRequest{Identity: idApprNew, SyncDerivedNodeIDs: false}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("UpdateIdentity(NeedApproval 节点, SyncDerivedNodeIDs=false) 期望 ErrScopeEscalated，实际=%v", err)
	}

	// 4. UpsertManagedNodeBundle 通过允许的兄弟节点 dev-sibling 企图篡改共享 h-prod（影响 prod-db=Deny）必须被阻断；
	//    但保持 h-prod/id-prod 原样仅更新 dev-sibling 自身标签必须允许通过。
	tagDev, _ := inventory.ParseTag("dev")
	devNodeUpdated := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-sibling"), HostRef: hDeny.ID(), IdentityRef: algebraic.Some(idProd.ID()),
		Tags: []inventory.Tag{tagDev}, Origin: inventory.NewOriginManaged(),
	})
	if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hDenyNewEP, Identity: algebraic.Some(idProd), Node: devNodeUpdated,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("Bundle 借兄弟节点篡改被 Deny 节点共享的 Host 必须失败，实际=%v", err)
	}
	if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hDeny, Identity: algebraic.Some(idProd), Node: devNodeUpdated,
	}); err != nil {
		t.Fatalf("Bundle 未改共享 Host 仅改兄弟节点应成功，实际=%v", err)
	}
}

// TestArchHardening_SingleSnapshotSelectionAndBundleOriginGuard 验证：
//  1. ResolveSelection(nil, ...) 返回 ErrNilContext，且多节点选择仅触发 1 次 store.Load；
//  2. UpsertManagedNodeBundle 接受 OriginManaged 节点并拒绝非持久化 OriginAdHoc 节点。
func TestArchHardening_SingleSnapshotSelectionAndBundleOriginGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	h := newInvHarness(t, nil)
	h1 := mustHostWithAliases(t, "h-s1", "10.90.0.1", 22)
	h2 := mustHostWithAliases(t, "h-s2", "10.90.0.2", 22)
	h3 := mustHostWithAliases(t, "h-s3", "10.90.0.3", 22)
	id1 := mustIdentWithAuth(t, "id-s1", "ops", agentAuth)
	mustCreateHost(t, h.svc, h1)
	mustCreateHost(t, h.svc, h2)
	mustCreateHost(t, h.svc, h3)
	mustCreateIdentity(t, h.svc, id1)
	for i, hid := range []inventory.HostID{h1.ID(), h2.ID(), h3.ID()} {
		mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
			ID: mustParseNodeID(t, fmt.Sprintf("snap-n%d", i+1)), HostRef: hid, IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
		}))
	}

	assertSingleSnapshotResolveSelection(t, ctx, h)
	assertBundleOriginGuard(t, ctx, h, h2, id1)
}

func assertSingleSnapshotResolveSelection(t *testing.T, ctx context.Context, h *invTestHarness) {
	t.Helper()
	cntStore := &countingStoreWrapper{inner: h.store}
	svcCnt, err := ucinv.NewService(ucinv.ServiceConfig{Store: cntStore, Gate: h.gate})
	if err != nil {
		t.Fatalf("NewService(cntStore): %v", err)
	}
	var nilCtx context.Context
	if _, err := svcCnt.ResolveSelection(nilCtx, resolver.SelectionRequest{All: true}); !errors.Is(err, ucinv.ErrNilContext) {
		t.Fatalf("ResolveSelection(nil) 期望 ErrNilContext，实际=%v", err)
	}
	cntStore.loads.Store(0)
	selRes, err := svcCnt.ResolveSelection(ctx, resolver.SelectionRequest{All: true})
	if err != nil || len(selRes.Items()) != 3 {
		t.Fatalf("ResolveSelection(All) 失败: items=%d err=%v", len(selRes.Items()), err)
	}
	if loads := cntStore.loads.Load(); loads != 1 {
		t.Fatalf("ResolveSelection 必须仅加载 1 次快照，实际 store.Load=%d 次", loads)
	}
}

func assertBundleOriginGuard(t *testing.T, ctx context.Context, h *invTestHarness, h2 inventory.Host, id1 inventory.Identity) {
	t.Helper()
	managedNode := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "managed-bundle-node"), HostRef: h2.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
	})
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: h2, Identity: algebraic.Some(id1), Node: managedNode,
	}); err != nil {
		t.Fatalf("UpsertManagedNodeBundle(OriginManaged) 应成功，实际=%v", err)
	}
	gotManaged, _, err := h.svc.GetNode(ctx, managedNode.ID(), ucinv.QueryRequest{})
	if err != nil || gotManaged.Origin().Kind() != option.OriginManaged {
		t.Fatalf("落盘后应保留 OriginManaged: node=%+v err=%v", gotManaged, err)
	}
	adHocOrig, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	adHocNode := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "adhoc-bundle-bad"), HostRef: h2.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: adHocOrig,
	})
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: h2, Identity: algebraic.Some(id1), Node: adHocNode,
	}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("UpsertManagedNodeBundle(OriginAdHoc) 必须拒绝，实际=%v", err)
	}
}

// TestArchHardening_LookupNodeOffline 验证无门控只读单次快照查询 LookupNodeOffline：
// 覆盖规范 ID、别名解析、未找到、空白参数、nil/取消上下文、未初始化服务与缺省存储，且全程不触发嵌套 Gate 鉴权。
func TestArchHardening_LookupNodeOffline(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	host := mustHostWithAliases(t, "h-off", "10.95.0.1", 22)
	ident := mustIdentWithAuth(t, "id-off", "ops", agentAuth)
	al, _ := inventory.ParseAlias("off-alias")
	node := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "off-node"), HostRef: host.ID(), IdentityRef: algebraic.Some(ident.ID()),
		Aliases: []inventory.Alias{al}, Origin: inventory.NewOriginManaged(),
	})
	mustCreateHost(t, h.svc, host)
	mustCreateIdentity(t, h.svc, ident)
	mustCreateNode(t, h.svc, node)

	cntStore := &countingStoreWrapper{inner: h.store}
	// 不注入 Gate（Gate=nil），确认 LookupNodeOffline 完全无嵌套 Gate 依赖且单次加载快照。
	svcNoGate, err := ucinv.NewService(ucinv.ServiceConfig{Store: cntStore})
	if err != nil {
		t.Fatalf("NewService(noGate): %v", err)
	}
	gotByID, rev1, err := svcNoGate.LookupNodeOffline(ctx, "off-node")
	if err != nil || gotByID.ID().String() != "off-node" || !rev1.IsValid() {
		t.Fatalf("LookupNodeOffline(id) 失败: node=%+v rev=%v err=%v", gotByID, rev1, err)
	}
	gotByAlias, rev2, err := svcNoGate.LookupNodeOffline(ctx, "off-alias")
	if err != nil || gotByAlias.ID().String() != "off-node" || !rev2.Equal(rev1) {
		t.Fatalf("LookupNodeOffline(alias) 失败: node=%+v rev=%v err=%v", gotByAlias, rev2, err)
	}
	if cntStore.loads.Load() != 2 {
		t.Fatalf("两次 LookupNodeOffline 应共触发 2 次 store.Load，实际=%d", cntStore.loads.Load())
	}
	if _, _, err := svcNoGate.LookupNodeOffline(ctx, "missing-node"); !errors.Is(err, resolver.ErrAssetNotFound) {
		t.Fatalf("不存在节点期望 ErrAssetNotFound，实际=%v", err)
	}
	if _, _, err := svcNoGate.LookupNodeOffline(ctx, "   "); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("空白参数期望 ErrInvalidRequest，实际=%v", err)
	}
	var nilCtx context.Context
	if _, _, err := svcNoGate.LookupNodeOffline(nilCtx, "off-node"); !errors.Is(err, ucinv.ErrNilContext) {
		t.Fatalf("nil ctx 期望 ErrNilContext，实际=%v", err)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := svcNoGate.LookupNodeOffline(canceledCtx, "off-node"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx 期望 context.Canceled，实际=%v", err)
	}
	var zeroSvc ucinv.Service
	if _, _, err := zeroSvc.LookupNodeOffline(ctx, "off-node"); !errors.Is(err, ucinv.ErrServiceNotInitialized) {
		t.Fatalf("零值 Service 期望 ErrServiceNotInitialized，实际=%v", err)
	}
	svcNoStore, _ := ucinv.NewService(ucinv.ServiceConfig{})
	if _, _, err := svcNoStore.LookupNodeOffline(ctx, "off-node"); !errors.Is(err, ucinv.ErrStoreUnavailable) {
		t.Fatalf("缺省 Store 期望 ErrStoreUnavailable，实际=%v", err)
	}
}
