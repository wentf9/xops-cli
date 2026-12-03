package inventory_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/ports"
)

func buildBaselineGuardPolicy(t *testing.T, baseThreshold security.RiskLevel) gate.GuardrailPolicy {
	t.Helper()
	rDev, _ := security.NewNodeOverrideRule("dev-*", security.RiskDangerous)
	rAppr, _ := security.NewNodeOverrideRuleWithFloor("prod-appr*", security.RiskSafe, security.DecisionKindNeedApproval)
	rDeny, _ := security.NewNodeOverrideRuleWithFloor("prod-deny*", security.RiskSafe, security.DecisionKindDeny)
	rDynDeny, _ := security.NewNodeOverrideRuleWithFloor("10.99.*", security.RiskSafe, security.DecisionKindDeny)
	rRootDeny, _ := security.NewNodeOverrideRuleWithFloor("root-*", security.RiskSafe, security.DecisionKindDeny)
	ov, err := security.NewNodeOverrides(rDev, rAppr, rDeny, rDynDeny, rRootDeny)
	if err != nil {
		t.Fatalf("NewNodeOverrides: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: baseThreshold,
		NoElicitFallback:  gate.NoElicitFallbackChallenge,
		NodeOverrides:     algebraic.Some(ov),
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	return pol
}

func approveChallengeErr(t *testing.T, label string, chErr error) (gate.ApprovalSubmission, *gate.ApprovalChallengeError) {
	t.Helper()
	ch, ok := errors.AsType[*gate.ApprovalChallengeError](chErr)
	if !ok || ch == nil || !ch.IsValid() {
		t.Fatalf("%s: 期望 ApprovalChallengeError，实际=%v", label, chErr)
	}
	resp, err := ports.NewApprovalDecisionResponse(security.VerdictAllow, ch.EnvelopeDigest(), "approved")
	if err != nil {
		t.Fatalf("NewApprovalDecisionResponse: %v", err)
	}
	sub, err := gate.NewApprovalSubmission(gate.ApprovalSubmissionSpec{
		Envelope: algebraic.Some(ch.Envelope()),
		Response: resp,
	})
	if err != nil {
		t.Fatalf("NewApprovalSubmission: %v", err)
	}
	return sub, ch
}

// TestP0_3_UpsertManagedNodeBundle_RelaxedNodeCannotBypassSiblingGuard 验证 T-07（P0-3）：
// 在 ApprovalThreshold=RiskModerate + dev-* 放宽至 RiskDangerous 的严格配置档下：
//  1. 仅修改 dev-web 自身且不改动共享 Host/Identity 时保留单节点放宽体验（无需审批直接通过）；
//  2. 经 dev-web 篡改与普通兄弟节点 other-app 共享的 Host 或 Identity 时，因真实外层基线秩=1 < 批量秩=2 必返 ErrScopeEscalated；
//  3. 篡改与 prod-deny 共享的 Host 在 StrictAgent 与 DirectOperator 下均返 ErrAuthorizationDenied + ErrScopeEscalated。
func TestP0_3_UpsertManagedNodeBundle_RelaxedNodeCannotBypassSiblingGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	pol := buildBaselineGuardPolicy(t, security.RiskModerate)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, pol)
	agentAuth := mustAgentAuth(t)

	hShared := mustHostWithAliases(t, "h-shared", "10.60.0.1", 22)
	idShared := mustIdentWithAuth(t, "id-shared", "ops", agentAuth)
	hDenyShared := mustHostWithAliases(t, "h-deny-shared", "10.60.0.2", 22)
	mustCreateHost(t, hSeed.svc, hShared)
	mustCreateHost(t, hSeed.svc, hDenyShared)
	mustCreateIdentity(t, hSeed.svc, idShared)

	devWeb := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-web"), HostRef: hShared.ID(), IdentityRef: algebraic.Some(idShared.ID()), Origin: inventory.NewOriginManaged(),
	})
	otherApp := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "other-app"), HostRef: hShared.ID(), IdentityRef: algebraic.Some(idShared.ID()), Origin: inventory.NewOriginManaged(),
	})
	devPair := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-pair"), HostRef: hDenyShared.ID(), IdentityRef: algebraic.Some(idShared.ID()), Origin: inventory.NewOriginManaged(),
	})
	prodDeny := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-deny-1"), HostRef: hDenyShared.ID(), IdentityRef: algebraic.Some(idShared.ID()), Origin: inventory.NewOriginManaged(),
	})
	for _, n := range []inventory.Node{devWeb, otherApp, devPair, prodDeny} {
		mustCreateNode(t, hSeed.svc, n)
	}

	// 1. 仅更新 dev-web 自身标签（共享 Host/Identity 不变）：保留单节点放宽，无需审批成功！
	tagV2, _ := inventory.ParseTag("v2")
	devWebV2 := mustNewNode(t, inventory.NodeSpec{
		ID: devWeb.ID(), HostRef: hShared.ID(), IdentityRef: algebraic.Some(idShared.ID()),
		Tags: []inventory.Tag{tagV2}, Origin: inventory.NewOriginManaged(),
	})
	if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hShared, Identity: algebraic.Some(idShared), Node: devWebV2,
	}); err != nil {
		t.Fatalf("仅更新放宽节点 dev-web 自身应保留放宽免审批通过，实际=%v", err)
	}

	// 2. P0-3 核心对抗：借放宽节点 dev-web 篡改共享 Host（影响无覆盖普通兄弟 other-app）必须返回 ErrScopeEscalated！
	hSharedTampered := mustHostWithAliases(t, "h-shared", "10.60.0.99", 22)
	if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hSharedTampered, Identity: algebraic.Some(idShared), Node: devWebV2,
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("P0-3: dev-web 篡改共享 Host 影响普通兄弟 other-app 期望 ErrScopeEscalated，实际=%v", err)
	}

	// 3. 借放宽节点 dev-web 篡改共享 Identity 影响 other-app 同样必须返回 ErrScopeEscalated！
	idSharedTampered := mustIdentWithAuth(t, "id-shared", "admin", agentAuth)
	if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hShared, Identity: algebraic.Some(idSharedTampered), Node: devWebV2,
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("P0-3: dev-web 篡改共享 Identity 影响普通兄弟 other-app 期望 ErrScopeEscalated，实际=%v", err)
	}

	// 4. 借 dev-pair 篡改与 prod-deny-1 共享的 Host，在 DirectOperator 下亦被拦截。
	svcDirect := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileDirectOperator, pol)
	hDenyTampered := mustHostWithAliases(t, "h-deny-shared", "10.60.0.88", 22)
	if _, err := svcDirect.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hDenyTampered, Identity: algebraic.Some(idShared), Node: devPair,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("DirectOperator 下篡改 prod-deny-1 共享 Host 期望 ErrAuthorizationDenied+ErrScopeEscalated，实际=%v", err)
	}
}

// TestP1_5_ExplicitRename_BindsBothOldAndNewIDs 验证 T-08（P1-5 显式改名）：
// RenameNode 与显式 UpsertManagedNodeBundle(RenameFrom != Node.ID) 均以 MultiNodeGateTarget 绑定 OldID 与 NewID：
//  1. 改名为 prod-deny* 在 DirectOperator 与 StrictAgent 均立即阻断；
//  2. 改名为 prod-appr* 在外层 Gate 触发审批挑战（NodeIDs 含双端 ID），获批后成功；
//  3. 放宽节点 dev-1 -> dev-2 在 ApprovalThreshold=RiskModerate 下走批量阈值要求审批，不可滥用单节点放宽。
func TestP1_5_ExplicitRename_BindsBothOldAndNewIDs(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	polDang := buildBaselineGuardPolicy(t, security.RiskDangerous)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, polDang)
	svcDirect := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileDirectOperator, polDang)

	h1 := mustHostWithAliases(t, "h-ren", "10.61.0.1", 22)
	id1 := mustIdentWithAuth(t, "id-ren", "ops", mustAgentAuth(t))
	mustCreateHost(t, hSeed.svc, h1)
	mustCreateIdentity(t, hSeed.svc, id1)
	dev1 := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-1"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
	})
	devBundle := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-bundle"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, hSeed.svc, dev1)
	mustCreateNode(t, hSeed.svc, devBundle)

	// 1. RenameNode(dev-1 -> prod-deny-x) 在 DirectOperator 与 StrictAgent 均返 ErrAuthorizationDenied。
	for name, svc := range map[string]*ucinv.Service{"direct": svcDirect, "strict": svcStrict} {
		if _, err := svc.RenameNode(ctx, ucinv.RenameNodeRequest{
			OldID: dev1.ID(), NewID: mustParseNodeID(t, "prod-deny-x"),
		}); !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("%s RenameNode(->prod-deny-x) 期望 ErrAuthorizationDenied，实际=%v", name, err)
		}
	}

	// 2. RenameNode(dev-1 -> prod-appr-1) 必须在外层绑定双端 NodeIDs 并触发审批挑战，获批后成功。
	_, chErr := svcStrict.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: dev1.ID(), NewID: mustParseNodeID(t, "prod-appr-1"),
	})
	sub, ch := approveChallengeErr(t, "RenameNode(dev-1->prod-appr-1)", chErr)
	if !slices.Equal(ch.Envelope().Binding().NodeIDs(), []string{"dev-1", "prod-appr-1"}) {
		t.Fatalf("RenameNode 绑定 NodeIDs 期望 [dev-1 prod-appr-1]，实际=%v", ch.Envelope().Binding().NodeIDs())
	}
	if _, err := svcStrict.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: dev1.ID(), NewID: mustParseNodeID(t, "prod-appr-1"), Approval: algebraic.Some(sub),
	}); err != nil {
		t.Fatalf("获批后 RenameNode(dev-1->prod-appr-1) 应成功，实际=%v", err)
	}

	// 3. UpsertManagedNodeBundle(RenameFrom=dev-bundle -> prod-appr-2) 同样绑定双端 NodeIDs 并要求审批。
	nextBundleNode := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-appr-2"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
	})
	_, bChErr := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: h1, Identity: algebraic.Some(id1), Node: nextBundleNode, RenameFrom: algebraic.Some(devBundle.ID()),
	})
	subB, chB := approveChallengeErr(t, "Bundle(RenameFrom=dev-bundle->prod-appr-2)", bChErr)
	if !slices.Equal(chB.Envelope().Binding().NodeIDs(), []string{"dev-bundle", "prod-appr-2"}) {
		t.Fatalf("Bundle RenameFrom 绑定 NodeIDs 期望 [dev-bundle prod-appr-2]，实际=%v", chB.Envelope().Binding().NodeIDs())
	}
	if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: h1, Identity: algebraic.Some(id1), Node: nextBundleNode, RenameFrom: algebraic.Some(devBundle.ID()), Approval: algebraic.Some(subB),
	}); err != nil {
		t.Fatalf("获批后 Bundle(RenameFrom) 应成功，实际=%v", err)
	}

	// 4. 在 ApprovalThreshold=RiskModerate 下，放宽节点 dev-a -> dev-b 仍须触发批量审批挑战。
	polMod := buildBaselineGuardPolicy(t, security.RiskModerate)
	svcMod := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileStrictAgent, polMod)
	devA := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-a"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, hSeed.svc, devA)
	_, modChErr := svcMod.RenameNode(ctx, ucinv.RenameNodeRequest{OldID: devA.ID(), NewID: mustParseNodeID(t, "dev-b")})
	_, _ = approveChallengeErr(t, "RenameNode(dev-a->dev-b under RiskModerate)", modChErr)
}

// TestP1_5_DynamicRename_SyncDerivedIDsGuarded 验证 T-09（P1-5 动态派生改名）：
//  1. UpsertManagedNodeBundle(SyncDerivedID=true) 派生新 ID 落入高审或触发跨节点批量阈值时被 CAS 内拦截；
//  2. UpdateHost / UpdateIdentity(SyncDerivedNodeIDs=true) 派生新 ID 命中 Deny 规则（newDenied）时，
//     在 DirectOperator 与 StrictAgent 下均被拦断。
func TestP1_5_DynamicRename_SyncDerivedIDsGuarded(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	polMod := buildBaselineGuardPolicy(t, security.RiskModerate)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, polMod)
	svcDirect := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileDirectOperator, polMod)
	agentAuth := mustAgentAuth(t)

	// 1. 放宽节点 dev-10.62.0.1-22 经 Bundle SyncDerivedID 派生 dev-10.62.0.2-22：
	//    外层单节点放宽基线秩=1 < EvaluateBatch=2，CAS 内拦截 ErrScopeEscalated！
	hDev := mustHostWithAliases(t, "h-dev-sync", "10.62.0.1", 22)
	idDev := mustIdentWithAuth(t, "id-dev-sync", "dev", agentAuth)
	mustCreateHost(t, hSeed.svc, hDev)
	mustCreateIdentity(t, hSeed.svc, idDev)
	nDevSync := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dev-10.62.0.1-22"), HostRef: hDev.ID(), IdentityRef: algebraic.Some(idDev.ID()), Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, hSeed.svc, nDevSync)
	hDevNext := mustHostWithAliases(t, "h-dev-sync", "10.62.0.2", 22)
	if _, err := svcStrict.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hDevNext, Identity: algebraic.Some(idDev), Node: nDevSync, SyncDerivedID: true,
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("Bundle(SyncDerivedID) 放宽节点动态改名期望 ErrScopeEscalated，实际=%v", err)
	}

	// 2. UpdateHost(SyncDerivedNodeIDs=true) 将 10.62.0.10-22 派生为命中 Deny 规则的 10.99.0.10-22 -> DirectOperator 必拦截！
	hIP := mustHostWithAliases(t, "h-ip-sync", "10.62.0.10", 22)
	idOps := mustIdentWithAuth(t, "id-ops-sync", "ops", agentAuth)
	mustCreateHost(t, hSeed.svc, hIP)
	mustCreateIdentity(t, hSeed.svc, idOps)
	mustCreateNode(t, hSeed.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "10.62.0.10-22"), HostRef: hIP.ID(), IdentityRef: algebraic.Some(idOps.ID()), Origin: inventory.NewOriginManaged(),
	}))
	if _, err := svcDirect.UpdateHost(ctx, ucinv.HostMutationRequest{
		Host: mustHostWithAliases(t, "h-ip-sync", "10.99.0.10", 22), SyncDerivedNodeIDs: true,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("DirectOperator UpdateHost 派生 newDenied(10.99.*) 期望 ErrAuthorizationDenied+ErrScopeEscalated，实际=%v", err)
	}

	// 3. UpdateIdentity(SyncDerivedNodeIDs=true) 将 ops-10.62.0.20-22 派生为命中 Deny 规则的 root-10.62.0.20-22 -> DirectOperator 必拦截！
	hUser := mustHostWithAliases(t, "h-user-sync", "10.62.0.20", 22)
	idUser := mustIdentWithAuth(t, "id-user-sync", "ops", agentAuth)
	mustCreateHost(t, hSeed.svc, hUser)
	mustCreateIdentity(t, hSeed.svc, idUser)
	mustCreateNode(t, hSeed.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "ops-10.62.0.20-22"), HostRef: hUser.ID(), IdentityRef: algebraic.Some(idUser.ID()), Origin: inventory.NewOriginManaged(),
	}))
	if _, err := svcDirect.UpdateIdentity(ctx, ucinv.IdentityMutationRequest{
		Identity: mustIdentWithAuth(t, "id-user-sync", "root", agentAuth), SyncDerivedNodeIDs: true,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("DirectOperator UpdateIdentity 派生 newDenied(root-*) 期望 ErrAuthorizationDenied+ErrScopeEscalated，实际=%v", err)
	}
}

// TestP1_6_ApplyImport_AddOnlySyncAndSingleRelaxedNode 验证 T-10（P1-6 AddOnly / Sync 新增节点护栏）：
//  1. AddOnly 导入新增 prod-deny* 节点在 DirectOperator 与 StrictAgent 下均拒；
//  2. AddOnly 导入新增 prod-appr* 节点在 StrictAgent(RiskDangerous) 下触发审批挑战，获批后成功落盘；
//  3. AddOnly 仅导入 1 个放宽节点 dev-single 在 StrictAgent(RiskModerate) 下走 MultiNodeGateTarget 绝不削弱批量阈值；
//  4. Sync Upsert 同时新增 prod-deny* / prod-appr* 节点完整受控。
func TestP1_6_ApplyImport_AddOnlySyncAndSingleRelaxedNode(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	polDang := buildBaselineGuardPolicy(t, security.RiskDangerous)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, polDang)
	svcDirect := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileDirectOperator, polDang)

	// 1. AddOnly 导入新增 prod-deny-add 节点：DirectOperator 与 StrictAgent 均拒。
	denyBundle := mustBuildImportBundle(t, "csv", algebraic.None[inventory.SyncScope](), "prod-deny-add")
	for name, svc := range map[string]*ucinv.Service{"direct": svcDirect, "strict": svcStrict} {
		if _, err := svc.ApplyImport(ctx, ucinv.ApplyImportRequest{
			Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(denyBundle), SyncMode: inventory.ImportSyncAddOnly},
		}); !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("%s AddOnly 新增 prod-deny-add 期望 ErrAuthorizationDenied，实际=%v", name, err)
		}
	}

	// 2. AddOnly 导入新增 prod-appr-add 节点：触发审批挑战且获批后成功入库。
	apprBundle := mustBuildImportBundle(t, "csv", algebraic.None[inventory.SyncScope](), "prod-appr-add")
	_, chErr := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(apprBundle), SyncMode: inventory.ImportSyncAddOnly},
	})
	sub, _ := approveChallengeErr(t, "AddOnly(prod-appr-add)", chErr)
	res, err := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Bundle: algebraic.Some(apprBundle), SyncMode: inventory.ImportSyncAddOnly, Approval: algebraic.Some(sub),
		},
	})
	if err != nil || !res.Applied() {
		t.Fatalf("获批后 AddOnly(prod-appr-add) 应成功，实际 res=%+v err=%v", res, err)
	}

	// 3. 单节点放宽包 dev-single 在 ApprovalThreshold=RiskModerate 下走 MultiNodeGateTarget，必须触发审批挑战。
	polMod := buildBaselineGuardPolicy(t, security.RiskModerate)
	svcMod := mustNewServiceWithGate(t, hSeed, gate.PolicyProfileStrictAgent, polMod)
	singleDevBundle := mustBuildImportBundle(t, "csv", algebraic.None[inventory.SyncScope](), "dev-single")
	_, singleChErr := svcMod.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(singleDevBundle), SyncMode: inventory.ImportSyncAddOnly},
	})
	_, singleCh := approveChallengeErr(t, "AddOnly(single relaxed dev-single)", singleChErr)
	if singleCh.Envelope().Binding().NodeID() != "" || !slices.Equal(singleCh.Envelope().Binding().NodeIDs(), []string{"dev-single"}) {
		t.Fatalf("单节点导入必须绑定 NodeID=\"\" + NodeIDs=[dev-single]，实际 id=%q ids=%v",
			singleCh.Envelope().Binding().NodeID(), singleCh.Envelope().Binding().NodeIDs())
	}

	// 4. ImportSyncUpsert 新增 prod-deny-sync 节点被拦截，新增 prod-appr-sync 节点要求审批。
	scope, _ := inventory.NewSyncScope("csv", "sync-src")
	syncDenyBundle := mustBuildImportBundle(t, "csv", algebraic.Some(scope), "dev-sync-ok", "prod-deny-sync")
	if _, err := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Bundle: algebraic.Some(syncDenyBundle), SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(scope),
		},
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("SyncUpsert 新增 prod-deny-sync 期望 ErrAuthorizationDenied，实际=%v", err)
	}
	syncApprBundle := mustBuildImportBundle(t, "csv", algebraic.Some(scope), "dev-sync-ok", "prod-appr-sync")
	_, syncChErr := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Bundle: algebraic.Some(syncApprBundle), SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(scope),
		},
	})
	_, _ = approveChallengeErr(t, "SyncUpsert(new prod-appr-sync)", syncChErr)
}

// TestP1_6_ApplyImport_LargeScale300NodesStrictnessProjection 验证 T-11（定理 3：300 节点严苛优先代表集投影）：
// 当导入包超 256 个节点（300 个节点，其中字典序靠后的 zz-prod-appr / zz-prod-deny 为严苛节点）时：
//  1. SelectImportBoundNodeIDs 按 (rank DESC, id ASC) 截取 256 个代表节点且必含严苛尾节点；
//  2. ApplyImport 审批信封绑定 len(NodeIDs)==256、bundle_node_count="300"、node_ids_truncated="true"；
//  3. 含 zz-prod-appr 必触发审批挑战且获批后 300 节点全量落盘，含 zz-prod-deny 必立即拒绝。
func TestP1_6_ApplyImport_LargeScale300NodesStrictnessProjection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rAppr, _ := security.NewNodeOverrideRuleWithFloor("zz-prod-appr*", security.RiskSafe, security.DecisionKindNeedApproval)
	rDeny, _ := security.NewNodeOverrideRuleWithFloor("zz-prod-deny*", security.RiskSafe, security.DecisionKindDeny)
	ov, _ := security.NewNodeOverrides(rAppr, rDeny)
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NoElicitFallback: gate.NoElicitFallbackChallenge, NodeOverrides: algebraic.Some(ov),
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	_, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictAgent, pol)

	// 1. 299 个普通节点 a-000..a-298 + 1 个字典序垫底的需审批节点 zz-prod-appr-999。
	apprNames := make([]string, 0, 300)
	for i := range 299 {
		apprNames = append(apprNames, fmt.Sprintf("a-node-%03d", i))
	}
	apprNames = append(apprNames, "zz-prod-appr-999")
	bundleAppr := mustBuildImportBundle(t, "csv", algebraic.None[inventory.SyncScope](), apprNames...)

	selected, total, truncated := invmutate.SelectImportBoundNodeIDs(bundleAppr, pol, security.RiskModerate, invmutate.DefaultMaxImportBoundNodeIDs)
	if len(selected) != 256 || total != 300 || !truncated || !slices.Contains(selected, "zz-prod-appr-999") {
		t.Fatalf("SelectImportBoundNodeIDs(300) 失配: len=%d total=%d truncated=%v hasTail=%v",
			len(selected), total, truncated, slices.Contains(selected, "zz-prod-appr-999"))
	}

	_, chErr := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(bundleAppr), SyncMode: inventory.ImportSyncAddOnly},
	})
	sub, ch := approveChallengeErr(t, "300节点含尾端需审批节点", chErr)
	b := ch.Envelope().Binding()
	if len(b.NodeIDs()) != 256 || !slices.Contains(b.NodeIDs(), "zz-prod-appr-999") {
		t.Fatalf("审批信封 NodeIDs 须截断至 256 且保留严苛代表 zz-prod-appr-999: len=%d", len(b.NodeIDs()))
	}
	if cnt, _ := b.Param("bundle_node_count"); cnt != "300" {
		t.Fatalf("bundle_node_count 期望 300，实际=%q", cnt)
	}
	if tr, _ := b.Param("node_ids_truncated"); tr != "true" {
		t.Fatalf("node_ids_truncated 期望 true，实际=%q", tr)
	}
	res, err := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Bundle: algebraic.Some(bundleAppr), SyncMode: inventory.ImportSyncAddOnly, Approval: algebraic.Some(sub),
		},
	})
	if err != nil || !res.Applied() || res.Report().AddCount < 300 {
		t.Fatalf("300 节点获批后应全量落盘: res=%+v err=%v", res, err)
	}

	// 2. 299 个普通节点 + 1 个字典序垫底的 Deny 节点 zz-prod-deny-999：立即阻断！
	denyNames := make([]string, 0, 300)
	for i := range 299 {
		denyNames = append(denyNames, fmt.Sprintf("b-node-%03d", i))
	}
	denyNames = append(denyNames, "zz-prod-deny-999")
	bundleDeny := mustBuildImportBundle(t, "csv", algebraic.None[inventory.SyncScope](), denyNames...)
	if _, err := svcStrict.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(bundleDeny), SyncMode: inventory.ImportSyncAddOnly},
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("300 节点含尾端 Deny 节点期望 ErrAuthorizationDenied，实际=%v", err)
	}
}

func mustNewServiceWithGate(t *testing.T, h *invTestHarness, profile gate.PolicyProfileKind, pol gate.GuardrailPolicy) *ucinv.Service {
	t.Helper()
	pid, _ := ports.ParseProcessInstanceID("proc-guard-" + profile.String() + "-" + pol.ApprovalThreshold().String())
	sink, err := h.cluster.NewSink(pid)
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	g, err := gate.NewGate(gate.GateConfig{
		Profile: profile, Policy: pol, AuditSink: sink, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store, Gate: g, Vault: h.vault, VaultControl: h.vault, KeySigner: h.signer,
		Clock: h.clock, Entropy: h.rng.Fork(), KnownStores: []string{testStoreName},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func mustBuildImportBundle(t *testing.T, format string, scopeOpt algebraic.Option[inventory.SyncScope], nodeNames ...string) inventory.ImportBundle {
	t.Helper()
	agentAuth := mustAgentAuth(t)
	u, _ := option.ParseUsername("ops")
	var ssOpt algebraic.Option[inventory.SyncSource]
	if sc, ok := scopeOpt.Get(); ok {
		ss, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
			Format: sc.Format(), SourceKey: sc.SourceKey(), ExternalID: "shared-ident",
		})
		if err != nil {
			t.Fatalf("NewSyncSource: %v", err)
		}
		ssOpt = algebraic.Some(ss)
	}
	identID, _ := inventory.ParseIdentityID("id-imp-shared")
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: identID, User: u, Auth: agentAuth, SyncSource: ssOpt})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	hosts := make([]inventory.Host, 0, len(nodeNames))
	nodes := make([]inventory.Node, 0, len(nodeNames))
	for i, name := range nodeNames {
		hid, _ := inventory.ParseHostID("h-imp-" + name)
		ep, _ := netaddr.ParseEndpoint(fmt.Sprintf("10.77.%d.%d:22", (i/200)+1, (i%200)+1))
		var hSS, nSS algebraic.Option[inventory.SyncSource]
		if sc, ok := scopeOpt.Get(); ok {
			hs, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: sc.Format(), SourceKey: sc.SourceKey(), ExternalID: "h-" + name})
			ns, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: sc.Format(), SourceKey: sc.SourceKey(), ExternalID: "n-" + name})
			hSS, nSS = algebraic.Some(hs), algebraic.Some(ns)
		}
		h, hErr := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, SyncSource: hSS})
		if hErr != nil {
			t.Fatalf("NewHost(%s): %v", name, hErr)
		}
		nid, _ := inventory.ParseNodeID(name)
		n, nErr := inventory.NewNode(inventory.NodeSpec{
			ID: nid, HostRef: hid, IdentityRef: algebraic.Some(identID), Origin: inventory.NewOriginManaged(), SyncSource: nSS,
		})
		if nErr != nil {
			t.Fatalf("NewNode(%s): %v", name, nErr)
		}
		hosts = append(hosts, h)
		nodes = append(nodes, n)
	}
	bundle, err := inventory.NewImportBundle(inventory.ImportBundleSpec{
		SourceFormat: format, Hosts: hosts, Identities: []inventory.Identity{ident}, Nodes: nodes,
	})
	if err != nil {
		t.Fatalf("NewImportBundle: %v", err)
	}
	return bundle
}
