package inventory_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestBatchProfile_ValidationSelectorsShadowingClearIdentityAndDAG(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	idProf := mustIdentWithAuth(t, "id-prof", "corp", mustAgentAuth(t))
	idSecretless := mustIdentWithAuth(t, "id-agent-only", "tmp", mustAgentAuth(t))
	pwRef, _ := secret.ParseRef(testStoreName + "/node-pw")
	pwAuth, _ := inventory.NewAuthPassword(pwRef)
	idWithSecret := mustIdentWithAuth(t, "id-pw-keep", "pwuser", pwAuth)
	mustCreateIdentity(t, h.svc, idProf)
	mustCreateIdentity(t, h.svc, idSecretless)
	mustCreateIdentity(t, h.svc, idWithSecret)

	pCorp := mustNewProfile(t, inventory.ProfileSpec{ID: mustParseProfileID(t, "p-corp"), IdentityRef: algebraic.Some(idProf.ID())})
	pBare := mustNewProfile(t, inventory.ProfileSpec{ID: mustParseProfileID(t, "p-bare")})
	mustCreateProfile(t, h.svc, pCorp)
	mustCreateProfile(t, h.svc, pBare)

	h1 := mustHostEntity(t, "h-1", "10.90.0.1:22")
	h2 := mustHostEntity(t, "h-2", "10.90.0.2:22")
	tagWeb, _ := inventory.ParseTag("web")
	h1, _ = inventory.NewHost(inventory.HostSpec{ID: h1.ID(), Endpoint: h1.Endpoint(), Tags: []inventory.Tag{tagWeb}})
	mustCreateHost(t, h.svc, h1)
	mustCreateHost(t, h.svc, h2)

	n1Alias, _ := inventory.ParseAlias("web-one")
	n1, _ := inventory.NewNode(inventory.NodeSpec{
		ID: mustParseNodeID(t, "n-agent"), HostRef: h1.ID(), IdentityRef: algebraic.Some(idSecretless.ID()),
		Aliases: []inventory.Alias{n1Alias}, Origin: inventory.NewOriginManaged(),
	})
	n2, _ := inventory.NewNode(inventory.NodeSpec{
		ID: mustParseNodeID(t, "n-pw"), HostRef: h2.ID(), IdentityRef: algebraic.Some(idWithSecret.ID()),
		Tags: []inventory.Tag{tagWeb}, Origin: inventory.NewOriginManaged(),
	})
	if _, err := h.svc.CreateNode(ctx, ucinv.NodeMutationRequest{Node: n1}); err != nil {
		t.Fatalf("CreateNode(n1): %v", err)
	}
	if _, err := h.svc.CreateNode(ctx, ucinv.NodeMutationRequest{Node: n2}); err != nil {
		t.Fatalf("CreateNode(n2): %v", err)
	}

	assertBatchProfileRejections(t, ctx, h.svc, pCorp.ID(), pBare.ID(), tagWeb)
	assertBatchProfileAttachDryRunShadowAndIdempotency(t, ctx, h.svc, h.store, pCorp.ID(), tagWeb)
	assertBatchProfileClearIdentityPruneAndProtect(t, ctx, h.svc, h.store, pCorp.ID(), tagWeb, idSecretless.ID(), idWithSecret.ID())
	assertBatchProfileDetachProtection(t, ctx, h.svc, pCorp.ID(), tagWeb)
	assertBatchProfileDAGCycleAndLimit(t, ctx, h.svc, idProf.ID(), h2.ID())
}

func assertBatchProfileRejections(
	t *testing.T,
	ctx context.Context,
	svc *ucinv.Service,
	pCorpID, pBareID inventory.ProfileID,
	tagWeb inventory.Tag,
) {
	t.Helper()
	if _, err := svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{ProfileID: pCorpID}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("空选择器期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := svc.BatchDetachProfile(ctx, ucinv.BatchProfileRequest{ProfileID: pCorpID, Tags: []inventory.Tag{tagWeb}, ClearIdentity: true}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("detach + ClearIdentity 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{ProfileID: mustParseProfileID(t, "p-missing"), NodeIDs: []string{"n-agent"}}); !errors.Is(err, ucinv.ErrAssetNotFound) {
		t.Fatalf("不存在模板期望 ErrAssetNotFound，实际=%v", err)
	}
	if _, err := svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{ProfileID: pCorpID, NodeIDs: []string{"no-such"}}); !errors.Is(err, ucinv.ErrAssetNotFound) {
		t.Fatalf("未知节点期望 ErrAssetNotFound，实际=%v", err)
	}
	if _, err := svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{ProfileID: pBareID, NodeIDs: []string{"n-agent"}, ClearIdentity: true}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("无身份模板下 ClearIdentity 期望 ErrInvalidRequest，实际=%v", err)
	}
}

func assertBatchProfileAttachDryRunShadowAndIdempotency(
	t *testing.T,
	ctx context.Context,
	svc *ucinv.Service,
	store ports.InventoryStore,
	pCorpID inventory.ProfileID,
	tagWeb inventory.Tag,
) {
	t.Helper()
	beforeSnap, _ := store.Load(ctx)
	dryRes, err := svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileID: pCorpID, Tags: []inventory.Tag{tagWeb}, DryRun: true,
	})
	if err != nil || !dryRes.DryRun() || len(dryRes.UpdatedNodeIDs()) != 2 || len(dryRes.ShadowedNodeIDs()) != 2 {
		t.Fatalf("DryRun 异常: res=%+v err=%v", dryRes, err)
	}
	afterDrySnap, _ := store.Load(ctx)
	if !afterDrySnap.Revision().Equal(beforeSnap.Revision()) {
		t.Fatal("DryRun 不得推进配置版本")
	}

	// Alias selector works and attaches both nodes via union with tag selector.
	res, err := svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileID: pCorpID, NodeIDs: []string{"web-one", "n-pw"}, ExpectedRevision: algebraic.Some(beforeSnap.Revision()),
	})
	if err != nil || len(res.UpdatedNodeIDs()) != 2 || len(res.ShadowedNodeIDs()) != 2 {
		t.Fatalf("首次挂载异常: res=%+v err=%v", res, err)
	}
	if _, err := svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileID: pCorpID, NodeIDs: []string{"n-agent"}, ExpectedRevision: algebraic.Some(beforeSnap.Revision()),
	}); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("陈旧版本期望 ErrRevisionConflict，实际=%v", err)
	}
	idemRes, err := svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileID: pCorpID, Tags: []inventory.Tag{tagWeb},
	})
	if err != nil || len(idemRes.UpdatedNodeIDs()) != 0 || len(idemRes.UnchangedNodeIDs()) != 2 || len(idemRes.ShadowedNodeIDs()) != 2 {
		t.Fatalf("幂等重复挂载结果异常: res=%+v err=%v", idemRes, err)
	}
}

func assertBatchProfileClearIdentityPruneAndProtect(
	t *testing.T,
	ctx context.Context,
	svc *ucinv.Service,
	store ports.InventoryStore,
	pCorpID inventory.ProfileID,
	tagWeb inventory.Tag,
	idSecretless, idWithSecret inventory.IdentityID,
) {
	t.Helper()
	res, err := svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileID: pCorpID, Tags: []inventory.Tag{tagWeb}, ClearIdentity: true,
	})
	if err != nil {
		t.Fatalf("ClearIdentity 挂载失败: %v", err)
	}
	if len(res.UpdatedNodeIDs()) != 2 || len(res.ShadowedNodeIDs()) != 0 {
		t.Fatalf("ClearIdentity 更新或遮蔽计数异常: upd=%v sh=%v", res.UpdatedNodeIDs(), res.ShadowedNodeIDs())
	}
	if !slices.Equal(res.PrunedIdentityIDs(), []inventory.IdentityID{idSecretless}) {
		t.Fatalf("应仅清理无密孤儿身份 %s，实际=%v", idSecretless, res.PrunedIdentityIDs())
	}
	if !slices.Equal(res.RetainedIdentityIDs(), []inventory.IdentityID{idWithSecret}) {
		t.Fatalf("必须保留持有 Vault 密文的孤儿身份 %s，实际=%v", idWithSecret, res.RetainedIdentityIDs())
	}
	snap, _ := store.Load(ctx)
	hasSecretIdent := false
	for _, id := range snap.Graph().Identities() {
		if id.ID().Equal(idSecretless) {
			t.Fatal("无密孤儿身份未被删除")
		}
		if id.ID().Equal(idWithSecret) {
			hasSecretIdent = true
		}
	}
	if !hasSecretIdent {
		t.Fatal("持有 Vault 密文的身份被错误删除")
	}
}

func assertBatchProfileDetachProtection(
	t *testing.T,
	ctx context.Context,
	svc *ucinv.Service,
	pCorpID inventory.ProfileID,
	tagWeb inventory.Tag,
) {
	t.Helper()
	if _, err := svc.BatchDetachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileID: pCorpID, Tags: []inventory.Tag{tagWeb},
	}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("解绑导致节点失身份必须 fail-closed 拒绝，实际=%v", err)
	}
}

func assertBatchProfileDAGCycleAndLimit(
	t *testing.T,
	ctx context.Context,
	svc *ucinv.Service,
	idProf inventory.IdentityID,
	hostID inventory.HostID,
) {
	t.Helper()
	pj, _ := option.ParseProxyJump("n-agent")
	pCycle := mustNewProfile(t, inventory.ProfileSpec{ID: mustParseProfileID(t, "p-cycle"), Proxy: pj})
	mustCreateProfile(t, svc, pCycle)
	if _, err := svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileID: pCycle.ID(), NodeIDs: []string{"n-agent"},
	}); !errors.Is(err, inventory.ErrProxyJumpCycle) {
		t.Fatalf("挂载形成 ProxyJump 环路的模板必须拒绝，实际=%v", err)
	}

	var profs []inventory.ProfileID
	for i := range inventory.MaxNodeProfiles {
		pid := mustParseProfileID(t, "p-lim-"+string(rune('a'+i)))
		mustCreateProfile(t, svc, mustNewProfile(t, inventory.ProfileSpec{ID: pid}))
		profs = append(profs, pid)
	}
	nFull, _ := inventory.NewNode(inventory.NodeSpec{
		ID: mustParseNodeID(t, "n-full"), HostRef: hostID, IdentityRef: algebraic.Some(idProf),
		Profiles: profs, Origin: inventory.NewOriginManaged(),
	})
	if _, err := svc.CreateNode(ctx, ucinv.NodeMutationRequest{Node: nFull}); err != nil {
		t.Fatalf("CreateNode(n-full): %v", err)
	}
	if _, err := svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileID: pCycle.ID(), NodeIDs: []string{"n-full"},
	}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("超过 MaxNodeProfiles 上限必须拒绝，实际=%v", err)
	}
}

func TestBatchProfile_MultiProfileAtomicAndStrictOperatorNodeOverridesAndActiveEnroll(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pol := buildBaselineGuardPolicy(t, security.RiskDangerous)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictOperator, pol)

	idProf := mustIdentWithAuth(t, "id-prof-m", "corp", mustAgentAuth(t))
	idNode1 := mustIdentWithAuth(t, "id-n1-m", "u1", mustAgentAuth(t))
	idNode2 := mustIdentWithAuth(t, "id-n2-m", "u2", mustAgentAuth(t))
	mustCreateIdentity(t, hSeed.svc, idProf)
	mustCreateIdentity(t, hSeed.svc, idNode1)
	mustCreateIdentity(t, hSeed.svc, idNode2)

	pJumpOnly := mustNewProfile(t, inventory.ProfileSpec{ID: mustParseProfileID(t, "jump-only")})
	pProdPW := mustNewProfile(t, inventory.ProfileSpec{ID: mustParseProfileID(t, "prod-pw"), IdentityRef: algebraic.Some(idProf.ID())})
	pjCycle, _ := option.ParseProxyJump("prod-appr-1")
	pCycle := mustNewProfile(t, inventory.ProfileSpec{ID: mustParseProfileID(t, "p-cyc-m"), Proxy: pjCycle})
	mustCreateProfile(t, hSeed.svc, pJumpOnly)
	mustCreateProfile(t, hSeed.svc, pProdPW)

	h1 := mustHostEntity(t, "h-m1", "10.92.0.1:22")
	h2 := mustHostEntity(t, "h-m2", "10.92.0.2:22")
	h3 := mustHostEntity(t, "h-m3", "10.92.0.3:22")
	mustCreateHost(t, hSeed.svc, h1)
	mustCreateHost(t, hSeed.svc, h2)
	mustCreateHost(t, hSeed.svc, h3)

	for _, ns := range []inventory.NodeSpec{
		{ID: mustParseNodeID(t, "prod-appr-1"), HostRef: h1.ID(), IdentityRef: algebraic.Some(idNode1.ID()), Origin: inventory.NewOriginManaged()},
		{ID: mustParseNodeID(t, "prod-appr-2"), HostRef: h2.ID(), IdentityRef: algebraic.Some(idNode2.ID()), Origin: inventory.NewOriginManaged()},
		{ID: mustParseNodeID(t, "prod-deny-1"), HostRef: h3.ID(), IdentityRef: algebraic.Some(idNode2.ID()), Origin: inventory.NewOriginManaged()},
	} {
		if _, err := hSeed.svc.CreateNode(ctx, ucinv.NodeMutationRequest{Node: mustNewNode(t, ns)}); err != nil {
			t.Fatalf("CreateNode(%s): %v", ns.ID, err)
		}
	}
	mustCreateProfile(t, hSeed.svc, pCycle)

	// 1. node_overrides: need_approval fails without approver, succeeds with approving Approver; deny always fails closed.
	if _, err := svcStrict.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileIDs: []inventory.ProfileID{pJumpOnly.ID(), pProdPW.ID()},
		NodeIDs:    []string{"prod-appr-1", "prod-appr-2"},
	}); !errors.Is(err, gate.ErrApprovalRequired) {
		t.Fatalf("prod-appr-* 无审批者期望 ErrApprovalRequired，实际=%v", err)
	}
	if _, err := svcStrict.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileIDs: []inventory.ProfileID{pJumpOnly.ID()},
		NodeIDs:    []string{"prod-deny-1"},
		Approver:   newInvApprover(ports.ApprovalDecisionApproved),
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("prod-deny-1 即使带审批者仍期望 ErrAuthorizationDenied，实际=%v", err)
	}

	// 2. Multi-profile atomic failure (valid + missing, valid + cycle) leaves revision unchanged.
	revBefore := mustInvStoreRev(t, hSeed.store)
	if _, err := hSeed.svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileIDs: []inventory.ProfileID{pJumpOnly.ID(), mustParseProfileID(t, "p-missing")},
		NodeIDs:    []string{"prod-appr-1"},
	}); !errors.Is(err, ucinv.ErrAssetNotFound) {
		t.Fatalf("valid+missing 期望 ErrAssetNotFound，实际=%v", err)
	}
	if _, err := hSeed.svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileIDs: []inventory.ProfileID{pJumpOnly.ID(), pCycle.ID()},
		NodeIDs:    []string{"prod-appr-1"},
	}); !errors.Is(err, inventory.ErrProxyJumpCycle) {
		t.Fatalf("valid+cycle 期望 ErrProxyJumpCycle，实际=%v", err)
	}
	if !mustInvStoreRev(t, hSeed.store).Equal(revBefore) {
		t.Fatal("多模板原子失败不得推进配置版本或产生半写")
	}

	// 3. Multi-profile atomic attach with approver yields exact unique node counts (2, not 4).
	res, err := svcStrict.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileIDs: []inventory.ProfileID{pJumpOnly.ID(), pProdPW.ID()},
		NodeIDs:    []string{"prod-appr-1", "prod-appr-2"},
		Approver:   newInvApprover(ports.ApprovalDecisionApproved),
	})
	if err != nil {
		t.Fatalf("prod-appr-* 带合法审批者期望成功，实际=%v", err)
	}
	if len(res.UpdatedNodeIDs()) != 2 || len(res.UnchangedNodeIDs()) != 0 || len(res.ShadowedNodeIDs()) != 2 {
		t.Fatalf("多模板挂 2 节点计数必须为唯一节点数: upd=%v unch=%v sh=%v",
			res.UpdatedNodeIDs(), res.UnchangedNodeIDs(), res.ShadowedNodeIDs())
	}

	// 4. Multi-profile jump-only,prod-pw + ClearIdentity=true succeeds in a single revision after detach reset.
	if _, err := hSeed.svc.BatchDetachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileIDs: []inventory.ProfileID{pJumpOnly.ID(), pProdPW.ID()},
		NodeIDs:    []string{"prod-appr-1", "prod-appr-2"},
	}); err != nil {
		t.Fatalf("BatchDetachProfile reset: %v", err)
	}
	revPreClear := mustInvStoreRev(t, hSeed.store)
	clearRes, err := hSeed.svc.BatchAttachProfile(ctx, ucinv.BatchProfileRequest{
		ProfileIDs:    []inventory.ProfileID{pJumpOnly.ID(), pProdPW.ID()},
		NodeIDs:       []string{"prod-appr-1", "prod-appr-2"},
		ClearIdentity: true,
	})
	if err != nil {
		t.Fatalf("jump-only,prod-pw + ClearIdentity=true 单次原子挂载失败: %v", err)
	}
	if len(clearRes.UpdatedNodeIDs()) != 2 || len(clearRes.ShadowedNodeIDs()) != 0 || !slices.Equal(clearRes.PrunedIdentityIDs(), []inventory.IdentityID{idNode1.ID()}) {
		t.Fatalf("jump-only,prod-pw + ClearIdentity 应仅裁剪无引用孤儿 id-n1-m（保留被 prod-deny-1 共享的 id-n2-m）: upd=%v sh=%v pruned=%v",
			clearRes.UpdatedNodeIDs(), clearRes.ShadowedNodeIDs(), clearRes.PrunedIdentityIDs())
	}
	if clearRes.Revision().OrElse(revPreClear).Equal(revPreClear) {
		t.Fatal("原子挂载后应推进 1 个新版本")
	}

	// 5. ActiveEnrollNodes blocks concurrent batch profile modification.
	stagedNode := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-appr-1"), HostRef: h1.ID(), Origin: inventory.NewOriginManaged(),
	})
	_, _ = hSeed.svc.WithPendingEnrollment(ctx, ucinv.PendingEnrollmentRequest{Node: stagedNode}, func(sc context.Context, _ *ucinv.PendingEnrollmentLease) error {
		if _, err := hSeed.svc.BatchDetachProfile(sc, ucinv.BatchProfileRequest{
			ProfileID: pJumpOnly.ID(), NodeIDs: []string{"prod-appr-1"},
		}); !errors.Is(err, ucinv.ErrInvalidRequest) {
			t.Errorf("ActiveEnrollNodes 并发冲突期望 ErrInvalidRequest，实际=%v", err)
		}
		return errors.New("abort-lease")
	})
}
