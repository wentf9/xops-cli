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
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestBatchDeleteNodes_CoDeletedJumpDepsSharedOrphansAndAtomicRollback(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	refShared := mustTestRef(t, "bd-shared-pw")
	refKeep := mustTestRef(t, "bd-keep-pw")
	refPriv := mustTestRef(t, "bd-leaf-priv")
	putTestSecret(t, h.vault, refShared, "shared-pass")
	putTestSecret(t, h.vault, refKeep, "keep-pass")
	putTestSecret(t, h.vault, refPriv, "leaf-sudo-pass")

	hBastion := mustHostEntity(t, "h-bastion", "10.60.0.1:22")
	hLeaf := mustHostEntity(t, "h-leaf", "10.60.0.2:22")
	hKeep := mustHostEntity(t, "h-keep", "10.60.0.3:22")
	idShared := mustPasswordIdentityEntity(t, "id-shared", "ops", refShared)
	idKeep := mustPasswordIdentityEntity(t, "id-keep", "admin", refKeep)

	bastionID := mustParseNodeID(t, "bastion-01")
	leafID := mustParseNodeID(t, "web-01")
	keepID := mustParseNodeID(t, "db-keep")

	pjBastion, err := option.ParseProxyJump(bastionID.String())
	if err != nil {
		t.Fatalf("ParseProxyJump: %v", err)
	}
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	nBastion := mustNewNode(t, inventory.NodeSpec{
		ID: bastionID, HostRef: hBastion.ID(), IdentityRef: algebraic.Some(idShared.ID()), Origin: inventory.NewOriginManaged(),
	})
	nLeaf := mustNewNode(t, inventory.NodeSpec{
		ID: leafID, HostRef: hLeaf.ID(), IdentityRef: algebraic.Some(idShared.ID()),
		Proxy: pjBastion, Privilege: algebraic.Some(privPol), PrivilegePasswordRef: algebraic.Some(refPriv),
		Origin: inventory.NewOriginManaged(),
	})
	nKeep := mustNewNode(t, inventory.NodeSpec{
		ID: keepID, HostRef: hKeep.ID(), IdentityRef: algebraic.Some(idKeep.ID()), Origin: inventory.NewOriginManaged(),
	})

	g0, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:       []inventory.Host{hBastion, hLeaf, hKeep},
		Identities:  []inventory.Identity{idShared, idKeep},
		Nodes:       []inventory.Node{nBastion, nLeaf, nKeep},
		KnownStores: []string{testStoreName},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	snap0, _ := h.store.Load(ctx)
	if _, err := h.store.CommitCAS(ctx, snap0.Revision(), g0); err != nil {
		t.Fatalf("CommitCAS seed: %v", err)
	}
	rev0 := mustInvStoreRev(t, h.store)

	// 1. Deleting bastion without its referencing leaf must fail atomically with ErrAssetStillReferenced.
	if _, err := h.svc.BatchDeleteNodes(ctx, ucinv.BatchDeleteNodesRequest{
		IDs:                   []inventory.NodeID{bastionID, keepID},
		ExpectedRevision:      algebraic.Some(rev0),
		PruneOrphanedEntities: true,
		DeleteUnusedSecrets:   true,
	}); !errors.Is(err, ucinv.ErrAssetStillReferenced) {
		t.Fatalf("未选中依赖节点时批量删除跳板机期望 ErrAssetStillReferenced，实际=%v", err)
	}
	if !mustInvStoreRev(t, h.store).Equal(rev0) {
		t.Fatal("引用校验失败不得修改配置版本或半删节点")
	}

	// 2. Including a nonexistent node ID must fail atomically with ErrAssetNotFound.
	if _, err := h.svc.BatchDeleteNodes(ctx, ucinv.BatchDeleteNodesRequest{
		IDs:              []inventory.NodeID{leafID, mustParseNodeID(t, "ghost-99")},
		ExpectedRevision: algebraic.Some(rev0),
	}); !errors.Is(err, ucinv.ErrAssetNotFound) {
		t.Fatalf("含不存在节点期望 ErrAssetNotFound，实际=%v", err)
	}
	if !mustInvStoreRev(t, h.store).Equal(rev0) {
		t.Fatal("缺失节点原子失败不得推进版本")
	}

	// 3. Co-deleting bastion + leaf (plus duplicate ID dedup) succeeds atomically and prunes shared host/identity/secrets.
	res, err := h.svc.BatchDeleteNodes(ctx, ucinv.BatchDeleteNodesRequest{
		IDs:                   []inventory.NodeID{bastionID, leafID, bastionID},
		ExpectedRevision:      algebraic.Some(rev0),
		PruneOrphanedEntities: true,
		DeleteUnusedSecrets:   true,
	})
	if err != nil {
		t.Fatalf("同时删除跳板机与下游节点应原子成功，实际 err=%v", err)
	}
	if res.Revision().Equal(rev0) {
		t.Fatal("原子批量删除后应推进新版本")
	}
	snapAfter, err := h.store.Load(ctx)
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	gAfter := snapAfter.Graph()
	if len(gAfter.Nodes()) != 1 || !gAfter.Nodes()[0].ID().Equal(keepID) {
		t.Fatalf("仅应保留 db-keep，实际 nodes=%v", gAfter.Nodes())
	}
	if len(gAfter.Hosts()) != 1 || !gAfter.Hosts()[0].ID().Equal(hKeep.ID()) {
		t.Fatalf("孤儿主机 h-bastion/h-leaf 应被清理，实际 hosts=%v", gAfter.Hosts())
	}
	if len(gAfter.Identities()) != 1 || !gAfter.Identities()[0].ID().Equal(idKeep.ID()) {
		t.Fatalf("共享但已无剩余引用的 id-shared 应被清理，实际 idents=%v", gAfter.Identities())
	}
	delRefs := res.DeletedSecrets()
	if len(delRefs) != 2 || !slices.ContainsFunc(delRefs, refShared.Equal) || !slices.ContainsFunc(delRefs, refPriv.Equal) {
		t.Fatalf("期望回收共享身份与提权凭据: got=%v", delRefs)
	}
	assertVaultSecretPresence(t, h.vault, refShared, false)
	assertVaultSecretPresence(t, h.vault, refPriv, false)
	assertVaultSecretPresence(t, h.vault, refKeep, true)
}

func TestBatchDeleteNodes_StrictPolicyNodeOverridesRevisionConflictAndActiveEnroll(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pol := buildBaselineGuardPolicy(t, security.RiskDangerous)
	hSeed, svcStrict := newInvHarnessWithProfileAndPolicy(t, gate.PolicyProfileStrictOperator, pol)

	id1 := mustIdentWithAuth(t, "id-bd-1", "ops", mustAgentAuth(t))
	mustCreateIdentity(t, hSeed.svc, id1)
	h1 := mustHostEntity(t, "h-bd-1", "10.61.0.1:22")
	h2 := mustHostEntity(t, "h-bd-2", "10.61.0.2:22")
	h3 := mustHostEntity(t, "h-bd-3", "10.61.0.3:22")
	mustCreateHost(t, hSeed.svc, h1)
	mustCreateHost(t, hSeed.svc, h2)
	mustCreateHost(t, hSeed.svc, h3)

	nAppr1 := mustParseNodeID(t, "prod-appr-1")
	nAppr2 := mustParseNodeID(t, "prod-appr-2")
	nDeny := mustParseNodeID(t, "prod-deny-1")
	for _, spec := range []inventory.NodeSpec{
		{ID: nAppr1, HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged()},
		{ID: nAppr2, HostRef: h2.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged()},
		{ID: nDeny, HostRef: h3.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged()},
	} {
		if _, err := hSeed.svc.CreateNode(ctx, ucinv.NodeMutationRequest{Node: mustNewNode(t, spec)}); err != nil {
			t.Fatalf("CreateNode(%s): %v", spec.ID, err)
		}
	}

	// 1. node_overrides deny on any node blocks the entire batch even with approver.
	if _, err := svcStrict.BatchDeleteNodes(ctx, ucinv.BatchDeleteNodesRequest{
		IDs:      []inventory.NodeID{nAppr1, nDeny},
		Approver: newInvApprover(ports.ApprovalDecisionApproved),
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("含 deny 节点的批量删除期望 ErrAuthorizationDenied，实际=%v", err)
	}

	// 2. node_overrides need_approval requires approver.
	if _, err := svcStrict.BatchDeleteNodes(ctx, ucinv.BatchDeleteNodesRequest{
		IDs: []inventory.NodeID{nAppr1, nAppr2},
	}); !errors.Is(err, gate.ErrApprovalRequired) {
		t.Fatalf("需审批节点缺 Approver 期望 ErrApprovalRequired，实际=%v", err)
	}

	// 3. Stale ExpectedRevision fails closed with ErrRevisionConflict.
	staleRev, _ := ports.ParseRevision("v2-1-stale000")
	if _, err := hSeed.svc.BatchDeleteNodes(ctx, ucinv.BatchDeleteNodesRequest{
		IDs:              []inventory.NodeID{nAppr1, nAppr2},
		ExpectedRevision: algebraic.Some(staleRev),
	}); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("陈旧版本期望 ErrRevisionConflict，实际=%v", err)
	}

	// 4. ActiveEnrollNodes blocks concurrent batch deletion.
	staged := mustNewNode(t, inventory.NodeSpec{ID: nAppr1, HostRef: h1.ID(), Origin: inventory.NewOriginManaged()})
	_, _ = hSeed.svc.WithPendingEnrollment(ctx, ucinv.PendingEnrollmentRequest{Node: staged}, func(sc context.Context, _ *ucinv.PendingEnrollmentLease) error {
		if _, err := hSeed.svc.BatchDeleteNodes(sc, ucinv.BatchDeleteNodesRequest{
			IDs: []inventory.NodeID{nAppr1, nAppr2},
		}); !errors.Is(err, ucinv.ErrInvalidRequest) {
			t.Errorf("ActiveEnrollNodes 冲突期望 ErrInvalidRequest，实际=%v", err)
		}
		return errors.New("abort")
	})

	// 5. Empty IDs fails closed with ErrInvalidRequest.
	if _, err := hSeed.svc.BatchDeleteNodes(ctx, ucinv.BatchDeleteNodesRequest{}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("空节点列表期望 ErrInvalidRequest，实际=%v", err)
	}

	// 6. Approved strict batch delete succeeds atomically.
	res, err := svcStrict.BatchDeleteNodes(ctx, ucinv.BatchDeleteNodesRequest{
		IDs:                   []inventory.NodeID{nAppr1, nAppr2},
		PruneOrphanedEntities: true,
		Approver:              newInvApprover(ports.ApprovalDecisionApproved),
	})
	if err != nil || !res.IsValid() {
		t.Fatalf("带合法审批者的批量删除期望成功: res=%+v err=%v", res, err)
	}
	snapAfter, _ := hSeed.store.Load(ctx)
	if len(snapAfter.Graph().Nodes()) != 1 || !snapAfter.Graph().Nodes()[0].ID().Equal(nDeny) {
		t.Fatalf("期望仅剩 prod-deny-1，实际=%v", snapAfter.Graph().Nodes())
	}
}
