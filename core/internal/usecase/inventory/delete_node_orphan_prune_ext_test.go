package inventory_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustHostEntity(t *testing.T, idRaw, epRaw string) inventory.Host {
	t.Helper()
	id, err := inventory.ParseHostID(idRaw)
	if err != nil {
		t.Fatalf("ParseHostID(%s): %v", idRaw, err)
	}
	ep, err := netaddr.ParseEndpoint(epRaw)
	if err != nil {
		t.Fatalf("ParseEndpoint(%s): %v", epRaw, err)
	}
	h, err := inventory.NewHost(inventory.HostSpec{ID: id, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost(%s): %v", idRaw, err)
	}
	return h
}

func mustPasswordIdentityEntity(t *testing.T, idRaw, userRaw string, passRef secret.Ref) inventory.Identity {
	t.Helper()
	id, err := inventory.ParseIdentityID(idRaw)
	if err != nil {
		t.Fatalf("ParseIdentityID(%s): %v", idRaw, err)
	}
	user, err := option.ParseUsername(userRaw)
	if err != nil {
		t.Fatalf("ParseUsername(%s): %v", userRaw, err)
	}
	auth, err := inventory.NewAuthPassword(passRef)
	if err != nil {
		t.Fatalf("NewAuthPassword(%s): %v", passRef, err)
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: id, User: user, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity(%s): %v", idRaw, err)
	}
	return ident
}

func mustNodeEntityWithPriv(
	t *testing.T,
	idRaw string,
	hostID inventory.HostID,
	identID inventory.IdentityID,
	privRef algebraic.Option[secret.Ref],
) inventory.Node {
	t.Helper()
	nid, err := inventory.ParseNodeID(idRaw)
	if err != nil {
		t.Fatalf("ParseNodeID(%s): %v", idRaw, err)
	}
	var privPol algebraic.Option[inventory.PrivilegePolicy]
	if privRef.IsSome() {
		pol, pErr := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
		if pErr != nil {
			t.Fatalf("NewPrivilegePolicy: %v", pErr)
		}
		privPol = algebraic.Some(pol)
	}
	n, err := inventory.NewNode(inventory.NodeSpec{
		ID:                   nid,
		HostRef:              hostID,
		IdentityRef:          algebraic.Some(identID),
		Origin:               inventory.NewOriginManaged(),
		Privilege:            privPol,
		PrivilegePasswordRef: privRef,
	})
	if err != nil {
		t.Fatalf("NewNode(%s): %v", idRaw, err)
	}
	return n
}

func assertVaultSecretPresence(t *testing.T, v ports.SecretVault, ref secret.Ref, wantPresent bool) {
	t.Helper()
	err := v.WithSecret(context.Background(), ref, func(*secret.SecretBox) error { return nil })
	if wantPresent && err != nil {
		t.Fatalf("期望凭据 %s 仍存在，实际 err=%v", ref, err)
	}
	if !wantPresent && !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("期望凭据 %s 已被安全回收(ErrSecretNotFound)，实际 err=%v", ref, err)
	}
}

func TestDeleteNode_PruneOrphanedEntities_ExclusiveHostIdentityAndSecretGC(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	refLogin := mustTestRef(t, "del-node-login")
	refPriv := mustTestRef(t, "del-node-priv")
	putTestSecret(t, h.vault, refLogin, "login-pass-1")
	putTestSecret(t, h.vault, refPriv, "sudo-pass-1")

	hostExcl := mustHostEntity(t, "h-excl", "10.10.1.1:22")
	identExcl := mustPasswordIdentityEntity(t, "id-excl", "ops", refLogin)
	nodeExcl := mustNodeEntityWithPriv(t, "n-excl", hostExcl.ID(), identExcl.ID(), algebraic.Some(refPriv))

	g0, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:       []inventory.Host{hostExcl},
		Identities:  []inventory.Identity{identExcl},
		Nodes:       []inventory.Node{nodeExcl},
		KnownStores: []string{testStoreName},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	snap0, _ := h.store.Load(ctx)
	if _, err := h.store.CommitCAS(ctx, snap0.Revision(), g0); err != nil {
		t.Fatalf("CommitCAS seed: %v", err)
	}

	res, err := h.svc.DeleteNode(ctx, ucinv.DeleteNodeRequest{
		ID:                    nodeExcl.ID(),
		PruneOrphanedEntities: true,
		DeleteUnusedSecrets:   true,
	})
	if err != nil {
		t.Fatalf("DeleteNode(PruneOrphanedEntities=true): %v", err)
	}

	snapAfter, err := h.store.Load(ctx)
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	if len(snapAfter.Graph().Nodes()) != 0 || len(snapAfter.Graph().Hosts()) != 0 || len(snapAfter.Graph().Identities()) != 0 {
		t.Fatalf("独占 Host 与 Identity 应随 Node 级联清理: hosts=%d idents=%d nodes=%d",
			len(snapAfter.Graph().Hosts()), len(snapAfter.Graph().Identities()), len(snapAfter.Graph().Nodes()))
	}
	delRefs := res.DeletedSecrets()
	if len(delRefs) != 2 || !slices.ContainsFunc(delRefs, refLogin.Equal) || !slices.ContainsFunc(delRefs, refPriv.Equal) {
		t.Fatalf("期望同时回收 Identity 与 Node 提权凭据: got=%v", delRefs)
	}
	assertVaultSecretPresence(t, h.vault, refLogin, false)
	assertVaultSecretPresence(t, h.vault, refPriv, false)
}

func TestDeleteNode_PruneOrphanedEntities_NeverPrunesSharedHostProfileOrDefaultIdentity(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	refShared := mustTestRef(t, "shared-node-pw")
	refProf := mustTestRef(t, "prof-ident-pw")
	refDef := mustTestRef(t, "def-ident-pw")
	putTestSecret(t, h.vault, refShared, "p-shared")
	putTestSecret(t, h.vault, refProf, "p-prof")
	putTestSecret(t, h.vault, refDef, "p-def")

	hShared := mustHostEntity(t, "h-shared", "10.10.2.1:22")
	hExcl1 := mustHostEntity(t, "h-excl-prof", "10.10.2.2:22")
	hExcl2 := mustHostEntity(t, "h-excl-def", "10.10.2.3:22")

	idShared := mustPasswordIdentityEntity(t, "id-shared", "ops", refShared)
	idProf := mustPasswordIdentityEntity(t, "id-prof", "ops", refProf)
	idDef := mustPasswordIdentityEntity(t, "id-def", "ops", refDef)

	profID, _ := inventory.ParseProfileID("prof-keep")
	prof, err := inventory.NewProfile(inventory.ProfileSpec{
		ID:          profID,
		IdentityRef: algebraic.Some(idProf.ID()),
	})
	if err != nil {
		t.Fatalf("NewProfile: %v", err)
	}

	nKeep := mustNodeEntityWithPriv(t, "n-keep", hShared.ID(), idShared.ID(), algebraic.None[secret.Ref]())
	nDelShared := mustNodeEntityWithPriv(t, "n-del-shared", hShared.ID(), idShared.ID(), algebraic.None[secret.Ref]())
	nDelProf := mustNodeEntityWithPriv(t, "n-del-prof", hExcl1.ID(), idProf.ID(), algebraic.None[secret.Ref]())
	nDelDef := mustNodeEntityWithPriv(t, "n-del-def", hExcl2.ID(), idDef.ID(), algebraic.None[secret.Ref]())

	g0, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{hShared, hExcl1, hExcl2},
		Identities:      []inventory.Identity{idShared, idProf, idDef},
		Profiles:        []inventory.Profile{prof},
		DefaultIdentity: algebraic.Some(idDef.ID()),
		Nodes:           []inventory.Node{nKeep, nDelShared, nDelProf, nDelDef},
		KnownStores:     []string{testStoreName},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	snap0, _ := h.store.Load(ctx)
	if _, err := h.store.CommitCAS(ctx, snap0.Revision(), g0); err != nil {
		t.Fatalf("CommitCAS seed: %v", err)
	}

	if _, err := h.svc.DeleteNode(ctx, ucinv.DeleteNodeRequest{
		ID: nDelShared.ID(), PruneOrphanedEntities: true, DeleteUnusedSecrets: true,
	}); err != nil {
		t.Fatalf("DeleteNode(n-del-shared): %v", err)
	}
	if _, err := h.svc.DeleteNode(ctx, ucinv.DeleteNodeRequest{
		ID: nDelProf.ID(), PruneOrphanedEntities: true, DeleteUnusedSecrets: true,
	}); err != nil {
		t.Fatalf("DeleteNode(n-del-prof): %v", err)
	}
	if _, err := h.svc.DeleteNode(ctx, ucinv.DeleteNodeRequest{
		ID: nDelDef.ID(), PruneOrphanedEntities: true, DeleteUnusedSecrets: true,
	}); err != nil {
		t.Fatalf("DeleteNode(n-del-def): %v", err)
	}

	snapAfter, err := h.store.Load(ctx)
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	gAfter := snapAfter.Graph()
	if len(gAfter.Hosts()) != 1 || !gAfter.Hosts()[0].ID().Equal(hShared.ID()) {
		t.Fatalf("应仅保留共享 Host(h-shared)，实际=%+v", gAfter.Hosts())
	}
	if len(gAfter.Identities()) != 3 {
		t.Fatalf("被剩余 Node/Profile/DefaultIdentity 引用的 3 个 Identity 均不得剪除，实际=%d", len(gAfter.Identities()))
	}
	assertVaultSecretPresence(t, h.vault, refShared, true)
	assertVaultSecretPresence(t, h.vault, refProf, true)
	assertVaultSecretPresence(t, h.vault, refDef, true)
}

func TestDeleteNode_PruneOrphanedEntitiesFalse_PreservesLegacyBehavior(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	refLogin := mustTestRef(t, "legacy-login")
	putTestSecret(t, h.vault, refLogin, "legacy-pass")

	hostExcl := mustHostEntity(t, "h-legacy", "10.10.3.1:22")
	identExcl := mustPasswordIdentityEntity(t, "id-legacy", "ops", refLogin)
	nodeExcl := mustNodeEntityWithPriv(t, "n-legacy", hostExcl.ID(), identExcl.ID(), algebraic.None[secret.Ref]())

	g0, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:       []inventory.Host{hostExcl},
		Identities:  []inventory.Identity{identExcl},
		Nodes:       []inventory.Node{nodeExcl},
		KnownStores: []string{testStoreName},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	snap0, _ := h.store.Load(ctx)
	if _, err := h.store.CommitCAS(ctx, snap0.Revision(), g0); err != nil {
		t.Fatalf("CommitCAS seed: %v", err)
	}

	if _, err := h.svc.DeleteNode(ctx, ucinv.DeleteNodeRequest{
		ID:                    nodeExcl.ID(),
		PruneOrphanedEntities: false,
		DeleteUnusedSecrets:   true,
	}); err != nil {
		t.Fatalf("DeleteNode(PruneOrphanedEntities=false): %v", err)
	}

	snapAfter, err := h.store.Load(ctx)
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	gAfter := snapAfter.Graph()
	if len(gAfter.Nodes()) != 0 || len(gAfter.Hosts()) != 1 || len(gAfter.Identities()) != 1 {
		t.Fatalf("PruneOrphanedEntities=false 应保持历史语义保留 Host/Identity: hosts=%d idents=%d nodes=%d",
			len(gAfter.Hosts()), len(gAfter.Identities()), len(gAfter.Nodes()))
	}
	assertVaultSecretPresence(t, h.vault, refLogin, true)
}
