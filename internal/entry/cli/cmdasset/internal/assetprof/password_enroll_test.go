package assetprof

import (
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
)

func TestBundlePasswordCreateDupAndUpdateInvariants(t *testing.T) {
	defer goleak.VerifyNone(t)
	gSw, privRef := buildSwitchOrphanAndAliasGraph(t)
	ep, _ := netaddr.ParseEndpoint("10.0.1.99:22")
	uOps, _ := option.ParseUsername("ops")
	pwPrompt := inventory.NewAuthPasswordPrompt()
	newRef, _ := secret.ParseRef("offline/bundle-new")
	pwNew, _ := inventory.NewAuthPassword(newRef)

	// 1. Create preflight rejects existing identity even when AuthPasswordPrompt matches exactly.
	nidPrompt, _ := inventory.ParseNodeID("new-node-dup")
	hidNew, _ := inventory.ParseHostID("host-new-dup")
	idPrompt, _ := inventory.ParseIdentityID("id-prompt-dup")
	promptIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idPrompt, User: uOps, Auth: pwPrompt, Description: "prompt desc"})
	gDup, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: gSw.Hosts(), Identities: append(gSw.Identities(), promptIdent),
		Nodes: gSw.Nodes(), KnownStores: gSw.KnownStores(),
	})
	if err != nil {
		t.Fatalf("NewGraph(dup): %v", err)
	}
	createDraft := assetresolve.NodeUpsertDraft{
		RawTargetID: nidPrompt, RawHostID: hidNew, IdentID: algebraic.Some(idPrompt),
		HasBundle: true, HasInlineIdentity: true, InlineEndpoint: ep,
		InlineUser: uOps, InlineAuth: pwPrompt, Proxy: option.NewProxyUnset(), Description: "prompt desc",
	}
	if _, err := buildCreateBundleGraphFromDraft(gDup, createDraft, pwPrompt); !errors.Is(err, engine.ErrAlreadyExists) {
		t.Fatalf("create preflight must reject existing same-ID AuthPasswordPrompt identity, got %v", err)
	}

	// 2. Update switching --host/--identity prunes orphaned host/identity and collects old refs.
	nSwID, _ := inventory.ParseNodeID("n-sw")
	hNewID, _ := inventory.ParseHostID("h-sw-new")
	idNewID, _ := inventory.ParseIdentityID("id-sw-new")
	newPrivRef, _ := secret.ParseRef("offline/new-sw-priv")
	swDraft := assetresolve.NodeUpsertDraft{
		RawTargetID: nSwID, RawHostID: hNewID, ExplicitHost: true,
		IdentID: algebraic.Some(idNewID), ExplicitIdent: true,
		HasBundle: true, HasInlineIdentity: true, InlineEndpoint: ep,
		InlineUser: uOps, InlineAuth: pwNew, Proxy: option.NewProxyUnset(),
		PrivilegePasswordRef:     algebraic.Some(newPrivRef),
		ExplicitPrivRef:          true,
		GCUnreferencedOldSecrets: true,
	}
	plan, err := buildUpdateBundlePlanFromGraph(gSw, swDraft, nSwID, false, pwNew)
	if err != nil {
		t.Fatalf("bundle update switch host/ident failed: %v", err)
	}
	assertHostAndIdentPruned(t, plan.graph, "h-sw-old", "id-sw-old")
	if !containsSecretRef(plan.oldRefs, "offline/old-sw-pw") || !containsSecretRef(plan.oldRefs, privRef.String()) {
		t.Fatalf("expected old identity and priv refs collected, got %v", plan.oldRefs)
	}

	// 3. Removing a referenced alias fails closed with ErrStillReferenced (cascading rewrites go through core seam).
	clrAliasDraft := assetresolve.NodeUpsertDraft{
		RawTargetID: nSwID, ExplicitAliases: true, Aliases: nil,
		HasBundle: true, HasInlineIdentity: true, InlineEndpoint: ep,
		InlineUser: uOps, InlineAuth: pwNew, Proxy: option.NewProxyUnset(),
	}
	if _, err := buildUpdateBundlePlanFromGraph(gSw, clrAliasDraft, nSwID, false, pwNew); !errors.Is(err, engine.ErrStillReferenced) {
		t.Fatalf("removing referenced alias expected ErrStillReferenced, got %v", err)
	}
}

func buildSwitchOrphanAndAliasGraph(t *testing.T) (inventory.Graph, secret.Ref) {
	t.Helper()
	hOldID, _ := inventory.ParseHostID("h-sw-old")
	hCallerID, _ := inventory.ParseHostID("h-caller")
	ep, _ := netaddr.ParseEndpoint("10.0.2.1:22")
	hOld, _ := inventory.NewHost(inventory.HostSpec{ID: hOldID, Endpoint: ep})
	hCaller, _ := inventory.NewHost(inventory.HostSpec{ID: hCallerID, Endpoint: ep})
	uOps, _ := option.ParseUsername("ops")
	oldRef, _ := secret.ParseRef("offline/old-sw-pw")
	privRef, _ := secret.ParseRef("offline/old-sw-priv")
	pwOld, _ := inventory.NewAuthPassword(oldRef)
	ag, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idOldID, _ := inventory.ParseIdentityID("id-sw-old")
	idCallerID, _ := inventory.ParseIdentityID("id-caller")
	idOld, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOldID, User: uOps, Auth: pwOld})
	idCaller, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idCallerID, User: uOps, Auth: ag})
	al, _ := inventory.ParseAlias("sw-alias")
	nSwID, _ := inventory.ParseNodeID("n-sw")
	nCallerID, _ := inventory.ParseNodeID("n-caller")
	jumpProxy, err := option.ParseProxyJump("sw-alias")
	if err != nil {
		t.Fatalf("ParseProxyJump: %v", err)
	}
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	nSw, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nSwID, HostRef: hOldID, IdentityRef: algebraic.Some(idOldID), Aliases: []inventory.Alias{al},
		Privilege: algebraic.Some(privPol), PrivilegePasswordRef: algebraic.Some(privRef), Origin: inventory.NewOriginManaged(),
	})
	nCaller, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nCallerID, HostRef: hCallerID, IdentityRef: algebraic.Some(idCallerID), Proxy: jumpProxy, Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hOld, hCaller}, Identities: []inventory.Identity{idOld, idCaller},
		Nodes: []inventory.Node{nSw, nCaller}, KnownStores: []string{"offline"},
	})
	if err != nil {
		t.Fatalf("NewGraph(switch): %v", err)
	}
	return g, privRef
}

func assertHostAndIdentPruned(t *testing.T, g inventory.Graph, oldHost, oldIdent string) {
	t.Helper()
	for _, h := range g.Hosts() {
		if h.ID().String() == oldHost {
			t.Fatalf("orphaned host %s was not pruned", oldHost)
		}
	}
	for _, it := range g.Identities() {
		if it.ID().String() == oldIdent {
			t.Fatalf("orphaned identity %s was not pruned", oldIdent)
		}
	}
}

func containsSecretRef(refs []secret.Ref, want string) bool {
	for _, r := range refs {
		if r.String() == want {
			return true
		}
	}
	return false
}
