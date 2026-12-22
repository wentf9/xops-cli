package cmdasset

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
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetprof"
)

func buildSlice4InternalGraph(t *testing.T) inventory.Graph {
	t.Helper()
	h1ID, _ := inventory.ParseHostID("h-1")
	h2ID, _ := inventory.ParseHostID("h-2")
	ep1, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	ep2, _ := netaddr.ParseEndpoint("10.0.0.2:22")
	h1, _ := inventory.NewHost(inventory.HostSpec{ID: h1ID, Endpoint: ep1})
	h2, _ := inventory.NewHost(inventory.HostSpec{ID: h2ID, Endpoint: ep2})

	uOps, _ := option.ParseUsername("ops")
	uDef, _ := option.ParseUsername("defuser")
	tProd, _ := inventory.ParseTag("prod")
	ss, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "csv", SourceKey: "srv", ExternalID: "id-agent"})
	oldRef, _ := secret.ParseRef("offline/old-pw")
	pwAuth, _ := inventory.NewAuthPassword(oldRef)
	agAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	promptAuth := inventory.NewAuthPasswordPrompt()

	idAgID, _ := inventory.ParseIdentityID("id-agent")
	idPrID, _ := inventory.ParseIdentityID("id-prompt")
	idPWID, _ := inventory.ParseIdentityID("id-pw")
	idShID, _ := inventory.ParseIdentityID("id-shared")
	idProfID, _ := inventory.ParseIdentityID("id-prof")
	idDefID, _ := inventory.ParseIdentityID("id-def")
	idTakenID, _ := inventory.ParseIdentityID("id-node-taken")

	idents := []inventory.Identity{
		mustInternalIdent(t, idAgID, uOps, agAuth, "agent desc", []inventory.Tag{tProd}, algebraic.Some(ss)),
		mustInternalIdent(t, idPrID, uOps, promptAuth, "prompt desc", []inventory.Tag{tProd}, algebraic.None[inventory.SyncSource]()),
		mustInternalIdent(t, idPWID, uOps, pwAuth, "pw desc", []inventory.Tag{tProd}, algebraic.Some(ss)),
		mustInternalIdent(t, idShID, uOps, pwAuth, "shared", nil, algebraic.None[inventory.SyncSource]()),
		mustInternalIdent(t, idProfID, uDef, agAuth, "prof", nil, algebraic.None[inventory.SyncSource]()),
		mustInternalIdent(t, idDefID, uDef, agAuth, "def", nil, algebraic.None[inventory.SyncSource]()),
		mustInternalIdent(t, idTakenID, uOps, agAuth, "taken", nil, algebraic.None[inventory.SyncSource]()),
	}
	profID, _ := inventory.ParseProfileID("prof-a")
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{ID: profID, IdentityRef: algebraic.Some(idProfID)})
	nAlias, _ := inventory.ParseAlias("web-alias")
	nodes := []inventory.Node{
		mustInternalNode(t, "n-agent", h1ID, algebraic.Some(idAgID), nil, nil),
		mustInternalNode(t, "n-pw", h1ID, algebraic.Some(idPWID), []inventory.ProfileID{profID}, []inventory.Alias{nAlias}),
		mustInternalNode(t, "n-shared-1", h1ID, algebraic.Some(idShID), nil, nil),
		mustInternalNode(t, "n-shared-2", h2ID, algebraic.Some(idShID), nil, nil),
		mustInternalNode(t, "n-inherit", h2ID, algebraic.None[inventory.IdentityID](), []inventory.ProfileID{profID}, nil),
		mustInternalNode(t, "node-taken", h2ID, algebraic.Some(idShID), nil, nil),
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h1, h2}, Identities: idents, Profiles: []inventory.Profile{prof},
		DefaultIdentity: algebraic.Some(idDefID), Nodes: nodes, KnownStores: []string{"offline"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

func mustInternalIdent(
	t *testing.T,
	id inventory.IdentityID,
	user option.Username,
	auth inventory.AuthMethod,
	desc string,
	tags []inventory.Tag,
	ss algebraic.Option[inventory.SyncSource],
) inventory.Identity {
	t.Helper()
	it, err := inventory.NewIdentity(inventory.IdentitySpec{ID: id, User: user, Auth: auth, Description: desc, Tags: tags, SyncSource: ss})
	if err != nil {
		t.Fatalf("NewIdentity(%s): %v", id, err)
	}
	return it
}

func mustInternalNode(t *testing.T, rawID string, hid inventory.HostID, ident algebraic.Option[inventory.IdentityID], profs []inventory.ProfileID, aliases []inventory.Alias) inventory.Node {
	t.Helper()
	nid, _ := inventory.ParseNodeID(rawID)
	n, err := inventory.NewNode(inventory.NodeSpec{ID: nid, HostRef: hid, IdentityRef: ident, Profiles: profs, Aliases: aliases, Origin: inventory.NewOriginManaged()})
	if err != nil {
		t.Fatalf("NewNode(%s): %v", rawID, err)
	}
	return n
}

func lookupInternalIdent(t *testing.T, g inventory.Graph, raw string) inventory.Identity {
	t.Helper()
	for _, it := range g.Identities() {
		if it.ID().String() == raw {
			return it
		}
	}
	t.Fatalf("identity %s missing", raw)
	return algebraic.Zero[inventory.Identity]()
}

func TestSlice4Internal_InPlaceUpgradeReplaceAndMetadata(t *testing.T) {
	defer goleak.VerifyNone(t)
	g := buildSlice4InternalGraph(t)
	newRef, _ := secret.ParseRef("offline/new-pw")
	idAg, _ := inventory.ParseIdentityID("id-agent")
	idPr, _ := inventory.ParseIdentityID("id-prompt")
	idPW, _ := inventory.ParseIdentityID("id-pw")
	idNew, _ := inventory.ParseIdentityID("brand-new")

	// 1. Secretless agent & password_prompt upgrade in place without --replace preserving metadata.
	for _, id := range []inventory.IdentityID{idAg, idPr} {
		next, err := upsertPasswordIdentityPatchInGraph(g, id, algebraic.None[option.Username](), newRef, enrollPasswordFlags{})
		if err != nil {
			t.Fatalf("in-place upgrade %s failed: %v", id, err)
		}
		got := lookupInternalIdent(t, next, id.String())
		if got.User().String() != "ops" || len(got.Tags()) != 1 || got.Auth().Kind() != inventory.AuthMethodKindPassword {
			t.Fatalf("in-place upgrade %s lost metadata: %+v", id, got)
		}
		if id.Equal(idAg) && (got.Description() != "agent desc" || got.SyncSource().IsNone()) {
			t.Fatalf("in-place upgrade id-agent lost desc/syncSource: %+v", got)
		}
	}

	// 2. Secret-bearing requires --replace; with --replace preserves unspecified metadata.
	if _, err := upsertPasswordIdentityPatchInGraph(g, idPW, algebraic.None[option.Username](), newRef, enrollPasswordFlags{}); !errors.Is(err, engine.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists for secret-bearing without --replace, got %v", err)
	}
	nextRep, err := upsertPasswordIdentityPatchInGraph(g, idPW, algebraic.None[option.Username](), newRef, enrollPasswordFlags{replace: true})
	if err != nil {
		t.Fatalf("replace failed: %v", err)
	}
	gotRep := lookupInternalIdent(t, nextRep, "id-pw")
	if gotRep.User().String() != "ops" || gotRep.Description() != "pw desc" || len(gotRep.Tags()) != 1 || gotRep.SyncSource().IsNone() {
		t.Fatalf("replace lost metadata: %+v", gotRep)
	}

	// 3. Explicit --desc "" and --tag "" clear metadata.
	nextClr, err := upsertPasswordIdentityPatchInGraph(g, idPW, algebraic.None[option.Username](), newRef, enrollPasswordFlags{
		replace: true, explicitDesc: true, desc: "", explicitTags: true, tags: nil,
	})
	if err != nil {
		t.Fatalf("explicit clear failed: %v", err)
	}
	gotClr := lookupInternalIdent(t, nextClr, "id-pw")
	if gotClr.Description() != "" || len(gotClr.Tags()) != 0 {
		t.Fatalf("explicit clear failed: desc=%q tags=%v", gotClr.Description(), gotClr.Tags())
	}

	// 4. New identity without --user fails with ErrUsage.
	if _, err := upsertPasswordIdentityPatchInGraph(g, idNew, algebraic.None[option.Username](), newRef, enrollPasswordFlags{}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("expected ErrUsage for new identity without --user, got %v", err)
	}
}

func TestSlice4Internal_NodePasswordEnrollExclusiveAndFork(t *testing.T) {
	defer goleak.VerifyNone(t)
	g := buildSlice4InternalGraph(t)
	newRef, _ := secret.ParseRef("offline/node-new")

	nAg, _ := inventory.ParseNodeID("n-agent")
	nAlias, _ := inventory.ParseNodeID("web-alias")
	nSh1, _ := inventory.ParseNodeID("n-shared-1")
	nInh, _ := inventory.ParseNodeID("n-inherit")
	nTaken, _ := inventory.ParseNodeID("node-taken")
	nGhost, _ := inventory.ParseNodeID("ghost-node")

	// 1. Exclusive secretless upgrades in place without rebinding or --replace.
	g1, err := applyNodePasswordEnrollInGraph(g, nAg, algebraic.None[option.Username](), newRef, enrollPasswordFlags{})
	if err != nil {
		t.Fatalf("node n-agent upgrade failed: %v", err)
	}
	if got := lookupInternalIdent(t, g1, "id-agent"); got.Auth().Kind() != inventory.AuthMethodKindPassword {
		t.Fatalf("expected id-agent upgraded to password")
	}

	// 2. Exclusive secret-bearing by alias rejects without --replace, upgrades with --replace.
	if _, err := applyNodePasswordEnrollInGraph(g, nAlias, algebraic.None[option.Username](), newRef, enrollPasswordFlags{}); !errors.Is(err, engine.ErrAlreadyExists) {
		t.Fatalf("exclusive secret-bearing node without --replace expected ErrAlreadyExists, got %v", err)
	}
	if _, err := applyNodePasswordEnrollInGraph(g, nAlias, algebraic.None[option.Username](), newRef, enrollPasswordFlags{replace: true}); err != nil {
		t.Fatalf("exclusive secret-bearing node --replace failed: %v", err)
	}

	// 3. Shared identity forks id-<node> and rebinds node while leaving shared identity untouched.
	gSh, err := applyNodePasswordEnrollInGraph(g, nSh1, algebraic.None[option.Username](), newRef, enrollPasswordFlags{replace: true})
	if err != nil {
		t.Fatalf("shared node fork failed: %v", err)
	}
	forked := lookupInternalIdent(t, gSh, "id-n-shared-1")
	if forked.User().String() != "ops" || forked.Auth().Kind() != inventory.AuthMethodKindPassword {
		t.Fatalf("forked identity mismatch: %+v", forked)
	}
	if origSh := lookupInternalIdent(t, gSh, "id-shared"); origSh.ID().String() != "id-shared" {
		t.Fatalf("shared identity unexpectedly modified")
	}

	// 4. Inherited profile identity forks id-<node> with effective user.
	gInh, err := applyNodePasswordEnrollInGraph(g, nInh, algebraic.None[option.Username](), newRef, enrollPasswordFlags{})
	if err != nil {
		t.Fatalf("inherited node fork failed: %v", err)
	}
	if got := lookupInternalIdent(t, gInh, "id-n-inherit"); got.User().String() != "defuser" {
		t.Fatalf("inherited fork user=%s, want defuser", got.User())
	}

	// 5. Derived ID conflict and missing node.
	if _, err := applyNodePasswordEnrollInGraph(g, nTaken, algebraic.None[option.Username](), newRef, enrollPasswordFlags{}); !errors.Is(err, engine.ErrAlreadyExists) {
		t.Fatalf("derived ID conflict expected ErrAlreadyExists, got %v", err)
	}
	if _, err := applyNodePasswordEnrollInGraph(g, nGhost, algebraic.None[option.Username](), newRef, enrollPasswordFlags{}); !errors.Is(err, engine.ErrNotFound) {
		t.Fatalf("missing node expected ErrNotFound, got %v", err)
	}

	// 6. mutateGraphForIdentityPassword preserves metadata, rejects duplicate add, and rejects missing update even with --user.
	dupFlags := assetprof.IdentityUpsertFlags{IDRaw: "id-agent", UserRaw: "ops"}
	if _, err := mutateGraphForIdentityPassword(g, dupFlags, mustParseIdentID(t, "id-agent"), newRef, false); !errors.Is(err, engine.ErrAlreadyExists) {
		t.Fatalf("identity add duplicate expected ErrAlreadyExists, got %v", err)
	}
	missFlags := assetprof.IdentityUpsertFlags{IDRaw: "ghost-id", UserRaw: "ops", ExplicitUser: true}
	if _, err := mutateGraphForIdentityPassword(g, missFlags, mustParseIdentID(t, "ghost-id"), newRef, true); !errors.Is(err, engine.ErrNotFound) {
		t.Fatalf("identity update missing with --user expected ErrNotFound, got %v", err)
	}
	gIdUpd, err := mutateGraphForIdentityPassword(g, assetprof.IdentityUpsertFlags{IDRaw: "id-pw"}, mustParseIdentID(t, "id-pw"), newRef, true)
	if err != nil {
		t.Fatalf("mutateGraphForIdentityPassword(update) failed: %v", err)
	}
	if got := lookupInternalIdent(t, gIdUpd, "id-pw"); got.Description() != "pw desc" || got.SyncSource().IsNone() {
		t.Fatalf("mutateGraphForIdentityPassword lost metadata: %+v", got)
	}
}

func mustParseIdentID(t *testing.T, raw string) inventory.IdentityID {
	t.Helper()
	id, err := inventory.ParseIdentityID(raw)
	if err != nil {
		t.Fatalf("ParseIdentityID(%s): %v", raw, err)
	}
	return id
}
