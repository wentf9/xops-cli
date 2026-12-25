package inventory

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

func TestImportSyncPrune_RollbackRescuesPrunedBastionParentHostAndIdent(t *testing.T) {
	ep1, _ := netaddr.ParseEndpoint("10.80.0.1:22")
	ep2, _ := netaddr.ParseEndpoint("10.80.0.2:22")
	ep3, _ := netaddr.ParseEndpoint("10.80.0.3:22")
	u1, _ := option.ParseUsername("ops")
	u2, _ := option.ParseUsername("deploy")
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())

	t.Run("node_alias_rollback_rescues_bastion_and_adhoc_parent", func(t *testing.T) {
		assertNodeAliasRollbackRescuesBastionAndParent(t, ep1, u1, ag)
	})
	t.Run("host_alias_rollback_rescues_old_host_ident_and_bastion", func(t *testing.T) {
		assertHostAliasRollbackRescuesOldAssets(t, ep1, ep2, ep3, u1, u2, ag)
	})
	t.Run("cascade_convergence_rescued_bastion_blocks_new_node_reusing_its_alias", func(t *testing.T) {
		assertCascadeConvergenceRescuedBastionBlocksReuse(t, ep1, u1, ag)
	})
}

func assertNodeAliasRollbackRescuesBastionAndParent(t *testing.T, ep1 netaddr.Endpoint, u1 option.Username, ag AuthMethod) {
	t.Helper()
	scopeKey := "/srv/rb-node.csv"
	scope := mustScopeOpt(t, "csv", scopeKey)
	alDup1, _ := ParseAlias("dup-al-1")
	alDup2, _ := ParseAlias("dup-al-2")
	h1, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h1"), Endpoint: ep1, SyncSource: mustSyncSrc(t, "csv", scopeKey, "h1", "")})
	i1, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "i1"), User: u1, Auth: ag, SyncSource: mustSyncSrc(t, "csv", scopeKey, "i1", "")})
	bastion, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "bastion"), HostRef: h1.ID(), IdentityRef: algebraic.Some(i1.ID()),
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "bastion", ""),
	})
	parent, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "parent"), HostRef: h1.ID(), IdentityRef: algebraic.Some(i1.ID()),
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "parent", ""),
	})
	pjBastion, _ := option.ParseProxyJump("bastion")
	app, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "app"), HostRef: h1.ID(), IdentityRef: algebraic.Some(i1.ID()),
		Proxy: pjBastion, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "app", ""),
	})
	adHocParent, _ := NewOriginAdHoc(algebraic.Some(parent.ID()))
	child, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "child"), HostRef: h1.ID(), IdentityRef: algebraic.Some(i1.ID()),
		Origin: adHocParent, SyncSource: mustSyncSrc(t, "csv", scopeKey, "child", ""),
	})
	anchor, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "manual-anchor"), HostRef: h1.ID(), IdentityRef: algebraic.Some(i1.ID()),
		Aliases: []Alias{alDup1, alDup2}, Origin: NewOriginManaged(),
	})
	existing, err := NewGraph(GraphSpec{
		Hosts: []Host{h1}, Identities: []Identity{i1}, Nodes: []Node{bastion, parent, app, child, anchor},
	})
	if err != nil {
		t.Fatalf("NewGraph(existing): %v", err)
	}

	appNext, _ := NewNode(NodeSpec{
		ID: app.ID(), HostRef: h1.ID(), IdentityRef: algebraic.Some(i1.ID()),
		Aliases: []Alias{alDup1}, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "app", ""),
	})
	adHocNoParent, _ := NewOriginAdHoc(algebraic.None[NodeID]())
	childNext, _ := NewNode(NodeSpec{
		ID: child.ID(), HostRef: h1.ID(), IdentityRef: algebraic.Some(i1.ID()),
		Aliases: []Alias{alDup2}, Origin: adHocNoParent, SyncSource: mustSyncSrc(t, "csv", scopeKey, "child", ""),
	})
	bundle, err := NewImportBundle(ImportBundleSpec{
		SourceFormat: "csv", Hosts: []Host{h1}, Identities: []Identity{i1}, Nodes: []Node{appNext, childNext},
	})
	if err != nil {
		t.Fatalf("NewImportBundle: %v", err)
	}

	res, err := ComputeImportPlan(existing, bundle, ImportPlanOptions{SyncMode: ImportSyncPrune, SyncScope: scope})
	if err != nil {
		t.Fatalf("ComputeImportPlan: %v", err)
	}
	if res.Report.PruneCount != 0 {
		t.Fatalf("rolled-back app/child must rescue bastion & parent from pruning, got PruneCount=%d entries=%+v", res.Report.PruneCount, res.Report.Entries)
	}
	if hasImportConflict(res.Report, "graph", "proxy_dag", "") || hasImportConflict(res.Report, "graph", "adhoc_parent", "") || hasImportConflict(res.Report, "graph", "asset_refs", "") {
		t.Fatalf("converged plan must have zero graph integrity conflicts: entries=%+v", res.Report.Entries)
	}
	if _, err := NewGraph(GraphSpec{Hosts: res.Hosts, Identities: res.Identities, Nodes: res.Nodes}); err != nil {
		t.Fatalf("resulting graph after rollback must be valid, got err=%v", err)
	}
}

func assertHostAliasRollbackRescuesOldAssets(t *testing.T, ep1, ep2, ep3 netaddr.Endpoint, u1, u2 option.Username, ag AuthMethod) {
	t.Helper()
	scopeKey := "/srv/rb-host.csv"
	scope := mustScopeOpt(t, "csv", scopeKey)
	alTaken, _ := ParseAlias("taken-host")
	hOld, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-old"), Endpoint: ep1, SyncSource: mustSyncSrc(t, "csv", scopeKey, "h-old", "")})
	hAnchor, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-anchor"), Endpoint: ep2, Aliases: []Alias{alTaken}})
	iOld, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "i-old"), User: u1, Auth: ag, SyncSource: mustSyncSrc(t, "csv", scopeKey, "i-old", "")})
	iKeep, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "i-keep"), User: u2, Auth: ag})
	bastion, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "bastion"), HostRef: hOld.ID(), IdentityRef: algebraic.Some(iOld.ID()),
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "bastion", ""),
	})
	pjBastion, _ := option.ParseProxyJump("bastion")
	app, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "app"), HostRef: hOld.ID(), IdentityRef: algebraic.Some(iOld.ID()),
		Proxy: pjBastion, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "app", ""),
	})
	anchorNode, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "anchor-node"), HostRef: hAnchor.ID(), IdentityRef: algebraic.Some(iKeep.ID()),
		Origin: NewOriginManaged(),
	})
	existing, err := NewGraph(GraphSpec{
		Hosts: []Host{hOld, hAnchor}, Identities: []Identity{iOld, iKeep}, Nodes: []Node{bastion, app, anchorNode},
	})
	if err != nil {
		t.Fatalf("NewGraph(existing): %v", err)
	}

	hNew, _ := NewHost(HostSpec{
		ID: mustHostIDTest(t, "h-new"), Endpoint: ep3, Aliases: []Alias{alTaken},
		SyncSource: mustSyncSrc(t, "csv", scopeKey, "h-new", ""),
	})
	appNext, _ := NewNode(NodeSpec{
		ID: app.ID(), HostRef: hNew.ID(), IdentityRef: algebraic.Some(iKeep.ID()),
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "app", ""),
	})
	bundle, _ := NewImportBundle(ImportBundleSpec{
		SourceFormat: "csv", Hosts: []Host{hNew}, Nodes: []Node{appNext},
	})

	res, err := ComputeImportPlan(existing, bundle, ImportPlanOptions{SyncMode: ImportSyncPrune, SyncScope: scope})
	if err != nil {
		t.Fatalf("ComputeImportPlan: %v", err)
	}
	if res.Report.PruneCount != 0 {
		t.Fatalf("host rollback cascading to app must rescue bastion, h-old, and i-old; got PruneCount=%d entries=%+v", res.Report.PruneCount, res.Report.Entries)
	}
	if hasImportConflict(res.Report, "graph", "proxy_dag", "") || hasImportConflict(res.Report, "graph", "asset_refs", "") {
		t.Fatalf("converged plan must have zero graph integrity conflicts: entries=%+v", res.Report.Entries)
	}
	if _, err := NewGraph(GraphSpec{Hosts: res.Hosts, Identities: res.Identities, Nodes: res.Nodes}); err != nil {
		t.Fatalf("resulting graph after host rollback must be valid, got err=%v", err)
	}
}

func assertCascadeConvergenceRescuedBastionBlocksReuse(t *testing.T, ep1 netaddr.Endpoint, u1 option.Username, ag AuthMethod) {
	t.Helper()
	scopeKey := "/srv/rb-cascade.csv"
	scope := mustScopeOpt(t, "csv", scopeKey)
	alGW, _ := ParseAlias("gw-al")
	alDup, _ := ParseAlias("dup-al")
	h1, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h1"), Endpoint: ep1, SyncSource: mustSyncSrc(t, "csv", scopeKey, "h1", "")})
	i1, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "i1"), User: u1, Auth: ag, SyncSource: mustSyncSrc(t, "csv", scopeKey, "i1", "")})
	bastion, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "bastion"), HostRef: h1.ID(), IdentityRef: algebraic.Some(i1.ID()),
		Aliases: []Alias{alGW}, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "bastion", ""),
	})
	pjBastion, _ := option.ParseProxyJump("bastion")
	app, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "app"), HostRef: h1.ID(), IdentityRef: algebraic.Some(i1.ID()),
		Proxy: pjBastion, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "app", ""),
	})
	anchor, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "anchor"), HostRef: h1.ID(), IdentityRef: algebraic.Some(i1.ID()),
		Aliases: []Alias{alDup}, Origin: NewOriginManaged(),
	})
	existing, _ := NewGraph(GraphSpec{
		Hosts: []Host{h1}, Identities: []Identity{i1}, Nodes: []Node{bastion, app, anchor},
	})

	gwNew, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "gw-new"), HostRef: h1.ID(), IdentityRef: algebraic.Some(i1.ID()),
		Aliases: []Alias{alGW}, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "gw-new", ""),
	})
	appNext, _ := NewNode(NodeSpec{
		ID: app.ID(), HostRef: h1.ID(), IdentityRef: algebraic.Some(i1.ID()),
		Aliases: []Alias{alDup}, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "app", ""),
	})
	bundle, _ := NewImportBundle(ImportBundleSpec{
		SourceFormat: "csv", Hosts: []Host{h1}, Identities: []Identity{i1}, Nodes: []Node{gwNew, appNext},
	})

	res, err := ComputeImportPlan(existing, bundle, ImportPlanOptions{SyncMode: ImportSyncPrune, SyncScope: scope})
	if err != nil {
		t.Fatalf("ComputeImportPlan: %v", err)
	}
	if !hasImportConflict(res.Report, "node", "gw-new", "alias_collision:bastion") {
		t.Fatalf("rescued bastion must roll back gw-new reusing gw-al; entries=%+v", res.Report.Entries)
	}
	if _, err := NewGraph(GraphSpec{Hosts: res.Hosts, Identities: res.Identities, Nodes: res.Nodes}); err != nil {
		t.Fatalf("converged graph must be valid, got err=%v", err)
	}
}

func TestImportSync_AffectedNodeIDsIncludesTransitiveProxyJumpClosure(t *testing.T) {
	scopeKey := "/srv/jump-aff.csv"
	scope := mustScopeOpt(t, "csv", scopeKey)
	ep1, _ := netaddr.ParseEndpoint("10.81.0.1:22")
	ep1New, _ := netaddr.ParseEndpoint("10.81.0.1:2222")
	ep2, _ := netaddr.ParseEndpoint("10.81.0.2:22")
	u1, _ := option.ParseUsername("ops")
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())

	hGW, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-gw"), Endpoint: ep1, SyncSource: mustSyncSrc(t, "csv", scopeKey, "h-gw", "")})
	hApp, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-app"), Endpoint: ep2})
	id1, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-1"), User: u1, Auth: ag})

	alGW, _ := ParseAlias("gw-al")
	devGW, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "dev-gw"), HostRef: hGW.ID(), IdentityRef: algebraic.Some(id1.ID()),
		Aliases: []Alias{alGW}, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "dev-gw", ""),
	})
	pjAlias, _ := option.ParseProxyJump("gw-al")
	midGW, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "mid-gw"), HostRef: hApp.ID(), IdentityRef: algebraic.Some(id1.ID()),
		Proxy: pjAlias, Origin: NewOriginManaged(),
	})
	pjDirect, _ := option.ParseProxyJump("dev-gw")
	prodDirect, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "prod-direct"), HostRef: hApp.ID(), IdentityRef: algebraic.Some(id1.ID()),
		Proxy: pjDirect, Origin: NewOriginManaged(),
	})
	pjMid, _ := option.ParseProxyJump("mid-gw")
	prodChain, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "prod-chain"), HostRef: hApp.ID(), IdentityRef: algebraic.Some(id1.ID()),
		Proxy: pjMid, Origin: NewOriginManaged(),
	})
	pGWID, _ := ParseProfileID("p-gw")
	pGW, _ := NewProfile(ProfileSpec{ID: pGWID, Proxy: pjDirect})
	prodProf, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "prod-prof"), HostRef: hApp.ID(), IdentityRef: algebraic.Some(id1.ID()),
		Profiles: []ProfileID{pGWID}, Origin: NewOriginManaged(),
	})
	unrelated, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "unrelated"), HostRef: hApp.ID(), IdentityRef: algebraic.Some(id1.ID()),
		Origin: NewOriginManaged(),
	})
	existing, err := NewGraph(GraphSpec{
		Hosts: []Host{hGW, hApp}, Identities: []Identity{id1}, Profiles: []Profile{pGW},
		Nodes: []Node{devGW, midGW, prodDirect, prodChain, prodProf, unrelated},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	hGWNext, _ := NewHost(HostSpec{ID: hGW.ID(), Endpoint: ep1New, SyncSource: mustSyncSrc(t, "csv", scopeKey, "h-gw", "")})
	bundle, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "csv", Hosts: []Host{hGWNext}})
	res, err := ComputeImportPlan(existing, bundle, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: scope})
	if err != nil {
		t.Fatalf("ComputeImportPlan: %v", err)
	}
	got := make([]string, len(res.AffectedNodeIDs))
	for i, id := range res.AffectedNodeIDs {
		got[i] = id.String()
	}
	want := []string{"dev-gw", "mid-gw", "prod-chain", "prod-direct", "prod-prof"}
	if !slices.Equal(got, want) {
		t.Fatalf("AffectedNodeIDs = %v, want %v", got, want)
	}
}

func TestBoundedDerivedID_LongPrefixUTF8SafeAndCollisionTermination(t *testing.T) {
	p128 := strings.Repeat("a", 128)
	out1 := FormatBoundedDerivedID(p128, "body-1")
	out2 := FormatBoundedDerivedID(p128, "body-2")
	if len(out1) > maxIDLen || len(out2) > maxIDLen {
		t.Fatalf("len exceeded maxIDLen(%d): len1=%d len2=%d", maxIDLen, len(out1), len(out2))
	}
	if out1 == out2 {
		t.Fatalf("len(prefix)==128 must not ignore body: both produced %q", out1)
	}
	if !utf8.ValidString(out1) || !utf8.ValidString(out2) {
		t.Fatalf("outputs must be valid UTF-8: %q / %q", out1, out2)
	}

	// Multibyte UTF-8 straddling byte 111 and byte 128 must never slice mid-rune.
	for _, pfx := range []string{
		strings.Repeat("a", 126) + "中",
		strings.Repeat("a", 110) + "中",
		strings.Repeat("中", 50),
	} {
		got := FormatBoundedDerivedID(pfx, "suffix")
		if len(got) > maxIDLen {
			t.Fatalf("len(%q)=%d > %d", got, len(got), maxIDLen)
		}
		if !utf8.ValidString(got) {
			t.Fatalf("corrupted UTF-8 output for prefix len=%d: %x", len(pfx), []byte(got))
		}
	}

	// len(prefix)==111 (exact keep==0 boundary), 112, 127, 128, 140, and all-separator prefixes.
	for _, pfx := range []string{
		strings.Repeat("a", 111),
		strings.Repeat("a", 112),
		strings.Repeat("a", 127),
		p128,
		strings.Repeat("a", 140),
		strings.Repeat("-", 128),
	} {
		seen := make(map[string]bool)
		alloc := AllocateBoundedDerivedID(pfx, "base", func(cand string) bool {
			if len(cand) > maxIDLen || !utf8.ValidString(cand) {
				t.Fatalf("invalid candidate len=%d validUTF8=%v", len(cand), utf8.ValidString(cand))
			}
			if seen[cand] {
				t.Fatalf("AllocateBoundedDerivedID repeated candidate %q for len(prefix)=%d", cand, len(pfx))
			}
			seen[cand] = true
			return len(seen) <= 25
		})
		if len(alloc) > maxIDLen || !utf8.ValidString(alloc) {
			t.Fatalf("allocated ID invalid: len=%d validUTF8=%v", len(alloc), utf8.ValidString(alloc))
		}
	}
}

func TestFinalizeImportReport_DefenseInDepthAssetRefsCheck(t *testing.T) {
	h1 := mustTestHost(t, "h-ref", "10.83.0.1:22")
	id1 := mustTestIdent(t, "id-ref", "ops")
	p1ID, _ := ParseProfileID("p-ref")
	p1, _ := NewProfile(ProfileSpec{ID: p1ID, IdentityRef: algebraic.Some(id1.ID())})
	n1, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "n-ref"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: NewOriginManaged(),
	})
	g, err := NewGraph(GraphSpec{
		Hosts: []Host{h1}, Identities: []Identity{id1}, Profiles: []Profile{p1},
		DefaultIdentity: algebraic.Some(id1.ID()), Nodes: []Node{n1},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	bundle, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "csv"})
	var rep ImportReport
	// Deliberately omit h1 and id1 from final slices to verify defense-in-depth catches dangling HostRef/IdentityRef/Profile/DefaultIdentity.
	finalizeImportReport(g, bundle, ImportPlanOptions{SyncMode: ImportSyncPrune}, nil, nil, []Node{n1}, DefaultMaxJumpDepth, &rep)
	if !hasImportConflict(rep, "graph", "asset_refs", "n-ref:dangling_host_or_identity_ref") {
		t.Fatalf("expected node asset_refs conflict, got entries=%+v", rep.Entries)
	}
	if !hasImportConflict(rep, "graph", "asset_refs", "profile:p-ref:missing_identity:id-ref") {
		t.Fatalf("expected profile asset_refs conflict, got entries=%+v", rep.Entries)
	}
	if !hasImportConflict(rep, "graph", "asset_refs", "default_identity:missing_identity:id-ref") {
		t.Fatalf("expected default_identity asset_refs conflict, got entries=%+v", rep.Entries)
	}
}

func TestEffectiveNodeOptions_UnknownProfileFailsClosed(t *testing.T) {
	h1 := mustTestHost(t, "h-opt", "10.82.0.1:22")
	id1 := mustTestIdent(t, "id-opt", "ops")
	nValid, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "n-ok"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: NewOriginManaged(),
	})
	g, err := NewGraph(GraphSpec{Hosts: []Host{h1}, Identities: []Identity{id1}, Nodes: []Node{nValid}})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	missingPID, _ := ParseProfileID("p-missing")
	nBad, err := NewNode(NodeSpec{
		ID:          mustNodeIDTest(t, "n-bad"),
		HostRef:     h1.ID(),
		IdentityRef: algebraic.Some(id1.ID()),
		Profiles:    []ProfileID{missingPID},
		Options:     option.UnsetOptionLayer().WithForwardAgent(true),
		Origin:      NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	got := g.EffectiveNodeOptions(nBad)
	if !got.Equal(option.UnsetOptionLayer()) {
		t.Fatalf("EffectiveNodeOptions on unknown profile must fail closed to UnsetOptionLayer(), got=%+v", got)
	}
}
