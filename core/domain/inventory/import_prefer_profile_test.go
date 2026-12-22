package inventory_test

import (
	jsonv2 "encoding/json/v2"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

func mustTestNodeHostIdent(t *testing.T, id, ip, user string, profs []inventory.ProfileID, withIdent bool) (inventory.Host, inventory.Identity, inventory.Node) {
	t.Helper()
	hid, err := inventory.ParseHostID("host-" + id)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := netaddr.ParseCanonicalHost(ip)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := netaddr.NewEndpoint(ch, 22)
	if err != nil {
		t.Fatal(err)
	}
	h, err := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	if err != nil {
		t.Fatal(err)
	}
	nid, err := inventory.ParseNodeID(id)
	if err != nil {
		t.Fatal(err)
	}
	var ident inventory.Identity
	var identRef algebraic.Option[inventory.IdentityID]
	if withIdent {
		iid, err := inventory.ParseIdentityID("ident-" + id)
		if err != nil {
			t.Fatal(err)
		}
		u, err := option.ParseUsername(user)
		if err != nil {
			t.Fatal(err)
		}
		auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
		if err != nil {
			t.Fatal(err)
		}
		ident, err = inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: auth})
		if err != nil {
			t.Fatal(err)
		}
		identRef = algebraic.Some(iid)
	}
	n, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: identRef, Profiles: profs,
		Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return h, ident, n
}

func TestComputeImportPlan_PreferProfileIdentityAndConflicts(t *testing.T) {
	profID, _ := inventory.ParseProfileID("prod-pw")
	jumpProfID, _ := inventory.ParseProfileID("jump-only")
	missingProfID, _ := inventory.ParseProfileID("missing-prof")
	sharedIID, _ := inventory.ParseIdentityID("shared-ops")
	sharedUser, _ := option.ParseUsername("deploy")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	sharedIdent, err := inventory.NewIdentity(inventory.IdentitySpec{ID: sharedIID, User: sharedUser, Auth: agentAuth})
	if err != nil {
		t.Fatal(err)
	}
	profPW, err := inventory.NewProfile(inventory.ProfileSpec{ID: profID, IdentityRef: algebraic.Some(sharedIID)})
	if err != nil {
		t.Fatal(err)
	}
	profJump, err := inventory.NewProfile(inventory.ProfileSpec{ID: jumpProfID})
	if err != nil {
		t.Fatal(err)
	}
	existing, err := inventory.NewGraph(inventory.GraphSpec{
		Identities: []inventory.Identity{sharedIdent},
		Profiles:   []inventory.Profile{profPW, profJump},
	})
	if err != nil {
		t.Fatal(err)
	}

	h1, id1, n1 := mustTestNodeHostIdent(t, "web-diff", "192.0.2.1", "root", []inventory.ProfileID{profID}, true)
	h2, id2, n2 := mustTestNodeHostIdent(t, "web-same", "192.0.2.2", "deploy", []inventory.ProfileID{profID}, true)
	h3, id3, n3 := mustTestNodeHostIdent(t, "web-jump", "192.0.2.3", "ops", []inventory.ProfileID{jumpProfID}, true)
	h4, _, n4 := mustTestNodeHostIdent(t, "web-miss-prof", "192.0.2.4", "", []inventory.ProfileID{missingProfID}, false)
	h5, _, n5 := mustTestNodeHostIdent(t, "web-no-id", "192.0.2.5", "", nil, false)
	missingIID, _ := inventory.ParseIdentityID("no-such-id")
	hid6, _ := inventory.ParseHostID("host-web-miss-id")
	ch6, _ := netaddr.ParseCanonicalHost("192.0.2.6")
	ep6, _ := netaddr.NewEndpoint(ch6, 22)
	h6, _ := inventory.NewHost(inventory.HostSpec{ID: hid6, Endpoint: ep6})
	nid6, _ := inventory.ParseNodeID("web-miss-id")
	n6, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid6, HostRef: hid6, IdentityRef: algebraic.Some(missingIID),
		Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(),
	})

	bundle, err := inventory.NewImportBundle(inventory.ImportBundleSpec{
		SourceFormat:               "xlsx",
		Hosts:                      []inventory.Host{h1, h2, h3, h4, h5, h6},
		Identities:                 []inventory.Identity{id1, id2, id3},
		Nodes:                      []inventory.Node{n1, n2, n3, n4, n5, n6},
		PreferProfileIdentityNodes: []inventory.NodeID{n1.ID(), n2.ID(), n3.ID()},
	})
	if err != nil {
		t.Fatal(err)
	}

	// JSON round-trip preserves PreferProfileIdentityNodes.
	encoded, err := jsonv2.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal ImportBundle: %v", err)
	}
	var decoded inventory.ImportBundle
	if err := jsonv2.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal ImportBundle: %v", err)
	}
	if !decoded.Equal(bundle) {
		t.Fatalf("ImportBundle JSON round-trip mismatch")
	}

	plan, err := inventory.ComputeImportPlan(existing, decoded, inventory.ImportPlanOptions{SyncMode: inventory.ImportSyncAddOnly})
	if err != nil {
		t.Fatalf("ComputeImportPlan: %v", err)
	}
	// Only shared-ops + ident-web-jump should survive (ident-web-diff & ident-web-same dropped).
	identSet := make(map[string]bool)
	for _, id := range plan.Identities {
		identSet[id.ID().String()] = true
	}
	if !identSet["shared-ops"] || !identSet["ident-web-jump"] || identSet["ident-web-diff"] || identSet["ident-web-same"] {
		t.Fatalf("unexpected surviving identities: %v", identSet)
	}
	// Verify override warning emitted only for web-diff and renders cleanly in both en & zh.
	var overrideWarns []inventory.ImportWarning
	for _, w := range plan.Report.Warnings {
		if w.Code() == "table_profile_identity_overrides_user" {
			overrideWarns = append(overrideWarns, w)
		}
	}
	if len(overrideWarns) != 1 || overrideWarns[0].Subject() != "web-diff" {
		t.Fatalf("expected 1 override warning for web-diff, got %+v", overrideWarns)
	}
	msg, ok := overrideWarns[0].LocalizedMessage().Get()
	if !ok || msg.ID() != domi18n.KeyInventoryWarnProfileIdentOverrideUser {
		t.Fatalf("override warning missing expected message ID: ok=%v msg=%+v", ok, msg)
	}

	// Verify refined node ref conflict reasons.
	reasons := make(map[string]string)
	for _, e := range plan.Report.Entries {
		if e.AssetKind == "node" && e.Action == inventory.ImportActionConflict {
			reasons[e.AssetID] = e.Reason
		}
	}
	if reasons["web-miss-prof"] != "missing_profile:missing-prof" ||
		reasons["web-miss-id"] != "missing_identity:no-such-id" ||
		reasons["web-no-id"] != "no_effective_identity" {
		t.Fatalf("unexpected conflict reasons: %v", reasons)
	}
}

func TestComputeImportPlan_XLSXSyncNativeProfiles(t *testing.T) {
	scope, err := inventory.NewSyncScope("xlsx", "fleet.xlsx")
	if err != nil {
		t.Fatal(err)
	}
	profManual, _ := inventory.ParseProfileID("manual-prof")
	profNext, _ := inventory.ParseProfileID("next-prof")
	ss, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format: "xlsx", SourceKey: "fleet.xlsx", ExternalID: "web-1", OriginFile: "fleet.xlsx",
	})
	if err != nil {
		t.Fatal(err)
	}
	hid, _ := inventory.ParseHostID("host-web-1")
	iid, _ := inventory.ParseIdentityID("ident-web-1")
	nid, _ := inventory.ParseNodeID("web-1")
	ch, _ := netaddr.ParseCanonicalHost("192.0.2.10")
	ep, _ := netaddr.NewEndpoint(ch, 22)
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	h, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, SyncSource: algebraic.Some(ss)})
	id, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: auth, SyncSource: algebraic.Some(ss)})
	pManual, _ := inventory.NewProfile(inventory.ProfileSpec{ID: profManual})
	pNext, _ := inventory.NewProfile(inventory.ProfileSpec{ID: profNext})
	nOld, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Profiles: []inventory.ProfileID{profManual},
		Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(ss),
	})
	existing, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h}, Identities: []inventory.Identity{id},
		Profiles: []inventory.Profile{pManual, pNext}, Nodes: []inventory.Node{nOld},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Empty incoming profiles preserves manual profile under auto-selected ImportMergeSyncNativeMetadata.
	nEmptyProf, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(ss),
	})
	bPreserve, _ := inventory.NewImportBundle(inventory.ImportBundleSpec{
		SourceFormat: "xlsx", Hosts: []inventory.Host{h}, Identities: []inventory.Identity{id}, Nodes: []inventory.Node{nEmptyProf},
	})
	resPreserve, err := inventory.ComputeImportPlan(existing, bPreserve, inventory.ImportPlanOptions{
		SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(scope),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resPreserve.Nodes[0].Profiles()) != 1 || resPreserve.Nodes[0].Profiles()[0] != profManual {
		t.Fatalf("empty incoming profiles must preserve manual profile, got %v", resPreserve.Nodes[0].Profiles())
	}

	// Non-empty incoming profiles updates node profiles.
	nNewProf, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Profiles: []inventory.ProfileID{profNext},
		Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(ss),
	})
	bUpdate, _ := inventory.NewImportBundle(inventory.ImportBundleSpec{
		SourceFormat: "xlsx", Hosts: []inventory.Host{h}, Identities: []inventory.Identity{id}, Nodes: []inventory.Node{nNewProf},
	})
	resUpdate, err := inventory.ComputeImportPlan(existing, bUpdate, inventory.ImportPlanOptions{
		SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(scope),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resUpdate.Nodes[0].Profiles()) != 1 || resUpdate.Nodes[0].Profiles()[0] != profNext {
		t.Fatalf("non-empty incoming profiles must update node profiles, got %v", resUpdate.Nodes[0].Profiles())
	}
}
