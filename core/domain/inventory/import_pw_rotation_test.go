package inventory_test

import (
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

func TestComputeImportPlan_AllowPasswordRefRotation(t *testing.T) {
	oldRef, err := secret.NewRef("vault1", "old-item")
	if err != nil {
		t.Fatal(err)
	}
	newRef, err := secret.NewRef("vault1", "new-item")
	if err != nil {
		t.Fatal(err)
	}
	ep, _ := netaddr.ParseEndpoint("192.0.2.10:22")
	hid, _ := inventory.ParseHostID("host-w1")
	iid, _ := inventory.ParseIdentityID("ident-w1")
	nid, _ := inventory.ParseNodeID("w1")
	user, _ := option.ParseUsername("ops")
	ss, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "csv", SourceKey: "fleet.csv", ExternalID: "w1"})
	sc, _ := inventory.NewSyncScope("csv", "fleet.csv")

	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, SyncSource: algebraic.Some(ss)})
	authOld, _ := inventory.NewAuthPassword(oldRef)
	idOld, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: authOld, SyncSource: algebraic.Some(ss)})
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(ss),
	})
	baseGraph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{idOld}, Nodes: []inventory.Node{node},
		KnownStores: []string{"vault1"},
	})
	if err != nil {
		t.Fatal(err)
	}

	authNew, _ := inventory.NewAuthPassword(newRef)
	idNew, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: authNew, SyncSource: algebraic.Some(ss)})
	rotBundle, err := inventory.NewImportBundle(inventory.ImportBundleSpec{
		SourceFormat: "csv", Hosts: []inventory.Host{host}, Identities: []inventory.Identity{idNew}, Nodes: []inventory.Node{node},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Default sync MUST reject replacing AuthPassword secret ref.
	defRes, err := inventory.ComputeImportPlan(baseGraph, rotBundle, inventory.ImportPlanOptions{
		SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(sc),
	})
	if err != nil || !hasReportConflict(defRes.Report, "identity", "ident-w1", "entity_has_vault_secrets") {
		t.Fatalf("default sync must block password ref replacement: err=%v entries=%+v", err, defRes.Report.Entries)
	}

	// Opt-in AllowPasswordRefRotation allows AuthPassword(ref) -> AuthPassword(ref).
	rotRes, err := inventory.ComputeImportPlan(baseGraph, rotBundle, inventory.ImportPlanOptions{
		SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(sc), AllowPasswordRefRotation: true,
	})
	if err != nil || rotRes.Report.HasConflicts() || rotRes.Report.UpdateCount != 1 {
		t.Fatalf("AllowPasswordRefRotation must allow AuthPassword ref rotation: err=%v report=%+v", err, rotRes.Report)
	}

	// Downgrading AuthPassword -> AuthAgent MUST stay blocked even with AllowPasswordRefRotation.
	authAgent, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idAgent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: authAgent, SyncSource: algebraic.Some(ss)})
	downBundle, err := inventory.NewImportBundle(inventory.ImportBundleSpec{
		SourceFormat: "csv", Hosts: []inventory.Host{host}, Identities: []inventory.Identity{idAgent}, Nodes: []inventory.Node{node},
	})
	if err != nil {
		t.Fatal(err)
	}
	downRes, err := inventory.ComputeImportPlan(baseGraph, downBundle, inventory.ImportPlanOptions{
		SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(sc), AllowPasswordRefRotation: true,
	})
	if err != nil || !hasReportConflict(downRes.Report, "identity", "ident-w1", "entity_has_vault_secrets") {
		t.Fatalf("AllowPasswordRefRotation must still block downgrade to AuthAgent: err=%v entries=%+v", err, downRes.Report.Entries)
	}
}

func hasReportConflict(rep inventory.ImportReport, kind, id, reason string) bool {
	for _, e := range rep.Entries {
		if e.AssetKind == kind && e.AssetID == id && e.Action == inventory.ImportActionConflict && e.Reason == reason {
			return true
		}
	}
	return false
}
