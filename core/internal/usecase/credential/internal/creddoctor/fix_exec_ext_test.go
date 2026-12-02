package creddoctor_test

import (
	"context"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/creddoctor"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubKeySigner struct {
	byKey map[string]inventory.KeyFingerprint
}

func (s *stubKeySigner) ListPublicKeys(context.Context, inventory.AuthMethod) ([]ports.PublicKeyInfo, error) {
	return nil, ports.ErrUnsupported
}
func (s *stubKeySigner) Sign(context.Context, inventory.KeyFingerprint, string, []byte) (out ports.Signature, err error) {
	return out, ports.ErrUnsupported
}
func (s *stubKeySigner) InspectPrivateKeyFingerprint(_ context.Context, kp inventory.KeyPathSpec, _ algebraic.Option[secret.Ref]) (out inventory.KeyFingerprint, err error) {
	if fp, ok := s.byKey[kp.String()]; ok {
		return fp, nil
	}
	return out, ports.ErrNotFound
}

func mustSyncSource(t *testing.T, extID string) inventory.SyncSource {
	t.Helper()
	ss, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format:     "openssh",
		SourceKey:  "/home/ops/.ssh/config",
		ExternalID: extID,
		OriginFile: "/home/ops/.ssh/config.d/keys.conf",
	})
	if err != nil {
		t.Fatalf("NewSyncSource(%s): %v", extID, err)
	}
	return ss
}

func TestPlanKeyFingerprintBackfills_PreservesSyncSourceProfilesAndDefaultIdentity(t *testing.T) {
	ctx := context.Background()
	passRef1, _ := secret.NewRef("alpha", "kp-1")
	passRef2, _ := secret.NewRef("alpha", "kp-2")
	profPrivRef, _ := secret.NewRef("alpha", "prof-priv")
	kp1, _ := inventory.ParseKeyPathSpec("~/.ssh/id_drift")
	kp2, _ := inventory.ParseKeyPathSpec("~/.ssh/id_comp")
	cp1, _ := inventory.ParseCertPathSpec("~/.ssh/id_drift-cert.pub")
	staleFP := inventory.KeyFingerprintFromSHA256([32]byte{1, 1, 1})
	realFP1 := inventory.KeyFingerprintFromSHA256([32]byte{2, 2, 2})
	realFP2 := inventory.KeyFingerprintFromSHA256([32]byte{3, 3, 3})

	pb1, _ := inventory.NewKeyPassphraseBinding(passRef1, staleFP)
	auth1, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp1), algebraic.Some(pb1), []inventory.CertPathSpec{cp1})
	auth2Leaf, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp2), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	authAgent, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	compNE, _ := algebraic.NonEmptyFromSlice([]inventory.AuthMethod{auth2Leaf, authAgent})
	auth2, _ := inventory.NewAuthComposite(compNE)

	user, _ := option.ParseUsername("ops")
	tagKeep, _ := inventory.ParseTag("team-sec")
	id1, _ := inventory.ParseIdentityID("id-drift")
	id2, _ := inventory.ParseIdentityID("id-comp")
	id3, _ := inventory.ParseIdentityID("id-untouched")
	ss1, ss2, ss3 := mustSyncSource(t, "id-drift"), mustSyncSource(t, "id-comp"), mustSyncSource(t, "id-untouched")
	ident1, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id1, User: user, Auth: auth1, Description: "drift", Tags: []inventory.Tag{tagKeep}, SyncSource: algebraic.Some(ss1)})
	ident2, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id2, User: user, Auth: auth2, Description: "comp", Tags: []inventory.Tag{tagKeep}, SyncSource: algebraic.Some(ss2)})
	ident3, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id3, User: user, Auth: authAgent, Description: "keep", SyncSource: algebraic.Some(ss3)})

	ep, _ := netaddr.ParseEndpoint("198.51.100.55:22")
	hid, _ := inventory.ParseHostID("h-bf")
	hostSS := mustSyncSource(t, "host-bf")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, SyncSource: algebraic.Some(hostSS)})

	pid, _ := inventory.ParseProfileID("prof-bf")
	priv, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: pid, IdentityRef: algebraic.Some(id2), Privilege: algebraic.Some(priv),
		PrivilegePasswordRef: algebraic.Some(profPrivRef), Description: "bf profile",
	})
	nidProf, _ := inventory.ParseNodeID("n-via-prof")
	nidDef, _ := inventory.ParseNodeID("n-via-def")
	nodeProfSS := mustSyncSource(t, "node-prof")
	nProf, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidProf, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](),
		Profiles: []inventory.ProfileID{pid}, Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(nodeProfSS),
	})
	nDef, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidDef, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](),
		Origin: inventory.NewOriginManaged(),
	})

	g0, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{host},
		Identities:      []inventory.Identity{ident1, ident2, ident3},
		Profiles:        []inventory.Profile{prof},
		DefaultIdentity: algebraic.Some(id1),
		Nodes:           []inventory.Node{nProf, nDef},
		KnownStores:     []string{"alpha"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	signer := &stubKeySigner{byKey: map[string]inventory.KeyFingerprint{kp1.String(): realFP1, kp2.String(): realFP2}}
	var rep creddoctor.DoctorFixReport
	nextIdents, updatedIDs := creddoctor.PlanKeyFingerprintBackfills(ctx, g0, signer, map[inventory.IdentityID]secret.Ref{id2: passRef2}, &rep)
	if len(updatedIDs) != 2 || !slices.Contains(updatedIDs, id1) || !slices.Contains(updatedIDs, id2) {
		t.Fatalf("PlanKeyFingerprintBackfills updatedIDs 失配: %v", updatedIDs)
	}

	rebuilt, err := credutil.RebuildGraphWithIdentities(g0, nextIdents, []string{"alpha"})
	if err != nil {
		t.Fatalf("RebuildGraphWithIdentities: %v", err)
	}

	assertIdentitySyncSourcesAndFP(t, rebuilt.Identities(), id1, id2, id3, ss1, ss2, ss3, realFP1, realFP2)
	if !slices.EqualFunc(rebuilt.Profiles(), g0.Profiles(), inventory.Profile.Equal) {
		t.Fatalf("重建图擦除了 Profiles: got=%+v want=%+v", rebuilt.Profiles(), g0.Profiles())
	}
	if !algebraic.EqualOption(rebuilt.DefaultIdentity(), g0.DefaultIdentity()) {
		t.Fatalf("重建图擦除了 DefaultIdentity: got=%v want=%v", rebuilt.DefaultIdentity(), g0.DefaultIdentity())
	}
	if !slices.EqualFunc(rebuilt.Hosts(), g0.Hosts(), inventory.Host.Equal) {
		t.Fatalf("重建图擦除了 Host(含 SyncSource): got=%+v want=%+v", rebuilt.Hosts(), g0.Hosts())
	}
	if !slices.EqualFunc(rebuilt.Nodes(), g0.Nodes(), inventory.Node.Equal) {
		t.Fatalf("重建图擦除了 Node(含 Profiles/IdentityRef/SyncSource): got=%+v want=%+v", rebuilt.Nodes(), g0.Nodes())
	}
}

func assertIdentitySyncSourcesAndFP(
	t *testing.T,
	idents []inventory.Identity,
	id1, id2, id3 inventory.IdentityID,
	ss1, ss2, ss3 inventory.SyncSource,
	wantFP1, wantFP2 inventory.KeyFingerprint,
) {
	t.Helper()
	wantSS := map[inventory.IdentityID]inventory.SyncSource{id1: ss1, id2: ss2, id3: ss3}
	for _, ident := range idents {
		gotSS, ok := ident.SyncSource().Get()
		if !ok || !gotSS.Equal(wantSS[ident.ID()]) {
			t.Fatalf("身份 %s 丢失或篡改 SyncSource: ok=%v got=%+v", ident.ID(), ok, gotSS)
		}
		switch ident.ID() {
		case id1:
			pk := ident.Auth().(*inventory.AuthPrivateKey)
			pb, has := pk.Passphrase().Get()
			if !has || !pb.KeyFingerprint().Equal(wantFP1) || len(pk.CertPaths()) != 1 {
				t.Fatalf("id1 指纹或 CertPaths 失配: has=%v pb=%+v certs=%v", has, pb, pk.CertPaths())
			}
		case id2:
			comp := ident.Auth().(*inventory.AuthComposite)
			pk := comp.Methods()[0].(*inventory.AuthPrivateKey)
			pb, has := pk.Passphrase().Get()
			if !has || !pb.KeyFingerprint().Equal(wantFP2) {
				t.Fatalf("id2 复合认证指纹失配: has=%v pb=%+v", has, pb)
			}
		}
	}
}
