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
)

func buildSampleGraph(t *testing.T) (inventory.Graph, inventory.IdentityID, inventory.NodeID) {
	t.Helper()
	hid, _ := inventory.ParseHostID("web-host")
	ep, _ := netaddr.ParseEndpoint("10.0.0.10:22")
	h, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	iid, _ := inventory.ParseIdentityID("deploy-id")
	user, _ := option.ParseUsername("deploy")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	id, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	nid, _ := inventory.ParseNodeID("web-1")
	privPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method:         inventory.PrivilegePolicySudo,
		NonInteractive: true,
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy 失败: %v", err)
	}
	n, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: inventory.NewOriginManaged(),
		Privilege: algebraic.Some(privPol),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h}, Identities: []inventory.Identity{id}, Nodes: []inventory.Node{n}, KnownStores: []string{"offline"},
	})
	if err != nil {
		t.Fatalf("NewGraph 失败: %v", err)
	}
	return g, iid, nid
}

func TestVaultSagaGraphMutators_UpsertAndBindPrivilege(t *testing.T) {
	defer goleak.VerifyNone(t)

	g, existingID, existingNode := buildSampleGraph(t)
	newID, _ := inventory.ParseIdentityID("ops-pw")
	user, _ := option.ParseUsername("ops")
	ref1, _ := secret.ParseRef("offline/pw1")
	ref2, _ := secret.ParseRef("offline/sudo1")

	// 1) 新增密码身份并保留既有 Host/Node/KnownStores。
	g1, err := upsertPasswordIdentityInGraph(g, newID, user, ref1, "login", nil, false)
	if err != nil || len(g1.Identities()) != 2 || len(g1.Hosts()) != 1 || len(g1.KnownStores()) != 1 {
		t.Fatalf("新增密码身份失败或元数据丢失: err=%v idents=%d hosts=%d stores=%d", err, len(g1.Identities()), len(g1.Hosts()), len(g1.KnownStores()))
	}

	// 2) 既有身份未开启 replace 时返回 ErrAlreadyExists；开启 replace=true 时原子覆盖。
	if _, err := upsertPasswordIdentityInGraph(g1, existingID, user, ref1, "dup", nil, false); !errors.Is(err, engine.ErrAlreadyExists) {
		t.Fatalf("未传 --replace 应返回 ErrAlreadyExists，实际=%v", err)
	}
	g2, err := upsertPasswordIdentityInGraph(g1, existingID, user, ref1, "replaced", nil, true)
	if err != nil || len(g2.Identities()) != 2 {
		t.Fatalf("replace=true 覆盖既有身份失败: err=%v idents=%d", err, len(g2.Identities()))
	}

	// 3) 绑定提权密码引用至既有节点；不存在节点返回 ErrNotFound。
	g3, err := bindNodePrivilegeInGraph(g2, existingNode, ref2)
	if err != nil {
		t.Fatalf("bindNodePrivilegeInGraph 失败: %v", err)
	}
	gotRef, hasPriv := g3.Nodes()[0].PrivilegePasswordRef().Get()
	if !hasPriv || !gotRef.Equal(ref2) {
		t.Fatalf("节点提权密码引用未绑定: has=%v ref=%s", hasPriv, gotRef)
	}
	if gotPol, ok := g3.Nodes()[0].Privilege().Get(); !ok || gotPol.Method() != inventory.PrivilegePolicySudo || !gotPol.NonInteractive() {
		t.Fatalf("bindNodePrivilegeInGraph 不得丢失节点既有 Privilege 策略: ok=%v pol=%v", ok, gotPol)
	}
	missingNode, _ := inventory.ParseNodeID("ghost-node")
	if _, err := bindNodePrivilegeInGraph(g2, missingNode, ref2); !errors.Is(err, engine.ErrNotFound) {
		t.Fatalf("缺失节点应返回 ErrNotFound，实际=%v", err)
	}
}

type antiErasureFixture struct {
	graph       inventory.Graph
	defID       inventory.IdentityID
	profIdentID inventory.IdentityID
	profID      inventory.ProfileID
	nodeID      inventory.NodeID
	idSS        inventory.SyncSource
	nodeSS      inventory.SyncSource
}

func buildAntiErasureGraphFixture(t *testing.T) antiErasureFixture {
	t.Helper()
	hid, _ := inventory.ParseHostID("host-sync")
	ep, _ := netaddr.ParseEndpoint("10.0.1.20:22")
	h, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	defID, _ := inventory.ParseIdentityID("id-default")
	profIdentID, _ := inventory.ParseIdentityID("id-prof")
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idSS, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "work-ssh", ExternalID: "id-prof"})
	nodeSS, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "work-ssh", ExternalID: "node-prof"})
	defIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: defID, User: user, Auth: auth})
	profIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: profIdentID, User: user, Auth: auth, SyncSource: algebraic.Some(idSS)})
	profID, _ := inventory.ParseProfileID("prof-prod")
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{ID: profID, IdentityRef: algebraic.Some(profIdentID)})
	nid, _ := inventory.ParseNodeID("node-prof")
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	n, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](),
		Profiles: []inventory.ProfileID{profID}, Privilege: algebraic.Some(privPol),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(nodeSS),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h}, Identities: []inventory.Identity{defIdent, profIdent},
		Profiles: []inventory.Profile{prof}, DefaultIdentity: algebraic.Some(defID),
		Nodes: []inventory.Node{n}, KnownStores: []string{"offline"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return antiErasureFixture{graph: g, defID: defID, profIdentID: profIdentID, profID: profID, nodeID: nid, idSS: idSS, nodeSS: nodeSS}
}

func assertGraphPreservesProfilesAndDefault(t *testing.T, g inventory.Graph, profID inventory.ProfileID, defID inventory.IdentityID, label string) {
	t.Helper()
	if len(g.Profiles()) != 1 || !g.Profiles()[0].ID().Equal(profID) {
		t.Fatalf("%s 不得擦除 Profiles: %+v", label, g.Profiles())
	}
	if gotDef, ok := g.DefaultIdentity().Get(); !ok || !gotDef.Equal(defID) {
		t.Fatalf("%s 不得擦除 DefaultIdentity: ok=%v got=%s", label, ok, gotDef)
	}
}

// TestVaultSagaGraphMutators_AntiErasureProfilesDefaultIdentityAndSyncSource 验证 ADR-021 R-B6 清单 #1：
//   - upsertPasswordIdentityInGraph 完整保留 Graph.Profiles、Graph.DefaultIdentity 与被替换身份的 SyncSource；
//   - bindNodePrivilegeInGraph 完整保留 Graph.Profiles、Graph.DefaultIdentity、节点 Profiles、可选 IdentityRef(None) 与 SyncSource。
func TestVaultSagaGraphMutators_AntiErasureProfilesDefaultIdentityAndSyncSource(t *testing.T) {
	defer goleak.VerifyNone(t)

	fx := buildAntiErasureGraphFixture(t)
	user, _ := option.ParseUsername("ops")
	pwRef, _ := secret.ParseRef("offline/new-pw")
	g1, err := upsertPasswordIdentityInGraph(fx.graph, fx.profIdentID, user, pwRef, "updated", nil, true)
	if err != nil {
		t.Fatalf("upsertPasswordIdentityInGraph(replace=true): %v", err)
	}
	assertGraphPreservesProfilesAndDefault(t, g1, fx.profID, fx.defID, "upsertPasswordIdentityInGraph")
	assertIdentityHasSyncSource(t, g1.Identities(), fx.profIdentID, fx.idSS)

	sudoRef, _ := secret.ParseRef("offline/sudo-pw")
	g2, err := bindNodePrivilegeInGraph(g1, fx.nodeID, sudoRef)
	if err != nil {
		t.Fatalf("bindNodePrivilegeInGraph: %v", err)
	}
	assertGraphPreservesProfilesAndDefault(t, g2, fx.profID, fx.defID, "bindNodePrivilegeInGraph")
	gotNode := g2.Nodes()[0]
	if gotNode.IdentityRef().IsSome() || len(gotNode.Profiles()) != 1 || !gotNode.Profiles()[0].Equal(fx.profID) {
		t.Fatalf("bindNodePrivilegeInGraph 节点 IdentityRef/Profiles 异常: ident=%v profiles=%v", gotNode.IdentityRef(), gotNode.Profiles())
	}
	if ss, ok := gotNode.SyncSource().Get(); !ok || !ss.Equal(fx.nodeSS) {
		t.Fatalf("bindNodePrivilegeInGraph 不得擦除节点 SyncSource: ok=%v got=%v", ok, ss)
	}
	if gotRef, ok := gotNode.PrivilegePasswordRef().Get(); !ok || !gotRef.Equal(sudoRef) {
		t.Fatalf("bindNodePrivilegeInGraph 未写入提权凭据引用: ok=%v got=%s", ok, gotRef)
	}
}

func assertIdentityHasSyncSource(t *testing.T, idents []inventory.Identity, id inventory.IdentityID, want inventory.SyncSource) {
	t.Helper()
	for _, it := range idents {
		if it.ID().Equal(id) {
			if ss, ok := it.SyncSource().Get(); !ok || !ss.Equal(want) {
				t.Fatalf("replace=true 不得擦除既有 Identity.SyncSource: ok=%v got=%v", ok, ss)
			}
			return
		}
	}
	t.Fatalf("未找到被替换身份 %s", id)
}
