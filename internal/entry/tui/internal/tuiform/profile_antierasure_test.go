package tuiform_test

import (
	"slices"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func mustAgentAuth(t *testing.T) inventory.AuthMethod {
	t.Helper()
	a, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	return a
}

func mustSyncSource(t *testing.T, extID, originFile string) inventory.SyncSource {
	t.Helper()
	ss, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format:     "openssh",
		SourceKey:  "/home/ops/.ssh/config",
		ExternalID: extID,
		OriginFile: originFile,
	})
	if err != nil {
		t.Fatalf("NewSyncSource: %v", err)
	}
	return ss
}

func TestDetectSharedRefs_ProfileAndDefaultIdentityForksIdentity(t *testing.T) {
	t.Run("shared_with_profile_identity_ref", func(t *testing.T) {
		hID, _ := inventory.ParseHostID("h-1")
		ep, _ := netaddr.ParseEndpoint("10.1.0.10:22")
		host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})

		idProfRef, _ := inventory.ParseIdentityID("id-corp-shared")
		uCorp, _ := option.ParseUsername("corp")
		idSync := mustSyncSource(t, "corp-ident", "")
		ident, _ := inventory.NewIdentity(inventory.IdentitySpec{
			ID: idProfRef, User: uCorp, Auth: mustAgentAuth(t), SyncSource: algebraic.Some(idSync),
		})

		profID, _ := inventory.ParseProfileID("corp-base")
		prof, err := inventory.NewProfile(inventory.ProfileSpec{
			ID: profID, IdentityRef: algebraic.Some(idProfRef),
		})
		if err != nil {
			t.Fatalf("NewProfile: %v", err)
		}

		nID, _ := inventory.ParseNodeID("node-1")
		node, _ := inventory.NewNode(inventory.NodeSpec{
			ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idProfRef), Origin: inventory.NewOriginManaged(),
		})
		g, err := inventory.NewGraph(inventory.GraphSpec{
			Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
			Profiles: []inventory.Profile{prof}, Nodes: []inventory.Node{node},
		})
		if err != nil {
			t.Fatalf("NewGraph: %v", err)
		}
		assertSharedIdentityKeepAndFork(t, g, idProfRef)
	})

	t.Run("shared_with_graph_default_identity", func(t *testing.T) {
		hID, _ := inventory.ParseHostID("h-2")
		ep, _ := netaddr.ParseEndpoint("10.1.0.20:22")
		host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})

		idDef, _ := inventory.ParseIdentityID("id-default-shared")
		uDef, _ := option.ParseUsername("deploy")
		idSync := mustSyncSource(t, "default-ident", "")
		ident, _ := inventory.NewIdentity(inventory.IdentitySpec{
			ID: idDef, User: uDef, Auth: mustAgentAuth(t), SyncSource: algebraic.Some(idSync),
		})

		nID, _ := inventory.ParseNodeID("node-1")
		node, _ := inventory.NewNode(inventory.NodeSpec{
			ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idDef), Origin: inventory.NewOriginManaged(),
		})
		g, err := inventory.NewGraph(inventory.GraphSpec{
			Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
			DefaultIdentity: algebraic.Some(idDef), Nodes: []inventory.Node{node},
		})
		if err != nil {
			t.Fatalf("NewGraph: %v", err)
		}
		assertSharedIdentityKeepAndFork(t, g, idDef)
	})
}

func assertSharedIdentityKeepAndFork(t *testing.T, g inventory.Graph, sharedIdentID inventory.IdentityID) {
	t.Helper()
	items := tuiform.BuildHostItemsFromGraph(g)
	if len(items) != 1 {
		t.Fatalf("期望 1 条 HostItem，实际=%d", len(items))
	}
	var nf tuiform.NodeForm

	nf.OpenEdit(items[0])
	for nf.Focus() != tuiform.NodeFieldDescription {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	}
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "updated")
	editedDesc, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(desc): %v", err)
	}
	mergedDesc, err := tuiform.MergeEditedNodeBundle(editedDesc, g)
	if err != nil {
		t.Fatalf("MergeEditedNodeBundle(desc): %v", err)
	}
	identDesc, ok := mergedDesc.Identity.Get()
	if !ok || !identDesc.ID().Equal(sharedIdentID) || identDesc.SyncSource().IsNone() {
		t.Fatalf("未改身份字段时应保持原共享 Identity 与 SyncSource: ok=%v id=%s sync=%v", ok, identDesc.ID(), identDesc.SyncSource())
	}

	nf.OpenEdit(items[0])
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "2")
	editedUser, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(user): %v", err)
	}
	mergedUser, err := tuiform.MergeEditedNodeBundle(editedUser, g)
	if err != nil {
		t.Fatalf("MergeEditedNodeBundle(user): %v", err)
	}
	identForked, ok := mergedUser.Identity.Get()
	if !ok || identForked.ID().Equal(sharedIdentID) {
		t.Fatalf("修改被 Profile/DefaultIdentity 共享的 Identity 时必须分叉新 ID: ok=%v got=%s shared=%s", ok, identForked.ID(), sharedIdentID)
	}
	if identForked.SyncSource().IsSome() {
		t.Fatalf("分叉出的新 Identity 不得复制原 SyncSource: %v", identForked.SyncSource())
	}
	nodeIdentRef, hasRef := mergedUser.Node.IdentityRef().Get()
	if !hasRef || !nodeIdentRef.Equal(identForked.ID()) {
		t.Fatalf("Node.IdentityRef 应指向分叉后的新 IdentityID: has=%v ref=%s want=%s", hasRef, nodeIdentRef, identForked.ID())
	}
}

func TestNodeForm_OptionalIdentityInheritProfilesSyncSourceAndCloneTag(t *testing.T) {
	var nf tuiform.NodeForm
	nf.OpenCreate()
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "quick-web")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "10.8.0.5")
	for nf.Focus() != tuiform.NodeFieldProfiles {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	}
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "prod-bastion, base-corp, prod-bastion")
	bundle, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(optional identity): %v", err)
	}
	if bundle.Identity.IsSome() || bundle.Node.IdentityRef().IsSome() {
		t.Fatalf("留空 SSH User 时 Identity 与 Node.IdentityRef 必须为 None: ident=%v ref=%v", bundle.Identity, bundle.Node.IdentityRef())
	}
	if profs := bundle.Node.Profiles(); len(profs) != 2 || profs[0].String() != "prod-bastion" || profs[1].String() != "base-corp" {
		t.Fatalf("Profiles 去重保序异常: %v", profs)
	}
	if got := nf.ProbeTarget(); got != "10.8.0.5:22" {
		t.Fatalf("留空 SSH User 新建态 ProbeTarget 期望 10.8.0.5:22，实际=%q", got)
	}

	assertEditInheritedSyncedNodeAndTransitions(t)

	nf.OpenCreate()
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "bad-prof")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "10.8.0.6:22")
	for nf.Focus() != tuiform.NodeFieldProfiles {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	}
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "p1,p2,p3,p4,p5,p6,p7,p8,p9")
	if _, pErr := nf.BuildBundle(); pErr == nil {
		t.Fatalf("超过 8 个 Profile 必须失败关闭")
	} else if id, ok := domi18n.ErrorID(pErr); !ok || id != i18n.KeyTUIErrNodeFormField {
		t.Fatalf("超限 Profile 错误键失配: ok=%v id=%q err=%v", ok, id, pErr)
	}
}

func assertEditInheritedSyncedNodeAndTransitions(t *testing.T) {
	t.Helper()
	fx := buildInheritedSyncedFixture(t)
	assertInheritedEditPreservesFields(t, fx)
	assertInheritedEditProfilesAndAddDirect(t, fx)
	assertClearDirectUserSwitchesToInherited(t, fx)
	assertCloneTagPreservesSyncAndProfiles(t, fx)
}

type inheritedSyncedFixture struct {
	hSync    inventory.SyncSource
	nSync    inventory.SyncSource
	hID      inventory.HostID
	host     inventory.Host
	defID    inventory.IdentityID
	defIdent inventory.Identity
	p1ID     inventory.ProfileID
	p2ID     inventory.ProfileID
	p1       inventory.Profile
	nID      inventory.NodeID
	node     inventory.Node
	g        inventory.Graph
	item     tuiform.HostItem
}

func buildInheritedSyncedFixture(t *testing.T) inheritedSyncedFixture {
	t.Helper()
	hSync := mustSyncSource(t, "web-sync-host", "/home/ops/.ssh/conf.d/prod.conf")
	nSync := mustSyncSource(t, "web-sync-node", "/home/ops/.ssh/conf.d/prod.conf")
	hID, _ := inventory.ParseHostID("h-sync-1")
	ep, _ := netaddr.ParseEndpoint("10.20.1.10:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep, SyncSource: algebraic.Some(hSync)})

	defID, _ := inventory.ParseIdentityID("id-sync-web")
	uDef, _ := option.ParseUsername("deploy")
	defIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: defID, User: uDef, Auth: mustAgentAuth(t)})

	p1ID, _ := inventory.ParseProfileID("base-corp")
	p2ID, _ := inventory.ParseProfileID("prod-bastion")
	p1, _ := inventory.NewProfile(inventory.ProfileSpec{ID: p1ID})
	p2, _ := inventory.NewProfile(inventory.ProfileSpec{ID: p2ID})

	nID, _ := inventory.ParseNodeID("sync-web")
	tagKeep, _ := inventory.ParseTag("web")
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.None[inventory.IdentityID](),
		Profiles: []inventory.ProfileID{p1ID}, Tags: []inventory.Tag{tagKeep},
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(nSync),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{defIdent},
		Profiles: []inventory.Profile{p1, p2}, DefaultIdentity: algebraic.Some(defID), Nodes: []inventory.Node{node},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return inheritedSyncedFixture{
		hSync: hSync, nSync: nSync, hID: hID, host: host,
		defID: defID, defIdent: defIdent, p1ID: p1ID, p2ID: p2ID, p1: p1,
		nID: nID, node: node, g: g, item: tuiform.BuildHostItemsFromGraph(g)[0],
	}
}

func assertInheritedEditPreservesFields(t *testing.T, fx inheritedSyncedFixture) {
	t.Helper()
	var nf tuiform.NodeForm
	nf.OpenEdit(fx.item)
	if nf.Value(tuiform.NodeFieldUser) != "" || nf.Value(tuiform.NodeFieldProfiles) != "base-corp" || nf.SyncSourceLabel() == "" {
		t.Fatalf("OpenEdit 继承身份/模板/SyncSource 回填异常: user=%q profiles=%q sync=%q",
			nf.Value(tuiform.NodeFieldUser), nf.Value(tuiform.NodeFieldProfiles), nf.SyncSourceLabel())
	}
	for nf.Focus() != tuiform.NodeFieldDescription {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	}
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "edited")
	ed1, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(edit inherited): %v", err)
	}
	m1, err := tuiform.MergeEditedNodeBundle(ed1, fx.g)
	if err != nil {
		t.Fatalf("MergeEditedNodeBundle(edit inherited): %v", err)
	}
	if m1.Identity.IsSome() || m1.Node.IdentityRef().IsSome() {
		t.Fatalf("未填 SSH User 时必须保持 Identity=None: ident=%v ref=%v", m1.Identity, m1.Node.IdentityRef())
	}
	if !slices.Equal(m1.Node.Profiles(), []inventory.ProfileID{fx.p1ID}) ||
		!algebraic.EqualOption(m1.Node.SyncSource(), algebraic.Some(fx.nSync)) ||
		!algebraic.EqualOption(m1.Host.SyncSource(), algebraic.Some(fx.hSync)) {
		t.Fatalf("编辑同步继承节点后 Profiles 或 SyncSource 丢失: profs=%v nodeSync=%v hostSync=%v",
			m1.Node.Profiles(), m1.Node.SyncSource(), m1.Host.SyncSource())
	}
}

func assertInheritedEditProfilesAndAddDirect(t *testing.T, fx inheritedSyncedFixture) {
	t.Helper()
	var nf tuiform.NodeForm
	nf.OpenEdit(fx.item)
	for nf.Focus() != tuiform.NodeFieldProfiles {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	}
	for range len("base-corp") {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyBackspace})
	}
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "prod-bastion,base-corp")
	edProf, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(edit profiles): %v", err)
	}
	mProf, err := tuiform.MergeEditedNodeBundle(edProf, fx.g)
	if err != nil {
		t.Fatalf("MergeEditedNodeBundle(edit profiles): %v", err)
	}
	if mProf.Identity.IsSome() || mProf.Node.IdentityRef().IsSome() ||
		!slices.Equal(mProf.Node.Profiles(), []inventory.ProfileID{fx.p2ID, fx.p1ID}) ||
		!algebraic.EqualOption(mProf.Node.SyncSource(), algebraic.Some(fx.nSync)) {
		t.Fatalf("编辑 Profiles 后顺序/同步来源/继承身份失配: profs=%v sync=%v ident=%v",
			mProf.Node.Profiles(), mProf.Node.SyncSource(), mProf.Identity)
	}

	nf.OpenEdit(fx.item)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "custom")
	ed2, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(add direct user): %v", err)
	}
	m2, err := tuiform.MergeEditedNodeBundle(ed2, fx.g)
	if err != nil {
		t.Fatalf("MergeEditedNodeBundle(add direct user): %v", err)
	}
	m2Ident, ok2 := m2.Identity.Get()
	if !ok2 || m2Ident.ID().Equal(fx.defID) || m2Ident.User().String() != "custom" {
		t.Fatalf("新增直接身份必须避让已有 DefaultIdentity ID: ok=%v id=%s user=%s", ok2, m2Ident.ID(), m2Ident.User())
	}
}

func assertClearDirectUserSwitchesToInherited(t *testing.T, fx inheritedSyncedFixture) {
	t.Helper()
	directNode, err := inventory.NewNode(inventory.NodeSpec{
		ID: fx.nID, HostRef: fx.hID, IdentityRef: algebraic.Some(fx.defID),
		Profiles: []inventory.ProfileID{fx.p1ID}, Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(fx.nSync),
	})
	if err != nil {
		t.Fatalf("NewNode(direct): %v", err)
	}
	gDirect, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{fx.host}, Identities: []inventory.Identity{fx.defIdent},
		Profiles: []inventory.Profile{fx.p1}, DefaultIdentity: algebraic.Some(fx.defID), Nodes: []inventory.Node{directNode},
	})
	if err != nil {
		t.Fatalf("NewGraph(direct): %v", err)
	}
	var nf tuiform.NodeForm
	nf.OpenEdit(tuiform.BuildHostItemsFromGraph(gDirect)[0])
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	for range len("deploy") {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyBackspace})
	}
	edClear, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(clear user): %v", err)
	}
	mClear, err := tuiform.MergeEditedNodeBundle(edClear, gDirect)
	if err != nil {
		t.Fatalf("MergeEditedNodeBundle(clear user): %v", err)
	}
	if mClear.Identity.IsSome() || mClear.Node.IdentityRef().IsSome() ||
		!slices.Equal(mClear.Node.Profiles(), []inventory.ProfileID{fx.p1ID}) ||
		!algebraic.EqualOption(mClear.Node.SyncSource(), algebraic.Some(fx.nSync)) {
		t.Fatalf("清空 SSH User 切回继承身份失败: ident=%v ref=%v profs=%v sync=%v",
			mClear.Identity, mClear.Node.IdentityRef(), mClear.Node.Profiles(), mClear.Node.SyncSource())
	}
}

func assertCloneTagPreservesSyncAndProfiles(t *testing.T, fx inheritedSyncedFixture) {
	t.Helper()
	addTag, _ := inventory.ParseTag("canary")
	cloned, err := tuiform.CloneNodeWithTagChanges(fx.node, []inventory.Tag{addTag}, nil)
	if err != nil {
		t.Fatalf("CloneNodeWithTagChanges: %v", err)
	}
	if cloned.IdentityRef().IsSome() || !slices.Equal(cloned.Profiles(), []inventory.ProfileID{fx.p1ID}) ||
		!algebraic.EqualOption(cloned.SyncSource(), algebraic.Some(fx.nSync)) {
		t.Fatalf("CloneNodeWithTagChanges 擦除了 Profiles/SyncSource/可选 IdentityRef: ref=%v profs=%v sync=%v",
			cloned.IdentityRef(), cloned.Profiles(), cloned.SyncSource())
	}
}

func TestBuildHostItemsFromGraph_EffectiveIdentityProfileTagsAndFilter(t *testing.T) {
	h1ID, _ := inventory.ParseHostID("h-1")
	h2ID, _ := inventory.ParseHostID("h-2")
	h3ID, _ := inventory.ParseHostID("h-standalone")
	ep1, _ := netaddr.ParseEndpoint("10.30.0.1:22")
	ep2, _ := netaddr.ParseEndpoint("10.30.0.2:22")
	ep3, _ := netaddr.ParseEndpoint("10.30.0.3:22")
	hTag, _ := inventory.ParseTag("dc-sh")
	h1, _ := inventory.NewHost(inventory.HostSpec{ID: h1ID, Endpoint: ep1, Tags: []inventory.Tag{hTag}})
	h2, _ := inventory.NewHost(inventory.HostSpec{ID: h2ID, Endpoint: ep2})
	h3, _ := inventory.NewHost(inventory.HostSpec{ID: h3ID, Endpoint: ep3, SyncSource: algebraic.Some(mustSyncSource(t, "bare-h3", ""))})

	idCorpID, _ := inventory.ParseIdentityID("id-corp")
	idDefID, _ := inventory.ParseIdentityID("id-default")
	uCorp, _ := option.ParseUsername("corp-ops")
	uDef, _ := option.ParseUsername("fallback-user")
	idCorp, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idCorpID, User: uCorp, Auth: mustAgentAuth(t)})
	idDef, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idDefID, User: uDef, Auth: mustAgentAuth(t)})

	pCorpID, _ := inventory.ParseProfileID("corp-base")
	pEdgeID, _ := inventory.ParseProfileID("edge-only")
	pt1, _ := inventory.ParseTag("corp-tag")
	pt2, _ := inventory.ParseTag("edge-tag")
	pCorp, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pCorpID, IdentityRef: algebraic.Some(idCorpID), Tags: []inventory.Tag{pt1}})
	pEdge, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pEdgeID, Tags: []inventory.Tag{pt2}})

	n1ID, _ := inventory.ParseNodeID("web-prof")
	n2ID, _ := inventory.ParseNodeID("web-def")
	nt1, _ := inventory.ParseTag("web-own")
	n1, _ := inventory.NewNode(inventory.NodeSpec{
		ID: n1ID, HostRef: h1ID, IdentityRef: algebraic.None[inventory.IdentityID](),
		Profiles: []inventory.ProfileID{pCorpID}, Tags: []inventory.Tag{nt1},
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(mustSyncSource(t, "web-prof", "/home/ops/.ssh/conf.d/web.conf")),
	})
	n2, _ := inventory.NewNode(inventory.NodeSpec{
		ID: n2ID, HostRef: h2ID, IdentityRef: algebraic.None[inventory.IdentityID](),
		Profiles: []inventory.ProfileID{pEdgeID}, Origin: inventory.NewOriginManaged(),
	})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h1, h2, h3}, Identities: []inventory.Identity{idCorp, idDef},
		Profiles: []inventory.Profile{pCorp, pEdge}, DefaultIdentity: algebraic.Some(idDefID),
		Nodes: []inventory.Node{n1, n2},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	items := tuiform.BuildHostItemsFromGraph(g)
	if len(items) != 3 {
		t.Fatalf("期望 3 条 HostItem（2 节点 + 1 独立主机），实际=%d", len(items))
	}
	byID := make(map[string]tuiform.HostItem, len(items))
	for _, it := range items {
		byID[it.NodeID] = it
	}
	webProf := byID["web-prof"]
	if !webProf.IdentityInherited() || webProf.DirectIdentityID.IsSome() || webProf.EffectiveIdentityID != "id-corp" || webProf.User != "corp-ops" {
		t.Fatalf("web-prof EffectiveNodeIdentity 投影异常: %+v", webProf)
	}
	if !slices.Equal(webProf.Tags, []string{"web-own"}) ||
		!slices.Equal(webProf.EffectiveTags, []string{"corp-tag", "dc-sh", "web-own"}) ||
		!slices.Equal(webProf.Profiles, []string{"corp-base"}) {
		t.Fatalf("web-prof Tags/EffectiveTags/Profiles 失配: tags=%v eff=%v profs=%v",
			webProf.Tags, webProf.EffectiveTags, webProf.Profiles)
	}
	webDef := byID["web-def"]
	if !webDef.IdentityInherited() || webDef.EffectiveIdentityID != "id-default" || webDef.User != "fallback-user" {
		t.Fatalf("web-def DefaultIdentity 继承投影异常: %+v", webDef)
	}
	if bare := byID["h-standalone"]; bare.CanMutate() || bare.SyncSourceLabel == "" {
		t.Fatalf("独立主机应只读且携带 SyncSourceLabel: %+v", bare)
	}

	for _, tc := range []struct {
		query string
		want  string
	}{
		{"corp-ops", "web-prof"},
		{"fallback-user", "web-def"},
		{"corp-base", "web-prof"},
		{"corp-tag", "web-prof"},
		{"edge-tag", "web-def"},
		{"conf.d/web.conf", "web-prof"},
		{"bare-h3", "h-standalone"},
	} {
		got := tuiform.FilterHosts(items, tc.query)
		if len(got) != 1 || got[0].NodeID != tc.want {
			t.Fatalf("FilterHosts(%q) = %+v, want [%s]", tc.query, got, tc.want)
		}
	}
}
