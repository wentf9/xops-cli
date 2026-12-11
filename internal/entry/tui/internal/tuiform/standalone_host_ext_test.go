package tuiform_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

func TestConfirmModal_OpenHostAndNodeForm_OpenBindHostMerge(t *testing.T) {
	var cm tuiform.ConfirmModal
	cm.OpenHost("bare-edge-01")
	if !cm.Active() || !cm.IsHost() || cm.NodeID() != "bare-edge-01" {
		t.Fatalf("OpenHost 初始态异常: active=%v isHost=%v id=%q", cm.Active(), cm.IsHost(), cm.NodeID())
	}
	cm.Open("node-01")
	if cm.IsHost() {
		t.Fatal("Open(nodeID) 必须重置 IsHost=false")
	}

	g, bareItem := buildStandaloneHostGraphFixture(t)
	var nf tuiform.NodeForm
	nf.OpenBindHost(bareItem)
	if !nf.Active() || nf.IsEdit() || !nf.IsBindHost() || nf.OrigHostID() != "bare-edge-01" {
		t.Fatalf("OpenBindHost 状态异常: active=%v edit=%v bind=%v hostID=%q",
			nf.Active(), nf.IsEdit(), nf.IsBindHost(), nf.OrigHostID())
	}
	if nf.Value(tuiform.NodeFieldEndpoint) != "10.40.0.9:2222" || nf.Value(tuiform.NodeFieldDescription) != "edge bare host" {
		t.Fatalf("OpenBindHost 预填字段异常: ep=%q desc=%q",
			nf.Value(tuiform.NodeFieldEndpoint), nf.Value(tuiform.NodeFieldDescription))
	}

	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "edge-node")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "ops")

	bound, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(bind): %v", err)
	}
	if bound.Mode != tuiform.BundleModeBindExistingHost || bound.Host.ID().String() != "bare-edge-01" {
		t.Fatalf("BindExistingHost 资产包异常: mode=%v hostID=%s",
			bound.Mode, bound.Host.ID())
	}

	merged, err := tuiform.MergeBoundHostBundle(bound, g)
	if err != nil {
		t.Fatalf("MergeBoundHostBundle: %v", err)
	}
	assertMergedHostMetadataPreserved(t, merged)
}

func buildStandaloneHostGraphFixture(t *testing.T) (inventory.Graph, tuiform.HostItem) {
	t.Helper()
	hID, _ := inventory.ParseHostID("bare-edge-01")
	ep, _ := netaddr.ParseEndpoint("10.40.0.9:2222")
	alias1, _ := inventory.ParseAlias("edge-hk")
	tag1, _ := inventory.ParseTag("dc-hk")
	ss := mustSyncSource(t, "bare-edge-01", "/etc/ssh/conf.d/edge.conf")
	h, err := inventory.NewHost(inventory.HostSpec{
		ID:          hID,
		Endpoint:    ep,
		Aliases:     []inventory.Alias{alias1},
		Tags:        []inventory.Tag{tag1},
		SyncSource:  algebraic.Some(ss),
		Description: "edge bare host",
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	collideID, _ := inventory.ParseIdentityID("id-edge-node")
	uDef, _ := option.ParseUsername("default-ops")
	defIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: collideID, User: uDef, Auth: mustAgentAuth(t)})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{h},
		Identities:      []inventory.Identity{defIdent},
		DefaultIdentity: algebraic.Some(collideID),
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	items := tuiform.BuildHostItemsFromGraph(g)
	if len(items) != 1 || !items[0].IsStandaloneHost {
		t.Fatalf("期望 1 条独立 HostItem，实际=%+v", items)
	}
	return g, items[0]
}

func assertMergedHostMetadataPreserved(t *testing.T, merged tuiform.NodeBundle) {
	t.Helper()
	var gotAliases, gotTags []string
	for _, a := range merged.Host.Aliases() {
		gotAliases = append(gotAliases, a.String())
	}
	for _, tag := range merged.Host.Tags() {
		gotTags = append(gotTags, tag.String())
	}
	if !slices.Equal(gotAliases, []string{"edge-hk"}) || !slices.Equal(gotTags, []string{"dc-hk"}) {
		t.Fatalf("MergeBoundHostBundle 未保留原 Host Aliases/Tags: aliases=%v tags=%v", gotAliases, gotTags)
	}
	if merged.Host.SyncSource().IsNone() {
		t.Fatal("MergeBoundHostBundle 未保留原 Host SyncSource")
	}
	ident, hasIdent := merged.Identity.Get()
	if !hasIdent || ident.ID().String() == "id-edge-node" {
		t.Fatalf("新增直接 Identity 未避让既有碰撞 ID: has=%v id=%s", hasIdent, ident.ID())
	}
	nodeIdentRef, hasRef := merged.Node.IdentityRef().Get()
	if !hasRef || !nodeIdentRef.Equal(ident.ID()) || !merged.Node.HostRef().Equal(merged.Host.ID()) {
		t.Fatalf("Node 引用失配: hostRef=%s identRef=%v", merged.Node.HostRef(), merged.Node.IdentityRef())
	}
}

func TestMergeCreatedAndBoundNodeBundle_C1AndLow2Guards(t *testing.T) {
	g := buildC1CollisionGraphFixture(t)
	assertC1BoundAndCreateCollisions(t, g)
	assertLow2BoundedLongNodeIDs(t)
}

func buildC1CollisionGraphFixture(t *testing.T) inventory.Graph {
	t.Helper()
	hBoundID, _ := inventory.ParseHostID("host-already-bound")
	ep1, _ := netaddr.ParseEndpoint("10.50.0.1:22")
	hBound, _ := inventory.NewHost(inventory.HostSpec{ID: hBoundID, Endpoint: ep1})
	hCollideID, _ := inventory.ParseHostID("host-fresh")
	hCollideAlias, _ := inventory.ParseAlias("host-alias-hit")
	hCollide, _ := inventory.NewHost(inventory.HostSpec{ID: hCollideID, Endpoint: ep1, Aliases: []inventory.Alias{hCollideAlias}})
	idCollideID, _ := inventory.ParseIdentityID("id-fresh")
	uOps, _ := option.ParseUsername("ops")
	idCollide, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idCollideID, User: uOps, Auth: mustAgentAuth(t)})
	nExistID, _ := inventory.ParseNodeID("node-bound-owner")
	nExistAlias, _ := inventory.ParseAlias("taken-alias")
	nExist, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nExistID, HostRef: hBoundID, IdentityRef: algebraic.Some(idCollideID),
		Aliases: []inventory.Alias{nExistAlias}, Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{hBound, hCollide},
		Identities: []inventory.Identity{idCollide},
		Nodes:      []inventory.Node{nExist},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

func assertC1BoundAndCreateCollisions(t *testing.T, g inventory.Graph) {
	t.Helper()
	var nfBind tuiform.NodeForm
	nfBind.OpenBindHost(tuiform.HostItem{HostID: "host-already-bound", Endpoint: "10.50.0.1:22", IsStandaloneHost: true})
	typeText(func(k tea.KeyPressMsg) { nfBind.HandleKey(k) }, "new-bound-attempt")
	boundBundle, err := nfBind.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(bound): %v", err)
	}
	if _, err := tuiform.MergeBoundHostBundle(boundBundle, g); !errors.Is(err, engine.ErrAlreadyExists) {
		t.Fatalf("C1 回归：MergeBoundHostBundle 绑定已被引用 Host 期望 ErrAlreadyExists，实际=%v", err)
	}

	dupBundle := buildCreateFormBundle(t, "taken-alias", "10.50.0.9:22", "")
	if _, err := tuiform.MergeCreatedNodeBundle(dupBundle, g); !errors.Is(err, engine.ErrAlreadyExists) {
		t.Fatalf("C1 回归：MergeCreatedNodeBundle 命中既有节点别名期望 ErrAlreadyExists，实际=%v", err)
	}

	freshBundle := buildCreateFormBundle(t, "fresh", "10.50.0.10:22", "deploy")
	mergedFresh, err := tuiform.MergeCreatedNodeBundle(freshBundle, g)
	if err != nil {
		t.Fatalf("MergeCreatedNodeBundle(fresh): %v", err)
	}
	if mergedFresh.Host.ID().String() == "host-fresh" || !mergedFresh.Node.HostRef().Equal(mergedFresh.Host.ID()) {
		t.Fatalf("C1 回归：冲突 host-fresh 未分叉或 Node.HostRef 未同步: host=%s ref=%s", mergedFresh.Host.ID(), mergedFresh.Node.HostRef())
	}
	identFresh, hasIdent := mergedFresh.Identity.Get()
	nodeIdentRef, hasNodeRef := mergedFresh.Node.IdentityRef().Get()
	if !hasIdent || identFresh.ID().String() == "id-fresh" || !hasNodeRef || !nodeIdentRef.Equal(identFresh.ID()) {
		t.Fatalf("C1 回归：冲突 id-fresh 未分叉或 Node.IdentityRef 未同步: ident=%v ref=%v", mergedFresh.Identity, mergedFresh.Node.IdentityRef())
	}
}

func assertLow2BoundedLongNodeIDs(t *testing.T) {
	t.Helper()
	longNodeID := "n" + strings.Repeat("a", 127)
	longBundle := buildCreateFormBundle(t, longNodeID, "10.50.0.11:22", "ops")
	if len(longBundle.Host.ID().String()) > 128 {
		t.Fatalf("LOW #2 回归：派生 HostID 超长: len=%d", len(longBundle.Host.ID().String()))
	}
	longIdent, ok := longBundle.Identity.Get()
	if !ok || len(longIdent.ID().String()) > 128 {
		t.Fatalf("LOW #2 回归：派生 IdentityID 超长或缺失: ok=%v len=%d", ok, len(longIdent.ID().String()))
	}
	gLong, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{longBundle.Host},
		Identities: []inventory.Identity{longIdent},
	})
	if err != nil {
		t.Fatalf("NewGraph(long): %v", err)
	}
	mergedLong, err := tuiform.MergeCreatedNodeBundle(longBundle, gLong)
	if err != nil {
		t.Fatalf("LOW #2 回归：长 NodeID 碰撞分叉 MergeCreatedNodeBundle 失败: %v", err)
	}
	if mergedLong.Host.ID().Equal(longBundle.Host.ID()) || len(mergedLong.Host.ID().String()) > 128 {
		t.Fatalf("LOW #2 回归：长 HostID 碰撞分叉异常: got=%s len=%d", mergedLong.Host.ID(), len(mergedLong.Host.ID().String()))
	}
	forkedIdent, ok := mergedLong.Identity.Get()
	if !ok || forkedIdent.ID().Equal(longIdent.ID()) || len(forkedIdent.ID().String()) > 128 {
		t.Fatalf("LOW #2 回归：长 IdentityID 碰撞分叉异常: ok=%v got=%s len=%d", ok, forkedIdent.ID(), len(forkedIdent.ID().String()))
	}
}

func buildCreateFormBundle(t *testing.T, nodeID, endpoint, user string) tuiform.NodeBundle {
	t.Helper()
	var nf tuiform.NodeForm
	nf.OpenCreate()
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, nodeID)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, endpoint)
	if user != "" {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
		typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, user)
	}
	b, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(%s): %v", nodeID, err)
	}
	return b
}
