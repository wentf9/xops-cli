package assetresolve_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
)

type stubHostLookup struct {
	err error
}

func (s stubHostLookup) ResolveAssetRef(context.Context, engine.AssetKind, string, engine.InventoryQueryRequest) (res engine.ResolvedAsset, rev engine.Revision, err error) {
	return res, rev, nil
}
func (s stubHostLookup) ResolveSelection(context.Context, engine.SelectionRequest) (res engine.SelectionResult, err error) {
	return res, nil
}
func (s stubHostLookup) LookupNode(context.Context, string, engine.InventoryQueryRequest) (n inventory.Node, rev engine.Revision, err error) {
	return n, rev, s.err
}
func (s stubHostLookup) LookupHost(context.Context, string, engine.InventoryQueryRequest) (h inventory.Host, rev engine.Revision, err error) {
	return h, rev, s.err
}

func TestAssetResolve_InlineOverrideFilterAndAllowNotFound(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"root@web-1", true},
		{"managed:root@web-1", true},
		{"web-1:2222", true},
		{"managed:web-1:2222", true},
		{"[::1]:2222", true},
		{"root@[::1]", true},
		{"web-1", false},
		{"managed:web-1", false},
		{"fe80::1", false},
		{"[::1]", false},
		{"", false},
	} {
		if got := assetresolve.HasInlineTargetOverride(tc.raw); got != tc.want {
			t.Fatalf("HasInlineTargetOverride(%q)=%v, want %v", tc.raw, got, tc.want)
		}
	}

	aCanon, _ := inventory.ParseAlias("host-1")
	aKeep, _ := inventory.ParseAlias("h-alias")
	filtered := assetresolve.FilterCanonicalAlias([]inventory.Alias{aCanon, aKeep}, "host-1", true)
	if !slices.Equal(filtered, []inventory.Alias{aKeep}) {
		t.Fatalf("FilterCanonicalAlias(resolvedFromAlias=true) 失配: %v", filtered)
	}
	unfiltered := assetresolve.FilterCanonicalAlias([]inventory.Alias{aCanon, aKeep}, "host-1", false)
	if !slices.Equal(unfiltered, []inventory.Alias{aCanon, aKeep}) {
		t.Fatalf("FilterCanonicalAlias(resolvedFromAlias=false) 不得剔除显式自引用: %v", unfiltered)
	}

	rawID, _ := inventory.ParseHostID("host-brand-new")
	lookupClients := clikit.EngineClients{Inventory: stubHostLookup{err: engine.ErrNotFound}}
	gotID, matched, err := assetresolve.ResolveCanonicalHostID(context.Background(), lookupClients, rawID, true)
	if err != nil || matched || !gotID.Equal(rawID) {
		t.Fatalf("allowNotFound=true 应原样回退至 rawID: id=%s matched=%v err=%v", gotID, matched, err)
	}
	if _, _, err := assetresolve.ResolveCanonicalHostID(context.Background(), lookupClients, rawID, false); !errors.Is(err, engine.ErrNotFound) {
		t.Fatalf("allowNotFound=false 应传播 ErrNotFound，实际=%v", err)
	}
}

type stubDirectNodeManage struct {
	node inventory.Node
	host inventory.Host
}

func (s stubDirectNodeManage) ResolveAssetRef(context.Context, engine.AssetKind, string, engine.InventoryQueryRequest) (res engine.ResolvedAsset, rev engine.Revision, err error) {
	return res, rev, nil
}
func (s stubDirectNodeManage) ResolveSelection(context.Context, engine.SelectionRequest) (res engine.SelectionResult, err error) {
	return res, nil
}
func (s stubDirectNodeManage) LookupNode(context.Context, string, engine.InventoryQueryRequest) (inventory.Node, engine.Revision, error) {
	rev, _ := engine.ParseRevision("rev-1")
	return s.node, rev, nil
}
func (s stubDirectNodeManage) LookupHost(context.Context, string, engine.InventoryQueryRequest) (inventory.Host, engine.Revision, error) {
	rev, _ := engine.ParseRevision("rev-1")
	return s.host, rev, nil
}

func TestBuildDirectNodeMutationRequest_AntiErasureAndSharedRefInGraph(t *testing.T) {
	defer goleak.VerifyNone(t)

	hid, _ := inventory.ParseHostID("host-1")
	ep, _ := netaddr.ParseEndpoint("10.0.3.1:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	idDef, _ := inventory.ParseIdentityID("id-def")
	idProf, _ := inventory.ParseIdentityID("id-prof")
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	identDef, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idDef, User: user, Auth: auth})
	identProf, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idProf, User: user, Auth: auth})
	prof1, _ := inventory.ParseProfileID("prof-a")
	prof2, _ := inventory.ParseProfileID("prof-b")
	pObj, _ := inventory.NewProfile(inventory.ProfileSpec{ID: prof1, IdentityRef: algebraic.Some(idProf)})
	ss, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "team-cfg", ExternalID: "web-sync"})
	nid, _ := inventory.ParseNodeID("web-sync")
	origNode, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](),
		Profiles: []inventory.ProfileID{prof1}, Options: option.UnsetOptionLayer().WithBatchMode(true),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(ss),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	runner := stubDirectNodeManage{node: origNode, host: host}
	clients := clikit.EngineClients{Inventory: runner}

	req1, err := assetresolve.BuildDirectNodeMutationRequest(context.Background(), clients, assetresolve.NodeUpsertDraft{
		RawTargetID: nid, RawHostID: hid, Proxy: option.NewProxyUnset(), Description: "updated desc",
	}, true)
	if err != nil {
		t.Fatalf("BuildDirectNodeMutationRequest(preserve): %v", err)
	}
	if req1.Node.IdentityRef().IsSome() {
		t.Fatalf("未传 --identity 时应保留 IdentityRef(None): %v", req1.Node.IdentityRef())
	}
	if !slices.Equal(req1.Node.Profiles(), []inventory.ProfileID{prof1}) {
		t.Fatalf("未传 --profile 时不得擦除 Profiles: %v", req1.Node.Profiles())
	}
	if gotSS, ok := req1.Node.SyncSource().Get(); !ok || !gotSS.Equal(ss) {
		t.Fatalf("更新节点不得擦除 SyncSource: ok=%v got=%v", ok, gotSS)
	}
	if bm, ok := req1.Node.Options().BatchMode().Get(); !ok || !bm {
		t.Fatalf("更新节点不得擦除 Options: ok=%v val=%v", ok, bm)
	}

	req2, err := assetresolve.BuildDirectNodeMutationRequest(context.Background(), clients, assetresolve.NodeUpsertDraft{
		RawTargetID: nid, RawHostID: hid, Profiles: []inventory.ProfileID{prof2}, ExplicitProfiles: true,
		Proxy: option.NewProxyUnset(),
	}, true)
	if err != nil {
		t.Fatalf("BuildDirectNodeMutationRequest(override profile): %v", err)
	}
	if !slices.Equal(req2.Node.Profiles(), []inventory.ProfileID{prof2}) {
		t.Fatalf("显式 --profile 未更新 Profiles: %v", req2.Node.Profiles())
	}
	if gotSS, ok := req2.Node.SyncSource().Get(); !ok || !gotSS.Equal(ss) {
		t.Fatalf("覆盖 Profiles 时也不得擦除 SyncSource: ok=%v got=%v", ok, gotSS)
	}

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{host},
		Identities:      []inventory.Identity{identDef, identProf},
		Profiles:        []inventory.Profile{pObj},
		DefaultIdentity: algebraic.Some(idDef),
		Nodes:           []inventory.Node{origNode},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	if err := assetresolve.CheckInlineSharedRefConflictInGraph(g, nid, hid, algebraic.Some(idDef)); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("覆写 DefaultIdentity 共享身份应返回 ErrUsage，实际=%v", err)
	}
	if err := assetresolve.CheckInlineSharedRefConflictInGraph(g, nid, hid, algebraic.Some(idProf)); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("覆写 Profile 共享身份应返回 ErrUsage，实际=%v", err)
	}
}

type stubBundleInvClient struct {
	nodes []inventory.Node
	host  inventory.Host
}

var _ assetresolve.InventoryReadClient = stubBundleInvClient{}

func (s stubBundleInvClient) GetInventorySnapshot(context.Context, engine.InventoryQueryRequest) (snap engine.InventorySnapshot, err error) {
	return snap, engine.ErrNotFound
}
func (s stubBundleInvClient) ListNodes(context.Context, engine.InventoryQueryRequest) ([]inventory.Node, engine.Revision, error) {
	rev, _ := engine.ParseRevision("rev-1")
	return s.nodes, rev, nil
}
func (s stubBundleInvClient) ListHosts(context.Context, engine.InventoryQueryRequest) (out []inventory.Host, rev engine.Revision, err error) {
	return out, rev, nil
}
func (s stubBundleInvClient) ListIdentities(context.Context, engine.InventoryQueryRequest) (out []inventory.Identity, rev engine.Revision, err error) {
	return out, rev, nil
}
func (s stubBundleInvClient) GetNode(context.Context, inventory.NodeID, engine.InventoryQueryRequest) (n inventory.Node, rev engine.Revision, err error) {
	return n, rev, engine.ErrNotFound
}
func (s stubBundleInvClient) GetHost(_ context.Context, id inventory.HostID, _ engine.InventoryQueryRequest) (h inventory.Host, rev engine.Revision, err error) {
	if s.host.IsValid() && s.host.ID().Equal(id) {
		rev, _ = engine.ParseRevision("rev-1")
		return s.host, rev, nil
	}
	return h, rev, engine.ErrNotFound
}
func (s stubBundleInvClient) GetIdentity(context.Context, inventory.IdentityID, engine.InventoryQueryRequest) (id inventory.Identity, rev engine.Revision, err error) {
	return id, rev, engine.ErrNotFound
}

func TestPrepareBundleUpsertRequest_SharedRefPolicyAndLongDerivedID(t *testing.T) {
	defer goleak.VerifyNone(t)

	longIDRaw := "n-" + strings.Repeat("x", 126)
	longNID, err := inventory.ParseNodeID(longIDRaw)
	if err != nil {
		t.Fatalf("ParseNodeID(128B): %v", err)
	}
	hid, _ := inventory.ParseHostID(inventory.FormatBoundedDerivedID("host-", longIDRaw))
	ep, _ := netaddr.ParseEndpoint("10.0.4.1:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	origNode, err := inventory.NewNode(inventory.NodeSpec{
		ID: longNID, HostRef: hid, Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}

	inv := stubBundleInvClient{nodes: []inventory.Node{origNode}, host: host}
	updReq, err := assetresolve.PrepareBundleUpsertRequest(context.Background(), clikit.EngineClients{Inventory: inv}, inv, assetresolve.NodeUpsertDraft{
		RawTargetID: longNID, HasBundle: true, InlineEndpoint: ep,
		HasInlineIdentity: true, InlineUser: user, InlineAuth: auth,
		Proxy: option.NewProxyUnset(),
	}, true)
	if err != nil {
		t.Fatalf("PrepareBundleUpsertRequest(128B inline update): %v", err)
	}
	wantIdentID := inventory.FormatBoundedDerivedID("id-", longIDRaw)
	gotIdent, hasIdent := updReq.Identity.Get()
	if !hasIdent || gotIdent.ID().String() != wantIdentID || updReq.SharedRefPolicy != engine.SharedRefPolicyReject {
		t.Fatalf("内联更新包请求异常: hasIdent=%v ident=%s(want %s) policy=%v", hasIdent, gotIdent.ID(), wantIdentID, updReq.SharedRefPolicy)
	}

	sibID, _ := inventory.ParseNodeID("sib-1")
	idOwn, _ := inventory.ParseIdentityID("id-own")
	idShared, _ := inventory.ParseIdentityID("id-shared")
	identOwn, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOwn, User: user, Auth: auth})
	identShared, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idShared, User: user, Auth: auth})
	hOwnID, _ := inventory.ParseHostID("host-own")
	hOwn, _ := inventory.NewHost(inventory.HostSpec{ID: hOwnID, Endpoint: ep})
	nSelf, _ := inventory.NewNode(inventory.NodeSpec{ID: longNID, HostRef: hOwnID, IdentityRef: algebraic.Some(idOwn), Origin: inventory.NewOriginManaged()})
	nSib, _ := inventory.NewNode(inventory.NodeSpec{ID: sibID, HostRef: hid, IdentityRef: algebraic.Some(idShared), Origin: inventory.NewOriginManaged()})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{host, hOwn},
		Identities: []inventory.Identity{identOwn, identShared},
		Nodes:      []inventory.Node{nSelf, nSib},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	if err := assetresolve.CheckInlineSharedRefConflictInGraph(g, longNID, hOwnID, algebraic.Some(idOwn)); err != nil {
		t.Fatalf("自引用 Host/Identity 应放行，实际=%v", err)
	}
	if err := assetresolve.CheckInlineSharedRefConflictInGraph(g, longNID, hid, algebraic.None[inventory.IdentityID]()); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("兄弟节点共享 Host 应返回 ErrUsage，实际=%v", err)
	}
	if err := assetresolve.CheckInlineSharedRefConflictInGraph(g, longNID, hOwnID, algebraic.Some(idShared)); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("兄弟节点共享 Identity 应返回 ErrUsage，实际=%v", err)
	}
}
