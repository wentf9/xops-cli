package assetresolve_test

import (
	"context"
	"errors"
	"slices"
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
	clikit.SessionRunner
	err error
}

func (s stubHostLookup) LookupNode(context.Context, string, engine.InventoryQueryRequest) (n inventory.Node, rev engine.Revision, err error) {
	return n, rev, s.err
}
func (s stubHostLookup) LookupHost(context.Context, string, engine.InventoryQueryRequest) (h inventory.Host, rev engine.Revision, err error) {
	return h, rev, s.err
}
func (s stubHostLookup) RenameNode(context.Context, engine.RenameNodeRequest) (res engine.RenameNodeResult, err error) {
	return res, s.err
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
	gotID, matched, err := assetresolve.ResolveCanonicalHostID(context.Background(), stubHostLookup{err: engine.ErrNotFound}, rawID, true)
	if err != nil || matched || !gotID.Equal(rawID) {
		t.Fatalf("allowNotFound=true 应原样回退至 rawID: id=%s matched=%v err=%v", gotID, matched, err)
	}
	if _, _, err := assetresolve.ResolveCanonicalHostID(context.Background(), stubHostLookup{err: engine.ErrNotFound}, rawID, false); !errors.Is(err, engine.ErrNotFound) {
		t.Fatalf("allowNotFound=false 应传播 ErrNotFound，实际=%v", err)
	}
}

type stubDirectNodeManage struct {
	clikit.SessionRunner
	node inventory.Node
	host inventory.Host
}

func (s stubDirectNodeManage) LookupNode(context.Context, string, engine.InventoryQueryRequest) (inventory.Node, engine.Revision, error) {
	rev, _ := engine.ParseRevision("rev-1")
	return s.node, rev, nil
}
func (s stubDirectNodeManage) LookupHost(context.Context, string, engine.InventoryQueryRequest) (inventory.Host, engine.Revision, error) {
	rev, _ := engine.ParseRevision("rev-1")
	return s.host, rev, nil
}
func (s stubDirectNodeManage) RenameNode(context.Context, engine.RenameNodeRequest) (res engine.RenameNodeResult, err error) {
	return res, nil
}

// TestBuildDirectNodeMutationRequest_AntiErasureAndSharedRefInGraph 验证 ADR-021 R-B6 清单 #8：
//   - 更新节点未显式传 --profile/--identity 时完整保留原节点的 Profiles、可选 IdentityRef、SyncSource 与 Options；
//   - 显式传 --profile 时替换 Profiles 但仍保留 SyncSource 与 Options；
//   - CheckInlineSharedRefConflictInGraph 拦截覆写被 DefaultIdentity 或 Profile 共享引用的身份。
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

	// 1) 未显式指定 --identity / --profile：完整保留 origNode 的 Profiles、IdentityRef(None)、SyncSource、Options。
	req1, err := assetresolve.BuildDirectNodeMutationRequest(context.Background(), runner, assetresolve.NodeUpsertDraft{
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

	// 2) 显式指定 --profile prof-b：替换 Profiles，但仍保留 SyncSource 与 Options。
	req2, err := assetresolve.BuildDirectNodeMutationRequest(context.Background(), runner, assetresolve.NodeUpsertDraft{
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

	// 3) CheckInlineSharedRefConflictInGraph 拦截覆写被 DefaultIdentity 或 Profile 共享引用的身份。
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
