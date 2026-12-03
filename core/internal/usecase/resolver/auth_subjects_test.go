package resolver_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
)

func buildAuthSubjectsTestGraph(t *testing.T) inventory.Graph {
	t.Helper()
	hSharedID, _ := inventory.ParseHostID("h-shared")
	hSharedAl, _ := inventory.ParseAlias("vip-10")
	epShared, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	hShared, _ := inventory.NewHost(inventory.HostSpec{ID: hSharedID, Endpoint: epShared, Aliases: []inventory.Alias{hSharedAl}})

	hPort2222ID, _ := inventory.ParseHostID("h-p2222")
	ep2222, _ := netaddr.ParseEndpoint("10.0.0.1:2222")
	hPort2222, _ := inventory.NewHost(inventory.HostSpec{ID: hPort2222ID, Endpoint: ep2222})

	hV6ID, _ := inventory.ParseHostID("h-v6")
	epV6, _ := netaddr.ParseEndpoint("[2001:db8::1]:22")
	hV6, _ := inventory.NewHost(inventory.HostSpec{ID: hV6ID, Endpoint: epV6})

	hDNSID, _ := inventory.ParseHostID("h-dns")
	epDNS, _ := netaddr.ParseEndpoint("prod.example.com:2222")
	hDNS, _ := inventory.NewHost(inventory.HostSpec{ID: hDNSID, Endpoint: epDNS})

	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idOps, _ := inventory.ParseIdentityID("id-ops")
	uOps, _ := option.ParseUsername("ops")
	identOps, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOps, User: uOps, Auth: auth})

	idRoot, _ := inventory.ParseIdentityID("id-root")
	uRoot, _ := option.ParseUsername("root")
	identRoot, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idRoot, User: uRoot, Auth: auth})

	// prod-broken 经 db-root 跳板且在离线反查时绝不水化即可直接命中。
	jumpHop, err := option.ParseProxyJump("db-root")
	if err != nil {
		t.Fatalf("ParseProxyJump: %v", err)
	}
	pbAl, _ := inventory.ParseAlias("pb")
	nBrokenID, _ := inventory.ParseNodeID("prod-broken")
	nBroken, err := inventory.NewNode(inventory.NodeSpec{
		ID: nBrokenID, HostRef: hDNSID, IdentityRef: algebraic.Some(idOps),
		Aliases: []inventory.Alias{pbAl},
		Proxy:   jumpHop,
		Origin:  inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(prod-broken): %v", err)
	}

	nDBRootID, _ := inventory.ParseNodeID("db-root")
	nDBRoot, _ := inventory.NewNode(inventory.NodeSpec{ID: nDBRootID, HostRef: hSharedID, IdentityRef: algebraic.Some(idRoot), Origin: inventory.NewOriginManaged()})
	nDBOpsID, _ := inventory.ParseNodeID("db-ops")
	nDBOps, _ := inventory.NewNode(inventory.NodeSpec{ID: nDBOpsID, HostRef: hSharedID, IdentityRef: algebraic.Some(idOps), Origin: inventory.NewOriginManaged()})
	nAltPortID, _ := inventory.ParseNodeID("app-2222")
	nAltPort, _ := inventory.NewNode(inventory.NodeSpec{ID: nAltPortID, HostRef: hPort2222ID, IdentityRef: algebraic.Some(idOps), Origin: inventory.NewOriginManaged()})
	nV6ID, _ := inventory.ParseNodeID("prod-v6")
	nV6, _ := inventory.NewNode(inventory.NodeSpec{ID: nV6ID, HostRef: hV6ID, IdentityRef: algebraic.Some(idOps), Origin: inventory.NewOriginManaged()})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{hShared, hPort2222, hV6, hDNS},
		Identities: []inventory.Identity{identOps, identRoot},
		Nodes:      []inventory.Node{nBroken, nDBRoot, nDBOps, nAltPort, nV6},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

// TestResolveTargetAuthSubjects_ManagedZeroHydrationAndPortSeparation 验证离线目标反查：
// 1) 零值失效契约；2) 损坏托管节点零水化短路命中（Node ID/Alias + managed:/user@/:port）；
// 3) Host ID/Alias 与 CanonicalHost Endpoint（含端口隔离、IPv6 压缩与大写域名）全量收集关联托管节点。
func TestResolveTargetAuthSubjects_ManagedZeroHydrationAndPortSeparation(t *testing.T) {
	var zero resolver.TargetAuthResolution
	if zero.IsValid() || !zero.IsZero() || zero.Kind() != resolver.TargetAuthSubjectInvalid || zero.PrimaryID() != "" || zero.Subjects() != nil {
		t.Fatalf("零值 TargetAuthResolution 须 fail-closed 无效: %+v", zero)
	}
	var zeroKind resolver.TargetAuthSubjectKind
	if zeroKind.IsValid() || !zeroKind.IsZero() {
		t.Fatal("零值 TargetAuthSubjectKind 须无效")
	}

	g := buildAuthSubjectsTestGraph(t)
	singleCases := []struct {
		raw    string
		wantID string
	}{
		{"pb", "prod-broken"},
		{"  pb  ", "prod-broken"},
		{"managed:pb", "prod-broken"},
		{"MANAGED:ops@pb:2222", "prod-broken"},
		{"PROD.EXAMPLE.COM:2222", "prod-broken"},
		{"ops@PROD.EXAMPLE.COM:2222", "prod-broken"},
		{"10.0.0.1:2222", "app-2222"},
		{"[2001:0db8:0000::0001]:22", "prod-v6"},
		{"2001:0db8::1", "prod-v6"},
		{"root@[2001:0DB8::1]:22", "prod-v6"},
	}
	for _, tc := range singleCases {
		res := resolver.ResolveTargetAuthSubjects(g, tc.raw)
		if !res.IsValid() || res.Kind() != resolver.TargetAuthSubjectManagedSingle || res.PrimaryID() != tc.wantID || !slices.Equal(res.Subjects(), []string{tc.wantID}) {
			t.Fatalf("ResolveTargetAuthSubjects(%q) 失配: valid=%v kind=%s primary=%q subjects=%v", tc.raw, res.IsValid(), res.Kind(), res.PrimaryID(), res.Subjects())
		}
	}

	multiCases := []string{"h-shared", "vip-10", "ops@vip-10:2222", "10.0.0.1", "10.0.0.1:22", "ops@10.0.0.1:22"}
	for _, raw := range multiCases {
		res := resolver.ResolveTargetAuthSubjects(g, raw)
		want := []string{"db-ops", "db-root"}
		if !res.IsValid() || res.Kind() != resolver.TargetAuthSubjectManagedMultiple || res.PrimaryID() != "" || !slices.Equal(res.Subjects(), want) {
			t.Fatalf("ResolveTargetAuthSubjects(%q) 期望 ManagedMultiple(%v)，实际 kind=%s primary=%q subjects=%v", raw, want, res.Kind(), res.PrimaryID(), res.Subjects())
		}
		// 验证防御性拷贝。
		got := res.Subjects()
		got[0] = "tampered"
		if res.Subjects()[0] != "db-ops" {
			t.Fatal("Subjects() 必须返回防御性拷贝")
		}
	}
}

// TestResolveTargetAuthSubjects_NonManagedAndInvalidRejects 验证未命中托管节点时的非托管主体归约（去包装/小写/IPv6 压缩）
// 以及畸形、控制字符、Bidi Cf、超长与非法端口输入的严格失败关闭。
func TestResolveTargetAuthSubjects_NonManagedAndInvalidRejects(t *testing.T) {
	g := buildAuthSubjectsTestGraph(t)

	// 未命中端口 9999 的 10.0.0.1:9999 退化为非托管主体 10.0.0.1（不误撞 10.0.0.1:22）。
	resUnmatchedPort := resolver.ResolveTargetAuthSubjects(g, "10.0.0.1:9999")
	if !resUnmatchedPort.IsValid() || resUnmatchedPort.Kind() != resolver.TargetAuthSubjectNonManaged || resUnmatchedPort.PrimaryID() != "10.0.0.1" || !slices.Equal(resUnmatchedPort.Subjects(), []string{"10.0.0.1"}) {
		t.Fatalf("10.0.0.1:9999 期望 NonManaged(10.0.0.1)，实际 kind=%s primary=%q subjects=%v", resUnmatchedPort.Kind(), resUnmatchedPort.PrimaryID(), resUnmatchedPort.Subjects())
	}

	// 大写域名 + 端口剥离 -> 规范小写为主，同时保留原始大小写主体。
	var emptyGraph inventory.Graph
	resUpper := resolver.ResolveTargetAuthSubjects(emptyGraph, "ops@EDGE.PROD.INTERNAL:2222")
	if !resUpper.IsValid() || resUpper.Kind() != resolver.TargetAuthSubjectNonManaged || resUpper.PrimaryID() != "edge.prod.internal" {
		t.Fatalf("大写域名非托管归约失配: kind=%s primary=%q subjects=%v", resUpper.Kind(), resUpper.PrimaryID(), resUpper.Subjects())
	}
	if !slices.Contains(resUpper.Subjects(), "edge.prod.internal") || !slices.Contains(resUpper.Subjects(), "EDGE.PROD.INTERNAL") {
		t.Fatalf("大写域名非托管主体集不完整: %v", resUpper.Subjects())
	}

	// 压缩 IPv6 归约。
	resV6 := resolver.ResolveTargetAuthSubjects(emptyGraph, "root@[2001:0db8:0000::0009]:2222")
	if !resV6.IsValid() || resV6.Kind() != resolver.TargetAuthSubjectNonManaged || resV6.PrimaryID() != "2001:db8::9" || !slices.Contains(resV6.Subjects(), "2001:db8::9") {
		t.Fatalf("IPv6 非托管归约失配: kind=%s primary=%q subjects=%v", resV6.Kind(), resV6.PrimaryID(), resV6.Subjects())
	}

	// 非法/畸形/超长输入全部返回无效零值。
	invalidInputs := []string{
		"", "   ", "bad target", "bad\x00target", "bad\ntarget", "bad\u202etarget",
		string([]byte{0xff, 0xfe}), "managed:", "root@", "@host", "a@b@c",
		"[::1", "host]", "host:0", "host:022", "host:99999", "[2001:db8::1]:99999",
		strings.Repeat("a", 130),
	}
	for _, raw := range invalidInputs {
		if res := resolver.ResolveTargetAuthSubjects(g, raw); res.IsValid() || res.Kind() != resolver.TargetAuthSubjectInvalid {
			t.Fatalf("非法输入 %q 期望 TargetAuthSubjectInvalid，实际 kind=%s primary=%q subjects=%v", raw, res.Kind(), res.PrimaryID(), res.Subjects())
		}
	}
}

// TestResolveAssetRef_StrictWhitespaceSymmetry 验证根因五：ResolveAssetRef 严禁静默裁剪首尾空白，
// 空串与首尾空白在全部 4 类资产命名空间下均对称返回 ErrInvalidRequest（绝不降级为 ErrAssetNotFound 或误命中）。
func TestResolveAssetRef_StrictWhitespaceSymmetry(t *testing.T) {
	g := buildTestGraph(t)
	kinds := []resolver.AssetKind{
		resolver.AssetKindNode,
		resolver.AssetKindHost,
		resolver.AssetKindIdentity,
		resolver.AssetKindProfile,
	}
	badInputs := []string{"", " ", "  ", " web-1", "web-1 ", " web-alias ", "\tvip-10", "id-ops\n"}
	for _, kind := range kinds {
		for _, raw := range badInputs {
			_, err := resolver.ResolveAssetRef(g, kind, raw)
			if !errors.Is(err, resolver.ErrInvalidRequest) {
				t.Fatalf("ResolveAssetRef(%s, %q) 期望 ErrInvalidRequest，实际=%v", kind, raw, err)
			}
		}
	}
}

// TestResolvedTargetAndSelectionItem_PolicyBindingCohesion 验证方案一：
// ResolvedTarget 内聚 TargetPolicyBinding，Managed 槽位错配 fail-closed，SelectionItem.TargetBinding 与 PolicySubjects 单源一致。
func TestResolvedTargetAndSelectionItem_PolicyBindingCohesion(t *testing.T) {
	ep, _ := netaddr.ParseEndpoint("10.30.0.5:2222")
	unset := option.UnsetOptionLayer()
	managedPol, _ := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	managedPlan := makeStubPlan(t, "web-1", "ops", "10.30.0.5:2222", option.OriginManaged)

	// Managed 槽位错配时 NewResolvedTarget 严格失败关闭。
	badManaged := resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID: "forged-node", Origin: inventory.NewOriginManaged(), Policy: managedPol, Plan: managedPlan,
	})
	if badManaged.IsValid() || badManaged.PolicyBinding().IsValid() || badManaged.PolicySubjects() != nil {
		t.Fatalf("Managed 槽位错配须返回无效 ResolvedTarget: %+v", badManaged)
	}

	// AdHoc 大写非 22 端口目标完整派生 PolicyBinding 与 PolicySubjects。
	orig, _ := option.ParseOriginalHost("PROD.EDGE.INTERNAL")
	adHocPol, err := option.ResolveEffectivePolicyWithOriginalHost(option.OriginAdHoc, orig, 2222, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicyWithOriginalHost: %v", err)
	}
	uOps, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	adHocHop, _ := plan.NewHopSpecFromAuth(0, "PROD.EDGE.INTERNAL:2222", uOps, auth, adHocPol)
	adHocPlan, _ := plan.SealConnectionPlan(adHocHop)
	adHocOrig, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	rt := resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID: "PROD.EDGE.INTERNAL:2222", Origin: adHocOrig, Policy: adHocPol, Plan: adHocPlan,
	})
	if !rt.IsValid() || !rt.PolicyBinding().IsValid() || !slices.Contains(rt.PolicySubjects(), "prod.edge.internal") {
		t.Fatalf("AdHoc ResolvedTarget.PolicyBinding 失配: valid=%v subjects=%v", rt.IsValid(), rt.PolicySubjects())
	}

	// ResolveSelection 产出的 SelectionItem.TargetBinding 与 PolicySubjects 完全同源。
	var emptyGraph inventory.Graph
	selRes, err := resolver.ResolveSelection(context.Background(), emptyGraph, resolver.SelectionRequest{
		Targets: []string{"PROD.EDGE.INTERNAL:2222"},
	}, func(_ context.Context, _ string, _ option.OptionLayer, _, _ bool) (resolver.ResolvedTargetSummary, error) {
		return rt.ToSelectionSummary("PROD.EDGE.INTERNAL:2222"), nil
	})
	if err != nil || len(selRes.Items()) != 1 {
		t.Fatalf("ResolveSelection(AdHoc) 失败: items=%+v err=%v", selRes.Items(), err)
	}
	item := selRes.Items()[0]
	if !item.TargetBinding.IsValid() || !slices.Equal(item.PolicySubjects, item.TargetBinding.PolicySubjects()) || !slices.Contains(item.PolicySubjects, "prod.edge.internal") {
		t.Fatalf("SelectionItem.TargetBinding 与 PolicySubjects 失配: binding=%+v subjects=%v", item.TargetBinding, item.PolicySubjects)
	}
}
