package inventory

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

func TestValidateAssetIdent_INV_ID1_ForbidsBareIPAndLookalikes(t *testing.T) {
	for _, raw := range []string{"10.0.0.1", "192.0.2.10", "::1", "2001:db8::1", "127.1", "0177.0.0.1", "0x7f.0.0.1", "0x7f000001", "0x7f000001.", "0177", "2130706433", "10.0.0.1.", ".10.0.0.1"} {
		assertBareIPIdentRejected(t, raw)
	}
	for _, nonIP := range []string{"10.0.0.1:22", "cafe:22", ":::", "fe80::1%bad space", "2", "39", "10039"} {
		if IsBareIPLiteral(nonIP) {
			t.Fatalf("IsBareIPLiteral(%q) = true, want false (non-IP)", nonIP)
		}
	}
	for _, badDot := range []string{".leading", "trailing.", "a..b"} {
		if _, err := ParseNodeID(badDot); !errors.Is(err, ErrInvalidID) {
			t.Fatalf("ParseNodeID(%q) = %v, want ErrInvalidID", badDot, err)
		}
	}
	for _, raw := range []string{"2", "39", "10039", "prod-web", "web.example.com", "root-10.0.0.1-10039", "10.0.0.1-10039", "node-7a3c9e1b"} {
		assertValidNonIPIdentAllowed(t, raw)
	}
	// Tag 不受裸 IP 禁令限制，保留点分版本标签兼容性。
	if _, err := ParseTag("10.0.0.1"); err != nil {
		t.Fatalf("ParseTag(10.0.0.1) unexpected error: %v", err)
	}
}

func assertBareIPIdentRejected(t *testing.T, raw string) {
	t.Helper()
	if !IsBareIPLiteral(raw) {
		t.Fatalf("IsBareIPLiteral(%q) = false, want true", raw)
	}
	if _, err := ParseNodeID(raw); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("ParseNodeID(%q) = %v, want ErrInvalidID", raw, err)
	}
	if _, err := ParseHostID(raw); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("ParseHostID(%q) = %v, want ErrInvalidID", raw, err)
	}
	if _, err := ParseIdentityID(raw); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("ParseIdentityID(%q) = %v, want ErrInvalidID", raw, err)
	}
	if _, err := ParseAlias(raw); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("ParseAlias(%q) = %v, want ErrInvalidID", raw, err)
	}
}

func assertValidNonIPIdentAllowed(t *testing.T, raw string) {
	t.Helper()
	if IsBareIPLiteral(raw) {
		t.Fatalf("IsBareIPLiteral(%q) = true, want false", raw)
	}
	if _, err := ParseNodeID(raw); err != nil {
		t.Fatalf("ParseNodeID(%q) unexpected error: %v", raw, err)
	}
	if _, err := ParseAlias(raw); err != nil {
		t.Fatalf("ParseAlias(%q) unexpected error: %v", raw, err)
	}
}

func TestNewNode_StrictSSOTRejectsTargetAndProxyOptions(t *testing.T) {
	nid, _ := ParseNodeID("prod-vm39")
	hid, _ := ParseHostID("h-vm39")
	iid, _ := ParseIdentityID("id-vm39")
	hn, _ := option.ParseHostNameSpec("10.0.0.1")
	u, _ := option.ParseUsername("root")
	pj, _ := option.ParseProxyJump("bastion")

	badLayers := []struct {
		name  string
		layer option.OptionLayer
		field string
	}{
		{"hostname", option.UnsetOptionLayer().WithHostName(hn), "hostname"},
		{"port", option.UnsetOptionLayer().WithPort(10039), "port"},
		{"user", option.UnsetOptionLayer().WithUser(u), "user"},
		{"proxy_jump", option.UnsetOptionLayer().WithProxyRoute(pj), "proxy"},
		{"proxy_disabled", option.UnsetOptionLayer().WithProxyRoute(option.NewProxyDisabled()), "proxy"},
	}
	for _, tc := range badLayers {
		if field, forbidden := tc.layer.FirstNodeForbiddenOptionField(); !forbidden || field != tc.field {
			t.Fatalf("%s: FirstNodeForbiddenOptionField = (%q, %v), want (%q, true)", tc.name, field, forbidden, tc.field)
		}
		if _, err := NewNode(NodeSpec{
			ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Options: tc.layer, Origin: NewOriginManaged(),
		}); !errors.Is(err, ErrInvalidNode) {
			t.Fatalf("%s: NewNode = %v, want ErrInvalidNode", tc.name, err)
		}
	}

	combined := option.UnsetOptionLayer().WithHostName(hn).WithPort(10039).WithUser(u).WithProxyRoute(pj).WithForwardAgent(true)
	cleaned := combined.WithoutEntityTargetAndProxyFields()
	if _, forbidden := cleaned.FirstNodeForbiddenOptionField(); forbidden {
		t.Fatal("WithoutEntityTargetAndProxyFields must strip all forbidden node option fields")
	}
	if !cleaned.ForwardAgent().OrElse(false) {
		t.Fatal("WithoutEntityTargetAndProxyFields must preserve non-target options")
	}
	if !cleaned.Equal(cleaned.WithoutEntityTargetAndProxyFields()) {
		t.Fatal("WithoutEntityTargetAndProxyFields must be idempotent")
	}
	n, err := NewNode(NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Proxy: pj, Options: cleaned, Origin: NewOriginManaged(),
	})
	if err != nil || !option.EqualProxyRoute(n.EffectiveProxy(), n.Proxy()) {
		t.Fatalf("cleaned options NewNode failed: err=%v eff=%v", err, n.EffectiveProxy())
	}
}

func TestDeriveSyncedIDsAndEndpointMismatch(t *testing.T) {
	uRoot, _ := option.ParseUsername("root")
	uOps, _ := option.ParseUsername("ops")
	epOld, _ := netaddr.ParseEndpoint("10.0.0.1:10039")
	epNew, _ := netaddr.ParseEndpoint("10.0.0.2:20022")
	epV6Old, _ := netaddr.ParseEndpoint("[2001:db8::1]:22")
	epV6New, _ := netaddr.ParseEndpoint("[2001:db8::9]:2222")

	cases := []struct {
		cur      string
		oldU     option.Username
		oldEP    netaddr.Endpoint
		newU     option.Username
		newEP    netaddr.Endpoint
		want     string
		wantSync bool
	}{
		{"root-10.0.0.1-10039", uRoot, epOld, uRoot, epNew, "root-10.0.0.2-20022", true},
		{"root_10.0.0.1_10039", uRoot, epOld, uOps, epNew, "ops_10.0.0.2_20022", true},
		{"root-10.0.0.1", uRoot, epOld, uOps, epNew, "ops-10.0.0.2", true},
		{"10.0.0.1-10039", uRoot, epOld, uRoot, epNew, "10.0.0.2-20022", true},
		{"node-10.0.0.1-10039", uRoot, epOld, uRoot, epNew, "node-10.0.0.2-20022", true},
		{"root-2001-db8-1-22", uRoot, epV6Old, uRoot, epV6New, "root-2001-db8-9-2222", true},
		{"root-2001-db8--1-22", uRoot, epV6Old, uRoot, epV6New, "root-2001-db8-9-2222", true},
		{"prod-vm39", uRoot, epOld, uOps, epNew, "", false},
		{"node-7a3c9e1b", uRoot, epOld, uOps, epNew, "", false},
	}
	for _, tc := range cases {
		id, _ := ParseNodeID(tc.cur)
		got, ok := DeriveSyncedNodeID(id, tc.oldU, tc.oldEP, tc.newU, tc.newEP)
		if ok != tc.wantSync || (ok && got.String() != tc.want) {
			t.Fatalf("DeriveSyncedNodeID(%q) = (%q, %v), want (%q, %v)", tc.cur, got, ok, tc.want, tc.wantSync)
		}
	}

	assertHostAndIdentityDerivedSync(t, uRoot, uOps, epOld, epNew)
	assertEndpointMismatchDetection(t, epOld, epNew)
}

func assertHostAndIdentityDerivedSync(t *testing.T, uRoot, uOps option.Username, epOld, epNew netaddr.Endpoint) {
	t.Helper()
	oldNID, _ := ParseNodeID("root-10.0.0.1-10039")
	newNID, _ := ParseNodeID("root-10.0.0.2-20022")
	hid1, _ := ParseHostID("host-root-10.0.0.1-10039")
	if got, ok := DeriveSyncedHostID(hid1, oldNID, newNID, epOld, epNew); !ok || got.String() != "host-root-10.0.0.2-20022" {
		t.Fatalf("DeriveSyncedHostID(host-node) = (%q, %v)", got, ok)
	}
	hid2, _ := ParseHostID("10.0.0.1-10039")
	if got, ok := DeriveSyncedHostID(hid2, oldNID, newNID, epOld, epNew); !ok || got.String() != "10.0.0.2-20022" {
		t.Fatalf("DeriveSyncedHostID(ip-port) = (%q, %v)", got, ok)
	}
	iid1, _ := ParseIdentityID("id-root-10.0.0.1-10039")
	if got, ok := DeriveSyncedIdentityID(iid1, oldNID, newNID, uRoot, epOld, uOps, epNew); !ok || got.String() != "id-root-10.0.0.2-20022" {
		t.Fatalf("DeriveSyncedIdentityID(id-node) = (%q, %v)", got, ok)
	}
	iid2, _ := ParseIdentityID("root-10.0.0.1")
	if got, ok := DeriveSyncedIdentityID(iid2, oldNID, newNID, uRoot, epOld, uOps, epNew); !ok || got.String() != "ops-10.0.0.2" {
		t.Fatalf("DeriveSyncedIdentityID(user-ip) = (%q, %v)", got, ok)
	}
}

func assertEndpointMismatchDetection(t *testing.T, epOld, epNew netaddr.Endpoint) {
	t.Helper()
	uRoot, _ := option.ParseUsername("root")
	uOps, _ := option.ParseUsername("ops")
	idOld, _ := ParseNodeID("root-10.0.0.1-10039")
	if tok, mm := DetectNodeIDEndpointMismatch(idOld, uRoot, epOld); mm {
		t.Fatalf("matching endpoint must not mismatch: tok=%q", tok)
	}
	if tok, mm := DetectNodeIDEndpointMismatch(idOld, uRoot, epNew); !mm || tok != "10.0.0.1" {
		t.Fatalf("stale IP mismatch = (%q, %v), want (10.0.0.1, true)", tok, mm)
	}
	epPortChanged, _ := epOld.WithPort(20022)
	if tok, mm := DetectNodeIDEndpointMismatch(idOld, uRoot, epPortChanged); !mm || tok != "10.0.0.1-10039" {
		t.Fatalf("stale port mismatch = (%q, %v), want (10.0.0.1-10039, true)", tok, mm)
	}
	// 用户名失配与下划线分隔符保真检测。
	if tok, mm := DetectNodeIDEndpointMismatch(idOld, uOps, epOld); !mm || tok != "root" {
		t.Fatalf("stale user mismatch = (%q, %v), want (root, true)", tok, mm)
	}
	idUnderscore, _ := ParseNodeID("root_10.0.0.1_10039")
	if tok, mm := DetectNodeIDEndpointMismatch(idUnderscore, uRoot, epPortChanged); !mm || tok != "10.0.0.1_10039" {
		t.Fatalf("underscore stale port mismatch = (%q, %v), want (10.0.0.1_10039, true)", tok, mm)
	}
	idDisambig, _ := ParseNodeID("root-10.0.0.1-2")
	if tok, mm := DetectNodeIDEndpointMismatch(idDisambig, uRoot, epOld); mm {
		t.Fatalf("small disambiguator suffix -2 must not false-positive: tok=%q", tok)
	}
	assertNoSemanticMismatchFalsePositives(t, uRoot, epOld)
}

func assertNoSemanticMismatchFalsePositives(t *testing.T, uRoot option.Username, epOld netaddr.Endpoint) {
	t.Helper()
	epApp, _ := netaddr.ParseEndpoint("app:22")
	epFQDN, _ := netaddr.ParseEndpoint("api.example.com:22")
	epLoopV6, _ := netaddr.ParseEndpoint("[::1]:22")
	for _, tc := range []struct {
		id string
		ep netaddr.Endpoint
	}{
		{"prod-app", epApp},
		{"prod-app-39", epApp},
		{"prod-10.0.0.1", epOld},
		{"prod-api.example.com", epFQDN},
		{"web-1", epLoopV6},
		{"node-1", epLoopV6},
	} {
		nid, _ := ParseNodeID(tc.id)
		if tok, mm := DetectNodeIDEndpointMismatch(nid, uRoot, tc.ep); mm {
			t.Fatalf("语义名 %q 在端点 %s 上不应误报失配: tok=%q", tc.id, tc.ep, tok)
		}
	}
	// IPv6 ::1 规范化为 ipv6-1，绝不误改 node-1。
	epNewV6, _ := netaddr.ParseEndpoint("[2001:db8::9]:22")
	idNode1, _ := ParseNodeID("node-1")
	if next, ok := DeriveSyncedNodeID(idNode1, uRoot, epLoopV6, uRoot, epNewV6); ok {
		t.Fatalf("node-1 在 ::1 改端点时不得误同步为 %q", next)
	}
	// node-app -> app 未变 host-app 时，仍须回退端点模板派生 host-app2。
	hApp, _ := ParseHostID("host-app")
	epApp2, _ := netaddr.ParseEndpoint("app2:22")
	if got, ok := DeriveSyncedHostID(hApp, mustNodeIDTest(t, "node-app"), mustNodeIDTest(t, "app"), epApp, epApp2); !ok || got.String() != "host-app2" {
		t.Fatalf("DeriveSyncedHostID(node-app->app 端点变更) = (%q, %v), want (host-app2, true)", got, ok)
	}
}

func TestGraph_OriginAdHocParentNodeAndFindAliasRefs(t *testing.T) {
	ep, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	u, _ := option.ParseUsername("root")
	auth, _ := NewAuthAgent(algebraic.None[AgentSpec]())
	h, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h1"), Endpoint: ep})
	id, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "i1"), User: u, Auth: auth})

	bastionID, _ := ParseNodeID("bastion")
	bastionAlias, _ := ParseAlias("gw")
	appID, _ := ParseNodeID("app")
	childID, _ := ParseNodeID("child")
	missingID, _ := ParseNodeID("ghost")

	bastion, _ := NewNode(NodeSpec{
		ID: bastionID, HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()), Aliases: []Alias{bastionAlias}, Origin: NewOriginManaged(),
	})
	pj, _ := option.ParseProxyJump("gw")
	app, _ := NewNode(NodeSpec{
		ID: appID, HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()), Proxy: pj, Origin: NewOriginManaged(),
	})
	childOrig, _ := NewOriginAdHoc(algebraic.Some(bastionID))
	child, _ := NewNode(NodeSpec{
		ID: childID, HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()), Origin: childOrig,
	})

	// 1. 缺失父节点与自指父节点必须被 NewGraph 拒绝。
	badOrigMissing, _ := NewOriginAdHoc(algebraic.Some(missingID))
	badNodeMissing, _ := NewNode(NodeSpec{ID: childID, HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()), Origin: badOrigMissing})
	if _, err := NewGraph(GraphSpec{Hosts: []Host{h}, Identities: []Identity{id}, Nodes: []Node{bastion, badNodeMissing}}); !errors.Is(err, ErrMissingAssetRef) {
		t.Fatalf("missing ParentNode = %v, want ErrMissingAssetRef", err)
	}
	badOrigSelf, _ := NewOriginAdHoc(algebraic.Some(childID))
	badNodeSelf, _ := NewNode(NodeSpec{ID: childID, HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()), Origin: badOrigSelf})
	if _, err := NewGraph(GraphSpec{Hosts: []Host{h}, Identities: []Identity{id}, Nodes: []Node{bastion, badNodeSelf}}); !errors.Is(err, ErrInvalidNodeOrigin) {
		t.Fatalf("self ParentNode = %v, want ErrInvalidNodeOrigin", err)
	}

	// 2. 合法图 FindNodeReferences 覆盖 ProxyJump 与 OriginAdHoc.ParentNode，FindAliasReferences 精准定位别名引用。
	g, err := NewGraph(GraphSpec{Hosts: []Host{h}, Identities: []Identity{id}, Nodes: []Node{bastion, app, child}})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	refs := g.FindNodeReferences(bastionID)
	if len(refs) != 2 {
		t.Fatalf("FindNodeReferences(bastion) = %+v, want 2 refs", refs)
	}
	aliasRefs := g.FindAliasReferences(bastionID, []Alias{bastionAlias})
	if len(aliasRefs) != 1 || !aliasRefs[0].FromNode.Equal(appID) || aliasRefs[0].ViaAlias != "gw" {
		t.Fatalf("FindAliasReferences(gw) = %+v, want [app via gw]", aliasRefs)
	}
	for _, loc := range []AssetRefLocation{
		AssetRefNodeParent, AssetRefGlobalProxyJump, AssetRefNodeProfile,
		AssetRefProfileIdentity, AssetRefProfileProxyJump, AssetRefGraphDefaultIdentity, AssetRefAdHocRuleProfile,
	} {
		parsed, pErr := ParseAssetRefLocation(loc.String())
		if pErr != nil || parsed != loc || !parsed.IsValid() {
			t.Fatalf("AssetRefLocation roundtrip %v failed: parsed=%v err=%v", loc, parsed, pErr)
		}
	}

	assertExternalRefJSONAndEdgeDerives(t, u, ep)
}

func assertExternalRefJSONAndEdgeDerives(t *testing.T, u option.Username, ep netaddr.Endpoint) {
	t.Helper()
	// 3. 外部引用（零值 FromNode + FromExternal）必须正常通过 JSON v2 序列化，不得报错 ErrInvalidID。
	extRef := AssetReference{Location: AssetRefGlobalProxyJump, FromExternal: "options.proxy", Target: "bastion"}
	rawJSON, mErr := jsonv2.Marshal(extRef)
	if mErr != nil || !strings.Contains(string(rawJSON), `"from_external":"options.proxy"`) || strings.Contains(string(rawJSON), `"from_node"`) {
		t.Fatalf("external AssetReference marshal failed: raw=%s err=%v", string(rawJSON), mErr)
	}

	// 4. "::" 规范化主机为空片段时，DeriveSyncedNodeID 不得生成 "root--22"；ident- 前缀与 HopTarget.WithHost 防注入校验。
	epAnyV6, _ := netaddr.ParseEndpoint("[::]:22")
	idRootOld, _ := ParseNodeID("root-10.0.0.1-22")
	if got, ok := DeriveSyncedNodeID(idRootOld, u, ep, u, epAnyV6); ok {
		t.Fatalf("DeriveSyncedNodeID(::) must not synthesize malformed ID %q", got)
	}
	identImp, _ := ParseIdentityID("ident-app")
	if got, ok := DeriveSyncedIdentityID(identImp, mustNodeIDTest(t, "app"), mustNodeIDTest(t, "web"), u, ep, u, ep); !ok || got.String() != "ident-web" {
		t.Fatalf("DeriveSyncedIdentityID(ident-app) = (%q, %v), want (ident-web, true)", got, ok)
	}
	hop, _ := option.ParseHopTarget("bastion")
	for _, badHost := range []string{"attacker@other", "[2001:db8::1]:2222", "\u00a0bastion"} {
		if _, hErr := hop.WithHost(badHost); !errors.Is(hErr, option.ErrInvalidProxyRoute) {
			t.Fatalf("HopTarget.WithHost(%q) = %v, want ErrInvalidProxyRoute", badHost, hErr)
		}
	}
	if numHop, nErr := hop.WithHost("39"); nErr != nil || numHop.Host() != "39" {
		t.Fatalf("HopTarget.WithHost(39) 应放行短数字托管别名: hop=%v err=%v", numHop, nErr)
	}
	var origRT option.OriginalHostSpec
	if uErr := origRT.UnmarshalText([]byte("39")); uErr != nil || origRT.String() != "39" {
		t.Fatalf("OriginalHostSpec.UnmarshalText(39) 应往返成功: orig=%q err=%v", origRT.String(), uErr)
	}
}

func mustNodeIDTest(t *testing.T, s string) NodeID {
	t.Helper()
	id, err := ParseNodeID(s)
	if err != nil {
		t.Fatalf("ParseNodeID(%q): %v", s, err)
	}
	return id
}

func mustHostIDTest(t *testing.T, s string) HostID {
	t.Helper()
	id, err := ParseHostID(s)
	if err != nil {
		t.Fatalf("ParseHostID(%q): %v", s, err)
	}
	return id
}

func mustIdentIDTest(t *testing.T, s string) IdentityID {
	t.Helper()
	id, err := ParseIdentityID(s)
	if err != nil {
		t.Fatalf("ParseIdentityID(%q): %v", s, err)
	}
	return id
}
