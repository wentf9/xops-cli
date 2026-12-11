package plan

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

func TestPlanForwardAgentDigestIsolationAndIntermediateStrip(t *testing.T) {
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	customPath, err := option.ParseForwardAgent("/run/user/1000/corp-agent.sock")
	if err != nil {
		t.Fatalf("ParseForwardAgent(path) 失败: %v", err)
	}
	customEnv, err := option.ParseForwardAgent("$CORP_SSH_AUTH_SOCK")
	if err != nil {
		t.Fatalf("ParseForwardAgent($ENV) 失败: %v", err)
	}

	hDefault := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth, option.UnsetOptionLayer().WithForwardAgent(true))
	hPath := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth, option.UnsetOptionLayer().WithForwardAgentSpec(customPath))
	hEnv := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth, option.UnsetOptionLayer().WithForwardAgentSpec(customEnv))
	hDisabled := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth, option.UnsetOptionLayer().WithForwardAgent(false))
	hUnset := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth, option.UnsetOptionLayer())

	pDefault := mustSealPlan(t, hDefault)
	pPath := mustSealPlan(t, hPath)
	pEnv := mustSealPlan(t, hEnv)
	pDisabled := mustSealPlan(t, hDisabled)
	pUnset := mustSealPlan(t, hUnset)

	if !pDefault.PlanDigest().Equal(pPath.PlanDigest()) || !pDefault.PlanDigest().Equal(pEnv.PlanDigest()) {
		t.Fatal("ForwardAgent Default 与 CustomPath 在 HopDigest 中必须统一投影为 true 以防连接池碎片化")
	}
	if pDefault.PlanDigest().Equal(pDisabled.PlanDigest()) || !pDisabled.PlanDigest().Equal(pUnset.PlanDigest()) {
		t.Fatal("ForwardAgent 启用与禁用必须严格隔离 HopDigest")
	}

	ep, _ := netaddr.ParseEndpoint("192.0.2.1:22")
	fwdAndFA, err := option.ParseOptionLayer(
		"ForwardAgent /tmp/agent.sock",
		"SendEnv LANG",
	)
	if err != nil {
		t.Fatalf("ParseOptionLayer 失败: %v", err)
	}
	pol, err := option.ResolveEffectivePolicy(
		option.OriginAdHoc, ep, option.UnsetOptionLayer(), option.UnsetOptionLayer(), fwdAndFA, option.UnsetOptionLayer(),
	)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy 失败: %v", err)
	}
	user, _ := option.ParseUsername("jump")
	inter, err := NewIntermediateHopSpecFromAuth(0, "bastion", user, auth, pol)
	if err != nil || inter.Transport().ForwardAgent() || !inter.Transport().SendEnv().IsUnset() {
		t.Fatalf("NewIntermediateHopSpecFromAuth 必须剥离 CustomPath ForwardAgent 与 SendEnv: err=%v fa=%v", err, inter.Transport().ForwardAgent())
	}
	if hPath.StripForIntermediateHop().Transport().ForwardAgent() {
		t.Fatal("StripForIntermediateHop 必须剥离 ForwardAgent")
	}
}

func TestPlanFrozenCanonicalHostAndResolvedEndpoint(t *testing.T) {
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop0Base := mustHopWithOrigin(t, option.OriginManaged, 0, "bastion", "bastion.corp:2222", "jump", auth, option.UnsetOptionLayer())
	hop1Base := mustHopWithOrigin(t, option.OriginAdHoc, 1, "app-01", "app01.corp:22", "deploy", auth, option.UnsetOptionLayer())

	if hop0Base.EffectiveDialEndpoint().String() != "bastion.corp:2222" {
		t.Fatalf("未冻结解析终点时 EffectiveDialEndpoint 应回退 Endpoint，实际=%s", hop0Base.EffectiveDialEndpoint())
	}
	fqdn, err := netaddr.ParseCanonicalHost("bastion.prod.corp.local")
	if err != nil {
		t.Fatalf("ParseCanonicalHost 失败: %v", err)
	}
	resolvedEP, err := netaddr.ParseEndpoint("192.0.2.55:2222")
	if err != nil {
		t.Fatalf("ParseEndpoint 失败: %v", err)
	}
	resolvedV6, err := netaddr.ParseEndpoint("[2001:db8::55]:2222")
	if err != nil {
		t.Fatalf("ParseEndpoint(v6) 失败: %v", err)
	}
	hop0FQDNOnly, err := hop0Base.WithFrozenCanonical(algebraic.Some(fqdn), algebraic.None[netaddr.Endpoint]())
	if err != nil || !hop0FQDNOnly.EffectiveDialEndpoint().Equal(hop0Base.Endpoint()) {
		t.Fatalf("仅冻结 CanonicalHost 失败: err=%v ep=%s", err, hop0FQDNOnly.EffectiveDialEndpoint())
	}
	hop0Frozen, err := hop0Base.WithFrozenCanonical(algebraic.Some(fqdn), algebraic.Some(resolvedEP))
	if err != nil {
		t.Fatalf("WithFrozenCanonical(v4) 失败: %v", err)
	}
	if _, err := hop0Base.WithFrozenCanonical(algebraic.Some(fqdn), algebraic.Some(resolvedV6)); err != nil {
		t.Fatalf("WithFrozenCanonical(v6) 失败: %v", err)
	}
	if !hop0Frozen.EffectiveDialEndpoint().Equal(resolvedEP) {
		t.Fatalf("冻结解析终点后 EffectiveDialEndpoint 应返回解析终点，实际=%s", hop0Frozen.EffectiveDialEndpoint())
	}
	if stripped := hop0Frozen.StripForIntermediateHop(); !stripped.EffectiveDialEndpoint().Equal(resolvedEP) {
		t.Fatal("StripForIntermediateHop 不得丢弃已冻结的 CanonicalHost/ResolvedEndpoint")
	}
	appFQDN, _ := netaddr.ParseCanonicalHost("app01.prod.corp.local")
	appIP, _ := netaddr.ParseEndpoint("192.0.2.66:22")
	if _, err := hop1Base.WithFrozenCanonical(algebraic.Some(appFQDN), algebraic.Some(appIP)); err != nil {
		t.Fatalf("OriginAdHoc 成对冻结失败: %v", err)
	}

	assertFrozenCanonicalCrossFieldRejections(t, auth, hop0Base, fqdn, resolvedEP)
	assertFrozenCanonicalMerkleAndTamper(t, hop0Base, hop0Frozen, hop1Base)
}

func mustHopWithOrigin(t *testing.T, origin option.OriginKind, idx uint32, nodeID, epStr, userStr string, auth inventory.AuthMethod, t1 option.OptionLayer) HopSpec {
	t.Helper()
	ep, err := netaddr.ParseEndpoint(epStr)
	if err != nil {
		t.Fatalf("ParseEndpoint(%q) 失败: %v", epStr, err)
	}
	pol, err := option.ResolveEffectivePolicy(origin, ep, t1, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(%s) 失败: %v", origin, err)
	}
	user, err := option.ParseUsername(userStr)
	if err != nil {
		t.Fatalf("ParseUsername(%q) 失败: %v", userStr, err)
	}
	hop, err := NewHopSpecFromAuth(idx, nodeID, user, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth 失败: %v", err)
	}
	return hop
}

func assertFrozenCanonicalCrossFieldRejections(t *testing.T, auth inventory.AuthMethod, hop0Base HopSpec, fqdn netaddr.CanonicalHost, resolvedEP netaddr.Endpoint) {
	t.Helper()
	if _, err := (HopSpec{}).WithFrozenCanonical(algebraic.None[netaddr.CanonicalHost](), algebraic.None[netaddr.Endpoint]()); !errors.Is(err, ErrInvalidHopSpec) {
		t.Fatalf("零值 HopSpec.WithFrozenCanonical 必须失败关闭，实际=%v", err)
	}
	var zeroHost netaddr.CanonicalHost
	var zeroEP netaddr.Endpoint
	ipHost, _ := netaddr.ParseCanonicalHost("192.0.2.55")
	dnsEP, _ := netaddr.ParseEndpoint("other.dns.host:2222")
	wrongPortEP, _ := netaddr.ParseEndpoint("192.0.2.55:22")

	hopManaged := mustHop(t, 0, "managed-01", "bastion.corp:2222", "jump", auth, option.UnsetOptionLayer())
	if frozenManaged, err := hopManaged.WithFrozenCanonical(
		algebraic.Some(fqdn),
		algebraic.Some(resolvedEP),
	); err != nil || !frozenManaged.IsValid() || !frozenManaged.EffectiveDialEndpoint().Equal(resolvedEP) {
		t.Fatalf("OriginManaged 合法冻结 CanonicalHost+ResolvedEndpoint 应通过，实际 err=%v", err)
	}
	if _, err := hopManaged.WithFrozenCanonical(algebraic.None[netaddr.CanonicalHost](), algebraic.Some(resolvedEP)); !errors.Is(err, ErrInvalidHopSpec) {
		t.Fatalf("OriginManaged 孤立 ResolvedEndpoint 必须拒绝，实际=%v", err)
	}
	if _, err := hopManaged.WithFrozenCanonical(algebraic.None[netaddr.CanonicalHost](), algebraic.None[netaddr.Endpoint]()); err != nil {
		t.Fatalf("OriginManaged 空冻结调用应保持合法，实际=%v", err)
	}

	badPairs := []struct {
		name string
		ch   algebraic.Option[netaddr.CanonicalHost]
		re   algebraic.Option[netaddr.Endpoint]
	}{
		{"zero CanonicalHost", algebraic.Some(zeroHost), algebraic.None[netaddr.Endpoint]()},
		{"zero ResolvedEndpoint", algebraic.Some(fqdn), algebraic.Some(zeroEP)},
		{"IP CanonicalHost", algebraic.Some(ipHost), algebraic.None[netaddr.Endpoint]()},
		{"orphaned ResolvedEndpoint", algebraic.None[netaddr.CanonicalHost](), algebraic.Some(resolvedEP)},
		{"DNS ResolvedEndpoint", algebraic.Some(fqdn), algebraic.Some(dnsEP)},
		{"port drift ResolvedEndpoint", algebraic.Some(fqdn), algebraic.Some(wrongPortEP)},
	}
	for _, tc := range badPairs {
		if _, err := hop0Base.WithFrozenCanonical(tc.ch, tc.re); !errors.Is(err, ErrInvalidHopSpec) {
			t.Fatalf("WithFrozenCanonical(%s) 必须拒绝，实际=%v", tc.name, err)
		}
		badIn := HopSpecInput{
			HopIndex: hop0Base.HopIndex(), NodeID: hop0Base.NodeID(), Origin: hop0Base.Origin(),
			Endpoint: hop0Base.Endpoint(), OriginalHost: hop0Base.OriginalHost(),
			CanonicalHost: tc.ch, ResolvedEndpoint: tc.re,
			Username: hop0Base.Username(), Auth: hop0Base.Auth(), Transport: hop0Base.Transport(),
		}
		if _, err := NewHopSpec(badIn); !errors.Is(err, ErrInvalidHopSpec) {
			t.Fatalf("NewHopSpec(%s) 必须拒绝，实际=%v", tc.name, err)
		}
		forged := hop0Base
		forged.canonicalHost, forged.resolvedEndpoint = tc.ch, tc.re
		if forged.IsValid() {
			t.Fatalf("直接篡改结构体字段(%s) 后 IsValid() 必须返回 false", tc.name)
		}
	}
	assertFrozenCanonicalIPLiteralEndpointRejections(t, auth, fqdn, resolvedEP)
	assertFrozenCanonicalJSONRejections(t, hop0Base, fqdn, resolvedEP)
}

func assertFrozenCanonicalIPLiteralEndpointRejections(t *testing.T, auth inventory.AuthMethod, fqdn netaddr.CanonicalHost, resolvedEP netaddr.Endpoint) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		ep     string
		origin option.OriginKind
	}{
		{"IPv4 OriginManaged", "192.0.2.55:2222", option.OriginManaged},
		{"IPv6 OriginManaged", "[2001:db8::55]:2222", option.OriginManaged},
		{"IPv4 OriginAdHoc", "198.51.100.9:2222", option.OriginAdHoc},
	} {
		hopIP := mustHopWithOrigin(t, tc.origin, 0, "ip-node", tc.ep, "jump", auth, option.UnsetOptionLayer())
		if _, err := hopIP.WithFrozenCanonical(algebraic.None[netaddr.CanonicalHost](), algebraic.None[netaddr.Endpoint]()); err != nil {
			t.Fatalf("%s 空冻结调用应保持合法，实际=%v", tc.name, err)
		}
		combos := []struct {
			label string
			ch    algebraic.Option[netaddr.CanonicalHost]
			re    algebraic.Option[netaddr.Endpoint]
		}{
			{"CanonicalHost only", algebraic.Some(fqdn), algebraic.None[netaddr.Endpoint]()},
			{"CanonicalHost+ResolvedEndpoint", algebraic.Some(fqdn), algebraic.Some(resolvedEP)},
			{"ResolvedEndpoint only", algebraic.None[netaddr.CanonicalHost](), algebraic.Some(resolvedEP)},
		}
		for _, cb := range combos {
			if _, err := hopIP.WithFrozenCanonical(cb.ch, cb.re); !errors.Is(err, ErrInvalidHopSpec) {
				t.Fatalf("%s WithFrozenCanonical(%s) 必须拒绝，实际=%v", tc.name, cb.label, err)
			}
			badIn := HopSpecInput{
				HopIndex: hopIP.HopIndex(), NodeID: hopIP.NodeID(), Origin: hopIP.Origin(),
				Endpoint: hopIP.Endpoint(), OriginalHost: hopIP.OriginalHost(),
				CanonicalHost: cb.ch, ResolvedEndpoint: cb.re,
				Username: hopIP.Username(), Auth: hopIP.Auth(), Transport: hopIP.Transport(),
			}
			if _, err := NewHopSpec(badIn); !errors.Is(err, ErrInvalidHopSpec) {
				t.Fatalf("%s NewHopSpec(%s) 必须拒绝，实际=%v", tc.name, cb.label, err)
			}
			forged := hopIP
			forged.canonicalHost, forged.resolvedEndpoint = cb.ch, cb.re
			if forged.IsValid() {
				t.Fatalf("%s 篡改结构体字段(%s) 后 IsValid() 必须返回 false", tc.name, cb.label)
			}
		}
	}
}

func assertFrozenCanonicalJSONRejections(t *testing.T, hop0Base HopSpec, fqdn netaddr.CanonicalHost, resolvedEP netaddr.Endpoint) {
	t.Helper()
	hopFrozen, err := hop0Base.WithFrozenCanonical(algebraic.Some(fqdn), algebraic.Some(resolvedEP))
	if err != nil {
		t.Fatalf("WithFrozenCanonical 失败: %v", err)
	}
	raw, err := jsonv2.Marshal(hopFrozen, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal HopSpec 失败: %v", err)
	}
	tampers := []struct {
		name string
		old  string
		new  string
	}{
		{"IP CanonicalHost", `"canonical_host":"bastion.prod.corp.local"`, `"canonical_host":"192.0.2.55"`},
		{"IP Literal Endpoint with Frozen", `"endpoint":"bastion.corp:2222"`, `"endpoint":"192.0.2.55:2222"`},
		{"DNS ResolvedEndpoint", `"resolved_endpoint":"192.0.2.55:2222"`, `"resolved_endpoint":"other.dns.host:2222"`},
		{"Port drift ResolvedEndpoint", `"resolved_endpoint":"192.0.2.55:2222"`, `"resolved_endpoint":"192.0.2.55:22"`},
		{"Orphaned ResolvedEndpoint", `"canonical_host":"bastion.prod.corp.local",`, ``},
	}
	for _, tc := range tampers {
		mutated := strings.Replace(string(raw), tc.old, tc.new, 1)
		if mutated == string(raw) {
			t.Fatalf("JSON 篡改测试未命中 %s", tc.name)
		}
		var dst HopSpec
		if err := jsonv2.Unmarshal([]byte(mutated), &dst); !errors.Is(err, ErrInvalidHopSpec) || dst.IsValid() {
			t.Fatalf("HopSpec JSON 篡改(%s) 期望 ErrInvalidHopSpec 且归零，实际 err=%v valid=%v", tc.name, err, dst.IsValid())
		}
	}
}

func assertFrozenCanonicalMerkleAndTamper(t *testing.T, hop0Base, hop0Frozen, hop1Base HopSpec) {
	t.Helper()
	pBase := mustSealPlan(t, hop0Base, hop1Base)
	pFrozen := mustSealPlan(t, hop0Frozen, hop1Base)
	hdBase0, _ := pBase.HopDigestAt(0)
	hdBase1, _ := pBase.HopDigestAt(1)
	hdFroz0, _ := pFrozen.HopDigestAt(0)
	hdFroz1, _ := pFrozen.HopDigestAt(1)
	if hdBase0.Equal(hdFroz0) || hdBase1.Equal(hdFroz1) || pBase.PlanDigest().Equal(pFrozen.PlanDigest()) {
		t.Fatal("冻结 CanonicalHost/ResolvedEndpoint 变更必须级联刷新上下游 Merkle 摘要与 PlanDigest")
	}

	raw, err := pFrozen.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON 失败: %v", err)
	}
	var rt SealedConnectionPlan
	if err := jsonv2.Unmarshal(raw, &rt); err != nil || !rt.Equal(pFrozen) {
		t.Fatalf("含冻结规范化字段的 SealedConnectionPlan JSON 往返失败: err=%v", err)
	}
	for _, repl := range [][2]string{
		{"bastion.prod.corp.local", "evil.prod.corp.local"},
		{"192.0.2.55:2222", "192.0.2.99:2222"},
	} {
		tampered := strings.Replace(string(raw), repl[0], repl[1], 1)
		if tampered == string(raw) {
			t.Fatalf("测试夹具未命中替换目标 %q", repl[0])
		}
		var bad SealedConnectionPlan
		if err := jsonv2.Unmarshal([]byte(tampered), &bad); !errors.Is(err, ErrTamperedPlanDigest) {
			t.Fatalf("篡改 %s 期望 ErrTamperedPlanDigest，实际=%v", repl[0], err)
		}
	}
}

func TestPlanLocalCommandTunnelTokenAndAuthAgentFilterDigest(t *testing.T) {
	fp, err := inventory.ParseKeyFingerprint("SHA256:" + strings.Repeat("A", 43))
	if err != nil {
		t.Fatalf("ParseKeyFingerprint 失败: %v", err)
	}
	authPlain, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	authFiltered, err := inventory.NewAuthAgentWithFilter(algebraic.None[inventory.AgentSpec](), []inventory.KeyFingerprint{fp}, true)
	if err != nil {
		t.Fatalf("NewAuthAgentWithFilter 失败: %v", err)
	}
	lc, err := option.NewLocalSanitizedCmd("ip addr add 10.9.0.2/30 dev %T")
	if err != nil {
		t.Fatalf("NewLocalSanitizedCmd(%%T) 失败: %v", err)
	}
	layer := option.UnsetOptionLayer().WithPermitLocalCommand(true).WithLocalCommand(lc)

	hopPlain := mustHop(t, 0, "vpn-gw", "192.0.2.20:22", "netops", authPlain, layer)
	hopFiltered := mustHop(t, 0, "vpn-gw", "192.0.2.20:22", "netops", authFiltered, layer)

	pPlain := mustSealPlan(t, hopPlain)
	pFiltered := mustSealPlan(t, hopFiltered)
	if pPlain.PlanDigest().Equal(pFiltered.PlanDigest()) {
		t.Fatal("B1 AuthAgent 指纹过滤变更必须刷新 HopSpec.AuthDigest 与 PlanDigest")
	}

	raw, err := pFiltered.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON 失败: %v", err)
	}
	var rt SealedConnectionPlan
	if err := jsonv2.Unmarshal(raw, &rt); err != nil || !rt.Equal(pFiltered) {
		t.Fatalf("含 LocalCommand %%T 与 B1 AuthAgent 过滤的 SealedConnectionPlan 往返失败: err=%v", err)
	}
	gotHop, ok := rt.HopAt(0)
	if !ok {
		t.Fatal("HopAt(0) 失败")
	}
	gotLC, hasLC := gotHop.Transport().LocalCommand().Get()
	if !hasLC || gotLC.String() != lc.String() {
		t.Fatalf("LocalCommand %%T 往返后失真: has=%v got=%q", hasLC, gotLC.String())
	}
	tpRaw, err := jsonv2.Marshal(gotHop.Transport(), jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal TransportPolicySpec 失败: %v", err)
	}
	for _, badCmd := range []string{"/bin/%T arg", "echo %z"} {
		mut := strings.Replace(string(tpRaw), lc.String(), badCmd, 1)
		var badTP TransportPolicySpec
		if err := jsonv2.Unmarshal([]byte(mut), &badTP); !errors.Is(err, ErrInvalidTransportPolicy) || !errors.Is(err, option.ErrInvalidOption) || errors.Is(err, option.ErrInvalidProxyRoute) {
			t.Fatalf("TransportPolicySpec JSON(%q) 应返回 ErrInvalidTransportPolicy+ErrInvalidOption，实际=%v", badCmd, err)
		}
	}
}

func mustPlanTestAuth(t *testing.T) inventory.AuthMethod {
	t.Helper()
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	return auth
}

func assertPlanJSONRoundTrip(t *testing.T, p SealedConnectionPlan) {
	t.Helper()
	raw, err := p.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	var decoded SealedConnectionPlan
	if err := jsonv2.Unmarshal(raw, &decoded); err != nil || !decoded.Equal(p) {
		t.Fatalf("JSON 防篡改往返校验失败: err=%v", err)
	}
}

func mustControlPathHelper(t *testing.T, raw string) option.ControlPathSpec {
	t.Helper()
	cp, err := option.ParseControlPath(raw)
	if err != nil {
		t.Fatalf("ParseControlPath(%q): %v", raw, err)
	}
	return cp
}

func TestSealedConnectionPlan_WithoutLeafControlPolicy(t *testing.T) {
	auth := mustPlanTestAuth(t)
	persist, err := option.TimeoutControlPersist(algebraic.FromStdDuration(60 * time.Second))
	if err != nil {
		t.Fatalf("TimeoutControlPersist: %v", err)
	}
	jumpLayer := option.UnsetOptionLayer().WithControlPolicy(
		option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(mustControlPathHelper(t, "/tmp/xops-jump-%C.sock")).WithPersist(persist),
	)
	leafMuxLayer := option.UnsetOptionLayer().
		WithForwardAgent(true).
		WithControlPolicy(option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(mustControlPathHelper(t, "/tmp/xops-leaf-%C.sock")).WithPersist(persist))

	hop0 := mustHop(t, 0, "bastion-01", "192.0.2.1:22", "bastion", auth, jumpLayer)
	muxPlan := mustSealPlan(t, hop0, mustHop(t, 1, "app-01", "192.0.2.10:22", "app", auth, leafMuxLayer))
	directPlan := mustSealPlan(t, hop0, mustHop(t, 1, "app-01", "192.0.2.10:22", "app", auth, option.UnsetOptionLayer().WithForwardAgent(true)))

	stripped, err := muxPlan.WithoutLeafControlPolicy()
	if err != nil {
		t.Fatalf("WithoutLeafControlPolicy: %v", err)
	}
	assertStrippedLeafControl(t, muxPlan, directPlan, stripped)
	assertPlanJSONRoundTrip(t, stripped)

	var zero SealedConnectionPlan
	if _, err := zero.WithoutLeafControlPolicy(); !errors.Is(err, ErrInvalidConnectionPlan) {
		t.Fatalf("零值 WithoutLeafControlPolicy 应返回 ErrInvalidConnectionPlan，实际=%v", err)
	}
}

func assertStrippedLeafControl(t *testing.T, muxPlan, directPlan, stripped SealedConnectionPlan) {
	t.Helper()
	origH0, _ := muxPlan.HopAt(0)
	gotH0, _ := stripped.HopAt(0)
	origD0, _ := muxPlan.HopDigestAt(0)
	gotD0, _ := stripped.HopDigestAt(0)
	if !gotH0.Equal(origH0) || !gotD0.Equal(origD0) || !gotH0.Transport().ControlPolicy().IsEnabled() {
		t.Fatalf("中间跳规格或 HopDigest 发生漂移: gotH0=%v gotD0=%v", gotH0, gotD0)
	}
	leaf, _ := stripped.Target()
	if leaf.Transport().ControlPolicy().IsEnabled() || leaf.Transport().ControlPolicy().Master() != option.ControlMasterNo {
		t.Fatalf("末跳 ControlPolicy 应已剥离为默认禁用态，实际=%+v", leaf.Transport().ControlPolicy())
	}
	if !leaf.Transport().ForwardAgent() {
		t.Fatal("WithoutLeafControlPolicy 不得误剥离末跳 ForwardAgent")
	}
	if !stripped.Equal(directPlan) || !stripped.PlanDigest().Equal(directPlan.PlanDigest()) || stripped.PlanDigest().Equal(muxPlan.PlanDigest()) {
		t.Fatal("WithoutLeafControlPolicy 产物摘要与直连计划不匹配")
	}
	if again, err := stripped.WithoutLeafControlPolicy(); err != nil || !again.Equal(stripped) {
		t.Fatalf("WithoutLeafControlPolicy 应幂等: err=%v", err)
	}
}

func TestSealedConnectionPlan_WithoutForwardAgent(t *testing.T) {
	auth := mustPlanTestAuth(t)
	idAgent, err := option.ParseIdentityAgent("/run/auth-only.sock")
	if err != nil {
		t.Fatalf("ParseIdentityAgent: %v", err)
	}
	hop0 := mustHop(t, 0, "bastion-01", "192.0.2.1:22", "bastion", auth, option.UnsetOptionLayer().WithForwardAgent(true))
	faPlan := mustSealPlan(t, hop0, mustHop(t, 1, "app-01", "192.0.2.10:22", "app", auth, option.UnsetOptionLayer().WithForwardAgent(true).WithIdentityAgent(idAgent)))
	noFAPlan := mustSealPlan(t, hop0, mustHop(t, 1, "app-01", "192.0.2.10:22", "app", auth, option.UnsetOptionLayer().WithForwardAgent(false).WithIdentityAgent(idAgent)))

	clipped, err := faPlan.WithoutForwardAgent()
	if err != nil {
		t.Fatalf("WithoutForwardAgent: %v", err)
	}
	assertStrippedForwardAgent(t, faPlan, noFAPlan, clipped, idAgent)
	assertPlanJSONRoundTrip(t, clipped)

	var zero SealedConnectionPlan
	if _, err := zero.WithoutForwardAgent(); !errors.Is(err, ErrInvalidConnectionPlan) {
		t.Fatalf("零值 WithoutForwardAgent 应返回 ErrInvalidConnectionPlan，实际=%v", err)
	}
}

func assertStrippedForwardAgent(t *testing.T, faPlan, noFAPlan, clipped SealedConnectionPlan, idAgent option.IdentityAgentSpec) {
	t.Helper()
	origD0, _ := faPlan.HopDigestAt(0)
	gotD0, _ := clipped.HopDigestAt(0)
	if !gotD0.Equal(origD0) {
		t.Fatal("WithoutForwardAgent 不应改变中间跳 HopDigest")
	}
	for i, h := range clipped.HopSlice() {
		if h.Transport().ForwardAgent() {
			t.Fatalf("跳板 %d ForwardAgent 必须为 false", i)
		}
	}
	leaf, _ := clipped.Target()
	if gotIA, hasIA := leaf.Transport().IdentityAgent().Get(); !hasIA || !gotIA.Equal(idAgent) {
		t.Fatalf("WithoutForwardAgent 必须保留 IdentityAgent，实际=%v", leaf.Transport().IdentityAgent())
	}
	if !clipped.Equal(noFAPlan) || !clipped.PlanDigest().Equal(noFAPlan.PlanDigest()) || clipped.PlanDigest().Equal(faPlan.PlanDigest()) {
		t.Fatal("WithoutForwardAgent 产物摘要与无 ForwardAgent 计划不匹配")
	}
}
