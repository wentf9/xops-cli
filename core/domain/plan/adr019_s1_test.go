package plan

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

// TestPlanForwardAgentDigestIsolationAndIntermediateStrip 验证 A2 ForwardAgent 按启用/禁用隔离 HopDigest 及中间跳剥离。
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

	// 中间跳必须将 CustomPath ForwardAgent 与 Canonicalize* 剥离为禁用态。
	ep, _ := netaddr.ParseEndpoint("192.0.2.1:22")
	canonAndFA, err := option.ParseOptionLayer(
		"ForwardAgent /tmp/agent.sock",
		"CanonicalizeHostname always",
		"CanonicalDomains corp.local",
	)
	if err != nil {
		t.Fatalf("ParseOptionLayer 失败: %v", err)
	}
	pol, err := option.ResolveEffectivePolicy(
		option.OriginOpenSSHVirtual, ep, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), canonAndFA,
	)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy 失败: %v", err)
	}
	user, _ := option.ParseUsername("jump")
	inter, err := NewIntermediateHopSpecFromAuth(0, "bastion", user, auth, pol)
	if err != nil || inter.Transport().ForwardAgent() {
		t.Fatalf("NewIntermediateHopSpecFromAuth 必须剥离 CustomPath ForwardAgent: err=%v fa=%v", err, inter.Transport().ForwardAgent())
	}
	if hPath.StripForIntermediateHop().Transport().ForwardAgent() {
		t.Fatal("StripForIntermediateHop 必须剥离 ForwardAgent")
	}
}

// TestPlanFrozenCanonicalHostAndResolvedEndpoint 验证 E1 冻结规范化 FQDN 与解析终点跨字段安全不变量、Merkle 摘要与 JSON 防篡改。
func TestPlanFrozenCanonicalHostAndResolvedEndpoint(t *testing.T) {
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop0Base := mustHopWithOrigin(t, option.OriginOpenSSHVirtual, 0, "bastion", "bastion.corp:2222", "jump", auth, option.UnsetOptionLayer())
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
	// 仅冻结 CanonicalHost（未钉死 IP）对 OpenSSHVirtual/AdHoc 合法，EffectiveDialEndpoint 回退 Endpoint。
	hop0FQDNOnly, err := hop0Base.WithFrozenCanonical(algebraic.Some(fqdn), algebraic.None[netaddr.Endpoint]())
	if err != nil || !hop0FQDNOnly.EffectiveDialEndpoint().Equal(hop0Base.Endpoint()) {
		t.Fatalf("仅冻结 CanonicalHost 失败: err=%v ep=%s", err, hop0FQDNOnly.EffectiveDialEndpoint())
	}
	// 同端口 IPv4/IPv6 ResolvedEndpoint 成对冻结均合法。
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
	// OriginAdHoc 同样允许同端口成对冻结。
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

func assertFrozenCanonicalCrossFieldRejections(t *testing.T, auth inventory.AuthMethod, hop0Virt HopSpec, fqdn netaddr.CanonicalHost, resolvedEP netaddr.Endpoint) {
	t.Helper()
	if _, err := (HopSpec{}).WithFrozenCanonical(algebraic.None[netaddr.CanonicalHost](), algebraic.None[netaddr.Endpoint]()); !errors.Is(err, ErrInvalidHopSpec) {
		t.Fatalf("零值 HopSpec.WithFrozenCanonical 必须失败关闭，实际=%v", err)
	}
	var zeroHost netaddr.CanonicalHost
	var zeroEP netaddr.Endpoint
	ipHost, _ := netaddr.ParseCanonicalHost("192.0.2.55")
	dnsEP, _ := netaddr.ParseEndpoint("other.dns.host:2222")
	wrongPortEP, _ := netaddr.ParseEndpoint("192.0.2.55:22")

	// (a) OriginManaged 显式节点级规范化后允许合法冻结 (CanonicalHost, ResolvedEndpoint)，并拒绝畸形组合。
	hopManaged := mustHop(t, 0, "managed-01", "bastion.corp:2222", "jump", auth, option.UnsetOptionLayer())
	if frozenManaged, err := hopManaged.WithFrozenCanonical(algebraic.Some(fqdn), algebraic.Some(resolvedEP)); err != nil || !frozenManaged.IsValid() || !frozenManaged.EffectiveDialEndpoint().Equal(resolvedEP) {
		t.Fatalf("OriginManaged 合法冻结 CanonicalHost+ResolvedEndpoint 应通过，实际 err=%v", err)
	}
	if _, err := hopManaged.WithFrozenCanonical(algebraic.None[netaddr.CanonicalHost](), algebraic.Some(resolvedEP)); !errors.Is(err, ErrInvalidHopSpec) {
		t.Fatalf("OriginManaged 孤立 ResolvedEndpoint 必须拒绝，实际=%v", err)
	}
	if _, err := hopManaged.WithFrozenCanonical(algebraic.None[netaddr.CanonicalHost](), algebraic.None[netaddr.Endpoint]()); err != nil {
		t.Fatalf("OriginManaged 空冻结调用应保持合法，实际=%v", err)
	}

	// (b)-(e) 零值、非 DNS CanonicalHost、孤立 ResolvedEndpoint、非 IP ResolvedEndpoint 与端口漂移全部拒绝。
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
		if _, err := hop0Virt.WithFrozenCanonical(tc.ch, tc.re); !errors.Is(err, ErrInvalidHopSpec) {
			t.Fatalf("WithFrozenCanonical(%s) 必须拒绝，实际=%v", tc.name, err)
		}
		badIn := HopSpecInput{
			HopIndex: hop0Virt.HopIndex(), NodeID: hop0Virt.NodeID(), Origin: hop0Virt.Origin(),
			Endpoint: hop0Virt.Endpoint(), OriginalHost: hop0Virt.OriginalHost(),
			CanonicalHost: tc.ch, ResolvedEndpoint: tc.re,
			Username: hop0Virt.Username(), Auth: hop0Virt.Auth(), Transport: hop0Virt.Transport(),
		}
		if _, err := NewHopSpec(badIn); !errors.Is(err, ErrInvalidHopSpec) {
			t.Fatalf("NewHopSpec(%s) 必须拒绝，实际=%v", tc.name, err)
		}
		forged := hop0Virt
		forged.canonicalHost, forged.resolvedEndpoint = tc.ch, tc.re
		if forged.IsValid() {
			t.Fatalf("直接篡改结构体字段(%s) 后 IsValid() 必须返回 false", tc.name)
		}
	}
	assertFrozenCanonicalIPLiteralEndpointRejections(t, auth, fqdn, resolvedEP)
	assertFrozenCanonicalJSONRejections(t, hop0Virt, fqdn, resolvedEP)
}

func assertFrozenCanonicalIPLiteralEndpointRejections(t *testing.T, auth inventory.AuthMethod, fqdn netaddr.CanonicalHost, resolvedEP netaddr.Endpoint) {
	t.Helper()
	// IP 字面量终点（IPv4 与 IPv6）严禁携带冻结 DNS CanonicalHost 或替换拨号 ResolvedEndpoint。
	for _, tc := range []struct {
		name   string
		ep     string
		origin option.OriginKind
	}{
		{"IPv4 OpenSSHVirtual", "192.0.2.55:2222", option.OriginOpenSSHVirtual},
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

func assertFrozenCanonicalJSONRejections(t *testing.T, hop0Virt HopSpec, fqdn netaddr.CanonicalHost, resolvedEP netaddr.Endpoint) {
	t.Helper()
	hopFrozen, err := hop0Virt.WithFrozenCanonical(algebraic.Some(fqdn), algebraic.Some(resolvedEP))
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

// TestPlanLocalCommandTunnelTokenAndAuthAgentFilterDigest 验证 C2 LocalCommand %T JSON 往返与 B1 AuthAgent 过滤摘要绑定。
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
	// TransportPolicySpec JSON 经 NewLocalSanitizedCmd 解码，拒绝 argv[0] 含 %T 与非法占位符（绝不误报 ErrInvalidProxyRoute）。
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
