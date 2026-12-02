package dns_test

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
)

func TestParseServerSpec_AllTransportsAndSecurityGuards(t *testing.T) {
	valid := []struct {
		raw       string
		transport domdns.TransportKind
		dial      string
		sni       string
		dohURL    string
		isTLS     bool
		loopback  bool
	}{
		{"10.0.0.53", domdns.TransportUDP, "10.0.0.53:53", "10.0.0.53", "", false, false},
		{"127.0.0.1:5353", domdns.TransportUDP, "127.0.0.1:5353", "127.0.0.1", "", false, true},
		{"udp://10.0.0.53:5300", domdns.TransportUDP, "10.0.0.53:5300", "10.0.0.53", "", false, false},
		{"::1", domdns.TransportUDP, "[::1]:53", "::1", "", false, true},
		{"[fd00::53]:5353", domdns.TransportUDP, "[fd00::53]:5353", "fd00::53", "", false, false},
		{"tcp://10.0.0.53", domdns.TransportTCP, "10.0.0.53:53", "10.0.0.53", "", false, false},
		{"tls://1.1.1.1", domdns.TransportDoT, "1.1.1.1:853", "1.1.1.1", "", true, false},
		{"tls://1.1.1.1:853#cloudflare-dns.com", domdns.TransportDoT, "1.1.1.1:853", "cloudflare-dns.com", "", true, false},
		{"tls://[2606:4700:4700::1111]:853#cloudflare-dns.com", domdns.TransportDoT, "[2606:4700:4700::1111]:853", "cloudflare-dns.com", "", true, false},
		{"https://dns.quad9.net", domdns.TransportDoH, "dns.quad9.net:443", "dns.quad9.net", "https://dns.quad9.net/dns-query", true, false},
		{"https://1.1.1.1:8443/custom/dns-query", domdns.TransportDoH, "1.1.1.1:8443", "1.1.1.1", "https://1.1.1.1:8443/custom/dns-query", true, false},
	}
	for _, tc := range valid {
		s, err := domdns.ParseServerSpec(tc.raw)
		if err != nil {
			t.Fatalf("ParseServerSpec(%q) failed: %v", tc.raw, err)
		}
		if s.Transport() != tc.transport || s.DialAddress() != tc.dial || s.TLSServerName() != tc.sni || s.DoHURL() != tc.dohURL || s.IsTLS() != tc.isTLS || s.IsLoopbackIP() != tc.loopback {
			t.Fatalf("ParseServerSpec(%q) mismatch: got transport=%v dial=%q sni=%q doh=%q tls=%v lo=%v", tc.raw, s.Transport(), s.DialAddress(), s.TLSServerName(), s.DoHURL(), s.IsTLS(), s.IsLoopbackIP())
		}
		// 规范字符串必须可幂等往返。
		rt, err := domdns.ParseServerSpec(s.String())
		if err != nil || !rt.Equal(s) {
			t.Fatalf("round-trip failed for %q -> %q: err=%v", tc.raw, s.String(), err)
		}
	}

	invalid := []string{
		"", "   ", "10.0.0.53:0", "10.0.0.53:70000", "http://1.1.1.1/dns-query",
		"https://user:pass@1.1.1.1/dns-query", "https://1.1.1.1/dns-query?dns=AA",
		"https://1.1.1.1/dns-query#sni.example.com", "https://1.1.1.1/../etc/passwd",
		"udp://10.0.0.53/path", "tcp://10.0.0.53#example.com",
		"tls://1.1.1.1#", "tls://1.1.1.1#1.1.1.1", "tls://1.1.1.1#*.example.com",
		"10.0.0.53\n", "[::1", "[10.0.0.1]:53", "ftp://1.1.1.1",
	}
	for _, raw := range invalid {
		if _, err := domdns.ParseServerSpec(raw); !errors.Is(err, domdns.ErrInvalidServer) {
			t.Fatalf("ParseServerSpec(%q) expected ErrInvalidServer, got %v", raw, err)
		}
	}
}

func TestParseServerSpec_IPv6ZoneAndDoHPathHardening(t *testing.T) {
	// UDP/TCP 允许合法 IPv6 %zone，DoH 允许不含穿越与控制字符的合法 %XX 转义。
	valid := []struct {
		raw  string
		dial string
		doh  string
	}{
		{"fe80::1%eth0", "[fe80::1%eth0]:53", ""},
		{"[fe80::1%eth0]:5353", "[fe80::1%eth0]:5353", ""},
		{"tcp://[fe80::1%eth0]:53", "[fe80::1%eth0]:53", ""},
		{"https://[2606:4700:4700::1111]/dns-query", "[2606:4700:4700::1111]:443", "https://[2606:4700:4700::1111]/dns-query"},
		{"https://1.1.1.1/custom/dns%2Dquery", "1.1.1.1:443", "https://1.1.1.1/custom/dns%2Dquery"},
	}
	for _, tc := range valid {
		s, err := domdns.ParseServerSpec(tc.raw)
		if err != nil {
			t.Fatalf("ParseServerSpec(%q) failed: %v", tc.raw, err)
		}
		if s.DialAddress() != tc.dial || s.DoHURL() != tc.doh {
			t.Fatalf("ParseServerSpec(%q) mismatch: dial=%q doh=%q", tc.raw, s.DialAddress(), s.DoHURL())
		}
		rt, err := domdns.ParseServerSpec(s.String())
		if err != nil || !rt.Equal(s) {
			t.Fatalf("round-trip failed for %q -> %q: err=%v", tc.raw, s.String(), err)
		}
	}

	// DoT/DoH 严禁 IPv6 %zone；DoH 路径严禁畸形 %XX、解码后 ".." 穿越、编码分隔符与控制字节。
	invalid := []string{
		"tls://[fe80::1%eth0]:853",
		"tls://[fe80::1%eth0]:853#dns.example.com",
		"tls://fe80::1%eth0",
		"https://[fe80::1%eth0]/dns-query",
		"https://[fe80::1%25eth0]/dns-query",
		"https://fe80::1%eth0/dns-query",
		"https://1.1.1.1/dns-query%",
		"https://1.1.1.1/dns-query%2",
		"https://1.1.1.1/dns-query%ZZ",
		"https://1.1.1.1/%2e%2e/secret",
		"https://1.1.1.1/%2E%2E/secret",
		"https://1.1.1.1/dns-query/.%2e/secret",
		"https://1.1.1.1/dns-query/%2e./secret",
		"https://1.1.1.1/dns-query/%2e%2e%2fsecret",
		"https://1.1.1.1/dns-query/%2e%2e%5csecret",
		"https://1.1.1.1/dns-query/a%2fb",
		"https://1.1.1.1/dns-query/a%3fb",
		"https://1.1.1.1/dns-query/a%23b",
		"https://1.1.1.1/dns-query/%00",
		"https://1.1.1.1/dns-query/%0d%0a",
	}
	for _, raw := range invalid {
		if _, err := domdns.ParseServerSpec(raw); !errors.Is(err, domdns.ErrInvalidServer) {
			t.Fatalf("ParseServerSpec(%q) expected ErrInvalidServer, got %v", raw, err)
		}
	}
}

func TestConfig_RoutesLongestLabelMatchTrustADAndOverride(t *testing.T) {
	sInt, _ := domdns.ParseServerSpec("10.0.0.53")
	sSub, _ := domdns.ParseServerSpec("10.0.1.53")
	sLo, _ := domdns.ParseServerSpec("127.0.0.1:53")
	sDoT, _ := domdns.ParseServerSpec("tls://1.1.1.1:853#cloudflare-dns.com")
	rCorp, err := domdns.NewRouteRule(domdns.RouteRuleSpec{Domains: []string{"corp.internal."}, Servers: []domdns.ServerSpec{sInt}})
	if err != nil {
		t.Fatalf("NewRouteRule(corp): %v", err)
	}
	rDB, err := domdns.NewRouteRule(domdns.RouteRuleSpec{Domains: []string{"db.corp.internal"}, Servers: []domdns.ServerSpec{sSub}})
	if err != nil {
		t.Fatalf("NewRouteRule(db): %v", err)
	}
	to := algebraic.FromStdDuration(5 * time.Second)
	cfg, err := domdns.NewConfig(domdns.ConfigSpec{
		Servers:          []domdns.ServerSpec{sDoT, sInt, sLo},
		Routes:           []domdns.RouteRule{rCorp, rDB},
		SearchDomains:    []string{"corp.internal"},
		Timeout:          algebraic.Some(to),
		FallbackToSystem: true,
		TrustAD:          true,
	})
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	// 最长标签后缀匹配。
	srvs, dom, ok := cfg.RouteServersFor("pg-01.db.corp.internal")
	if !ok || dom != "db.corp.internal" || len(srvs) != 1 || !srvs[0].Equal(sSub) {
		t.Fatalf("longest route mismatch: ok=%v dom=%q srvs=%v", ok, dom, srvs)
	}
	// 标签边界防护：evilcorp.internal 绝不能命中 corp.internal。
	if _, _, matched := cfg.RouteServersFor("evilcorp.internal"); matched {
		t.Fatal("evilcorp.internal 不得命中 corp.internal 路由")
	}
	// trust_ad 传输门控：DoT 与环回允许，明文非环回 UDP 严禁信任 AD。
	if !cfg.EffectiveTrustADFor(sDoT) || !cfg.EffectiveTrustADFor(sLo) || cfg.EffectiveTrustADFor(sInt) {
		t.Fatalf("EffectiveTrustADFor 门控异常: dot=%v lo=%v plain=%v", cfg.EffectiveTrustADFor(sDoT), cfg.EffectiveTrustADFor(sLo), cfg.EffectiveTrustADFor(sInt))
	}
	// WithOverrideServers 替换全局 servers 并清空 routes。
	ov, err := cfg.WithOverrideServers([]string{"192.168.99.53"})
	if err != nil {
		t.Fatalf("WithOverrideServers: %v", err)
	}
	if len(ov.Routes()) != 0 || len(ov.Servers()) != 1 || ov.Servers()[0].DialAddress() != "192.168.99.53:53" {
		t.Fatalf("WithOverrideServers 应替换 servers 并清空 routes: servers=%v routes=%v", ov.Servers(), ov.Routes())
	}
	// 零值配置失败关闭。
	var zero domdns.Config
	if zero.IsValid() || zero.FallbackToSystem() || zero.TrustAD() {
		t.Fatal("零值 dns.Config 必须失败关闭")
	}
}

func TestResolutionTrace_OrderAndView(t *testing.T) {
	st1, err := domdns.NewTraceStep(domdns.TraceStepSpec{
		Tier: domdns.TierManaged, MatchKind: domdns.MatchHostAlias, Input: "web-vip", Resolved: "web-1",
	})
	if err != nil {
		t.Fatalf("NewTraceStep(1): %v", err)
	}
	st2, err := domdns.NewTraceStep(domdns.TraceStepSpec{
		Tier: domdns.TierCustomDNS, MatchKind: domdns.MatchDNSAddress, Input: "web.corp.internal", Resolved: "web.corp.internal",
		Server: "10.0.0.53:53", Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.10")},
	})
	if err != nil {
		t.Fatalf("NewTraceStep(2): %v", err)
	}
	tr := domdns.EmptyResolutionTrace().Append(st1).Append(st2).WithProbeError("")
	if tr.PrimaryTier() != domdns.TierManaged || tr.FinalTier() != domdns.TierCustomDNS {
		t.Fatalf("tier mismatch: primary=%v final=%v", tr.PrimaryTier(), tr.FinalTier())
	}
	view := tr.ToView()
	if view.PrimaryTier != "managed" || view.FinalTier != "custom_dns" || len(view.Steps) != 2 || len(view.Steps[1].Addrs) != 1 {
		t.Fatalf("unexpected trace view: %+v", view)
	}
}

func TestResolutionTierAndMatchKindConvergence(t *testing.T) {
	assertResolutionTierRoundTripAndRejections(t)
	assertMatchKindRoundTripAndRejections(t)
	assertAdHocRuleTraceView(t)
}

func assertResolutionTierRoundTripAndRejections(t *testing.T) {
	t.Helper()
	var zero domdns.ResolutionTier
	if zero.IsValid() || !zero.IsZero() || zero.String() != "invalid" {
		t.Fatalf("零值 ResolutionTier 必须失败关闭: %+v", zero)
	}
	if _, err := zero.MarshalText(); !errors.Is(err, domdns.ErrInvalidTrace) {
		t.Fatalf("零值 ResolutionTier.MarshalText 期望 ErrInvalidTrace，实际=%v", err)
	}
	for _, tc := range []struct {
		tier domdns.ResolutionTier
		text string
	}{
		{domdns.TierManaged, "managed"},
		{domdns.TierAdHocRule, "adhoc_rule"},
		{domdns.TierCustomDNS, "custom_dns"},
		{domdns.TierSystemDNS, "system_dns"},
	} {
		assertSingleResolutionTier(t, tc.tier, tc.text)
	}
	for _, bad := range []string{"", "openssh", "invalid", "tier_unknown"} {
		if _, err := domdns.ParseResolutionTier(bad); !errors.Is(err, domdns.ErrInvalidTrace) {
			t.Fatalf("ParseResolutionTier(%q) 应拒绝并返回 ErrInvalidTrace，实际=%v", bad, err)
		}
	}
}

func assertSingleResolutionTier(t *testing.T, tier domdns.ResolutionTier, text string) {
	t.Helper()
	if !tier.IsValid() || tier.IsZero() || tier.String() != text {
		t.Fatalf("ResolutionTier(%v) 状态异常: str=%q", tier, tier.String())
	}
	got, err := domdns.ParseResolutionTier(text)
	if err != nil || got != tier {
		t.Fatalf("ParseResolutionTier(%q) = (%v, %v), 期望 %v", text, got, err, tier)
	}
	raw, err := tier.MarshalText()
	var rt domdns.ResolutionTier
	if err != nil || rt.UnmarshalText(raw) != nil || rt != tier {
		t.Fatalf("ResolutionTier(%q) 文本往返失败: raw=%q rt=%v err=%v", text, raw, rt, err)
	}
}

func assertMatchKindRoundTripAndRejections(t *testing.T) {
	t.Helper()
	var zero domdns.MatchKind
	if zero.IsValid() || !zero.IsZero() || zero.String() != "invalid" {
		t.Fatalf("零值 MatchKind 必须失败关闭: %+v", zero)
	}
	if _, err := zero.MarshalText(); !errors.Is(err, domdns.ErrInvalidTrace) {
		t.Fatalf("零值 MatchKind.MarshalText 期望 ErrInvalidTrace，实际=%v", err)
	}
	for _, tc := range []struct {
		kind domdns.MatchKind
		text string
	}{
		{domdns.MatchNodeID, "node_id"},
		{domdns.MatchNodeAlias, "node_alias"},
		{domdns.MatchHostID, "host_id"},
		{domdns.MatchHostAlias, "host_alias"},
		{domdns.MatchEndpoint, "endpoint"},
		{domdns.MatchTag, "tag"},
		{domdns.MatchAdHocRule, "adhoc_rule"},
		{domdns.MatchDNSLiteralIP, "dns_literal_ip"},
		{domdns.MatchDNSAddress, "dns_address"},
	} {
		assertSingleMatchKind(t, tc.kind, tc.text)
	}
	for _, bad := range []string{"", "openssh_literal", "openssh_pattern", "dns_cname", "invalid"} {
		if _, err := domdns.ParseMatchKind(bad); !errors.Is(err, domdns.ErrInvalidTrace) {
			t.Fatalf("ParseMatchKind(%q) 应拒绝并返回 ErrInvalidTrace，实际=%v", bad, err)
		}
	}
}

func assertSingleMatchKind(t *testing.T, kind domdns.MatchKind, text string) {
	t.Helper()
	if !kind.IsValid() || kind.IsZero() || kind.String() != text {
		t.Fatalf("MatchKind(%v) 状态异常: str=%q", kind, kind.String())
	}
	got, err := domdns.ParseMatchKind(text)
	if err != nil || got != kind {
		t.Fatalf("ParseMatchKind(%q) = (%v, %v), 期望 %v", text, got, err, kind)
	}
	raw, err := kind.MarshalText()
	var rt domdns.MatchKind
	if err != nil || rt.UnmarshalText(raw) != nil || rt != kind {
		t.Fatalf("MatchKind(%q) 文本往返失败: raw=%q rt=%v err=%v", text, raw, rt, err)
	}
}

func assertAdHocRuleTraceView(t *testing.T) {
	t.Helper()
	stRule, err := domdns.NewTraceStep(domdns.TraceStepSpec{
		Tier: domdns.TierAdHocRule, MatchKind: domdns.MatchAdHocRule,
		Input: "10.20.1.9", Resolved: "prod-bastion", Detail: "corp-vpc-net",
	})
	if err != nil {
		t.Fatalf("NewTraceStep(AdHocRule): %v", err)
	}
	stLit, err := domdns.NewTraceStep(domdns.TraceStepSpec{
		Tier: domdns.TierSystemDNS, MatchKind: domdns.MatchDNSLiteralIP,
		Input: "10.20.1.9", Resolved: "10.20.1.9", Addrs: []netip.Addr{netip.MustParseAddr("10.20.1.9")},
	})
	if err != nil {
		t.Fatalf("NewTraceStep(LiteralIP): %v", err)
	}
	tr := domdns.EmptyResolutionTrace().Append(stRule).Append(stLit)
	view := tr.ToView()
	if tr.PrimaryTier() != domdns.TierAdHocRule || tr.FinalTier() != domdns.TierSystemDNS ||
		view.PrimaryTier != "adhoc_rule" || view.Steps[0].MatchKind != "adhoc_rule" {
		t.Fatalf("AdHocRule 轨迹视图异常: %+v", view)
	}
}
