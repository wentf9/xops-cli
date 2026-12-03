package dns_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
)

// TestParseServerSpec_StrictPortAndForbiddenTextMatrix 验证 ServerSpec 对前导零端口、
// 原始及百分号解码后 DoH 路径中的非 UTF-8 / Cf / Bidi / 控制空白字符与 "."/".." 穿越段的严格失败关闭。
func TestParseServerSpec_StrictPortAndForbiddenTextMatrix(t *testing.T) {
	valid := []string{
		"1.1.1.1:53",
		"[2606:4700:4700::1111]:53",
		"https://1.1.1.1/",
		"https://1.1.1.1/dns-query",
		"https://1.1.1.1/v1.0/dns-query",
		"https://1.1.1.1/custom/dns%2Dquery",
	}
	for _, raw := range valid {
		spec, err := domdns.ParseServerSpec(raw)
		if err != nil || !spec.IsValid() {
			t.Fatalf("ParseServerSpec(%q) 意外失败: spec=%v err=%v", raw, spec, err)
		}
	}

	invalid := []string{
		// 严格端口：拒绝前导零、正负号、0 与越界（复用 netaddr.ParsePort）
		"1.1.1.1:053",
		"1.1.1.1:0053",
		"[2606:4700:4700::1111]:053",
		"tcp://1.1.1.1:053",
		"tls://1.1.1.1:0853",
		"https://1.1.1.1:0443/dns-query",
		"1.1.1.1:+53",
		"1.1.1.1:-53",
		"1.1.1.1:",
		"[::1]:0",
		"[::1]:65536",
		// 原始输入含非 UTF-8、Cf/Bidi、C1 控制或行/段分隔符
		"1.1.1.1\u202e",
		"1.1.1.1\u200b",
		"1.1.1.1\ufeff",
		"1.1.1.1\u0085",
		"1.1.1.1\u009b",
		"1.1.1.1\u00a0",
		"1.1.1.1\u2028",
		"1.1.1.1\u2029",
		string([]byte("1.1.1.1\xff")),
		"https://1.1.1.1/dns-query\u202e",
		"https://1.1.1.1/dns-query\u200b",
		"https://1.1.1.1/dns-query\ufeff",
		"https://1.1.1.1/dns-query\u2028",
		"https://1.1.1.1/dns-query\u2029",
		string([]byte("https://1.1.1.1/dns-query\xff")),
		// DoH 路径 %XX 解码后的非法 UTF-8 / Cf / Bidi / C1 / 空白 / 行分隔符矩阵
		"https://1.1.1.1/dns-query/%FF",
		"https://1.1.1.1/dns-query/%80",
		"https://1.1.1.1/dns-query/%E2%80%AE",
		"https://1.1.1.1/dns-query/%E2%80%8B",
		"https://1.1.1.1/dns-query/%EF%BB%BF",
		"https://1.1.1.1/dns-query/%C2%85",
		"https://1.1.1.1/dns-query/%C2%9B",
		"https://1.1.1.1/dns-query/%20",
		"https://1.1.1.1/dns-query/%C2%A0",
		"https://1.1.1.1/dns-query/%E2%80%A8",
		"https://1.1.1.1/dns-query/%E2%80%A9",
		// DoH "." / ".." 穿越段及原始/解码分隔符
		"https://1.1.1.1/./dns-query",
		"https://1.1.1.1/dns-query/.",
		"https://1.1.1.1/%2e/dns-query",
		"https://1.1.1.1/%2E/dns-query",
		"https://1.1.1.1/dns-query/..",
		"https://1.1.1.1/dns-query\\evil",
		"https://1.1.1.1/dns-query/a%5cb",
		"https://1.1.1.1/dns-query/a%2fb",
		"https://1.1.1.1/dns-query/a%3fb",
		"https://1.1.1.1/dns-query/a%23b",
	}
	for _, raw := range invalid {
		if _, err := domdns.ParseServerSpec(raw); !errors.Is(err, domdns.ErrInvalidServer) {
			t.Fatalf("ParseServerSpec(%q) 期望 ErrInvalidServer，实际=%v", raw, err)
		}
	}
}

// TestRouteRule_MatchDomainAndZoneHardening 验证 RouteRule.MatchDomain 对畸形域名的纯标签失败关闭，
// 以及路由域/搜索域拒绝 Unicode Cf/Bidi/非 UTF-8 字符。
func TestRouteRule_MatchDomainAndZoneHardening(t *testing.T) {
	srv, err := domdns.ParseServerSpec("10.0.0.53")
	if err != nil {
		t.Fatalf("ParseServerSpec: %v", err)
	}
	rule, err := domdns.NewRouteRule(domdns.RouteRuleSpec{
		Domains: []string{"corp.internal", "db.corp.internal"},
		Servers: []domdns.ServerSpec{srv},
	})
	if err != nil {
		t.Fatalf("NewRouteRule: %v", err)
	}

	assertMatchDomainValidCases(t, rule)
	assertMatchDomainRejectsMalformed(t, rule)
	assertZoneNameRejectsForbiddenChars(t, srv)
}

func assertMatchDomainValidCases(t *testing.T, rule domdns.RouteRule) {
	t.Helper()
	label63 := strings.Repeat("a", 63)
	// 精确构造总长 253 字节且以 ".corp.internal" 结尾的合法域名：63+1+63+1+63+1+47+1+13 = 253。
	max253 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 47) + ".corp.internal"
	if len(max253) != 253 {
		t.Fatalf("测试夹具 max253 长度应为 253，实际=%d", len(max253))
	}

	validCases := []struct {
		host string
		want string
	}{
		{"corp.internal", "corp.internal"},
		{"CORP.INTERNAL.", "corp.internal"},
		{"pg-01.db.corp.internal", "db.corp.internal"},
		{"PG-01.DB.CORP.INTERNAL.", "db.corp.internal"},
		{"01.corp.internal", "corp.internal"},
		{label63 + ".corp.internal", "corp.internal"},
		{max253, "corp.internal"},
		{max253 + ".", "corp.internal"},
	}
	for _, tc := range validCases {
		dom, n := rule.MatchDomain(tc.host)
		if dom != tc.want || n != len(tc.want) {
			t.Fatalf("MatchDomain(%q) = (%q, %d), 期望 (%q, %d)", tc.host, dom, n, tc.want, len(tc.want))
		}
	}
}

func assertMatchDomainRejectsMalformed(t *testing.T, rule domdns.RouteRule) {
	t.Helper()
	label63 := strings.Repeat("a", 63)
	over253 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 48) + ".corp.internal"
	if len(over253) != 254 {
		t.Fatalf("测试夹具 over253 长度应为 254，实际=%d", len(over253))
	}

	malformed := []string{
		"", " ", " corp.internal", "corp.internal ", "\tcorp.internal",
		"corp.internal\n", "corp.internal\u200b", "corp.internal\u202e",
		"corp.internal\ufeff", "corp.internal\u2028", "corp.internal\u2029",
		string([]byte("a\xff.corp.internal")),
		".", "..", ".corp.internal", "corp.internal..", "a..corp.internal",
		"-a.corp.internal", "a-.corp.internal", "a.-b.corp.internal", "a.b-.corp.internal",
		strings.Repeat("a", 64) + ".corp.internal",
		over253,
		"web_1.corp.internal", "web/1.corp.internal", "web:53.corp.internal", "中文.corp.internal",
		"evilcorp.internal",
	}
	for _, host := range malformed {
		if dom, n := rule.MatchDomain(host); dom != "" || n != 0 {
			t.Fatalf("MatchDomain(%q) = (%q, %d), 期望 (\"\", 0)", host, dom, n)
		}
	}

	var zeroRule domdns.RouteRule
	if dom, n := zeroRule.MatchDomain("corp.internal"); dom != "" || n != 0 {
		t.Fatalf("零值 RouteRule.MatchDomain 应返回 (\"\", 0)，实际=(%q, %d)", dom, n)
	}
}

func assertZoneNameRejectsForbiddenChars(t *testing.T, srv domdns.ServerSpec) {
	t.Helper()
	badZones := []string{
		"corp.internal\u200b",
		"corp.internal\u202e",
		"corp.internal\ufeff",
		"corp.internal\u2028",
		"corp.internal\u2029",
		string([]byte("corp.internal\xff")),
	}
	for _, z := range badZones {
		if _, err := domdns.NewRouteRule(domdns.RouteRuleSpec{
			Domains: []string{z},
			Servers: []domdns.ServerSpec{srv},
		}); !errors.Is(err, domdns.ErrInvalidRoute) {
			t.Fatalf("NewRouteRule(%q) 期望 ErrInvalidRoute，实际=%v", z, err)
		}
		if _, err := domdns.NewConfig(domdns.ConfigSpec{
			SearchDomains: []string{z},
		}); !errors.Is(err, domdns.ErrInvalidConfig) {
			t.Fatalf("NewConfig(SearchDomains=%q) 期望 ErrInvalidConfig，实际=%v", z, err)
		}
	}
}

// TestServerSpecsCSV_SplitParseListAndOverride 验证 DNS CSV 切分/解析/多来源列表与强类型覆写原语。
func TestServerSpecsCSV_SplitParseListAndOverride(t *testing.T) {
	assertSplitAndParseServerSpecsCSV(t)
	assertParseServerSpecList(t)
	assertWithOverrideServerSpecs(t)
}

func assertSplitAndParseServerSpecsCSV(t *testing.T) {
	t.Helper()
	got, err := domdns.SplitServerSpecsCSV(" 1.1.1.1 , tls://9.9.9.9:853#dns.quad9.net , https://dns.google/dns-query ")
	want := []string{"1.1.1.1", "tls://9.9.9.9:853#dns.quad9.net", "https://dns.google/dns-query"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("SplitServerSpecsCSV 异常: got=%v err=%v", got, err)
	}

	specs, err := domdns.ParseServerSpecsCSV("1.1.1.1, tls://9.9.9.9:853#dns.quad9.net, https://1.1.1.1/dns-query")
	if err != nil || len(specs) != 3 || specs[0].String() != "1.1.1.1:53" ||
		specs[1].String() != "tls://9.9.9.9:853#dns.quad9.net" || specs[2].DoHURL() != "https://1.1.1.1/dns-query" {
		t.Fatalf("ParseServerSpecsCSV 异常: specs=%v err=%v", specs, err)
	}

	badCSV := []string{
		"", " ", "\t\n", ",", ",,,", " , , ",
		",1.1.1.1", "1.1.1.1,", "1.1.1.1,,8.8.8.8", "1.1.1.1, ,8.8.8.8",
	}
	for _, raw := range badCSV {
		if _, err := domdns.SplitServerSpecsCSV(raw); !errors.Is(err, domdns.ErrInvalidServer) {
			t.Fatalf("SplitServerSpecsCSV(%q) 期望 ErrInvalidServer，实际=%v", raw, err)
		}
		if _, err := domdns.ParseServerSpecsCSV(raw); !errors.Is(err, domdns.ErrInvalidServer) {
			t.Fatalf("ParseServerSpecsCSV(%q) 期望 ErrInvalidServer，实际=%v", raw, err)
		}
	}

	for _, raw := range []string{"1.1.1.1,1.1.1.1:053", "http://1.1.1.1/dns-query", "https://1.1.1.1/dns-query/%E2%80%AE"} {
		if _, err := domdns.ParseServerSpecsCSV(raw); !errors.Is(err, domdns.ErrInvalidServer) {
			t.Fatalf("ParseServerSpecsCSV(%q) 期望 ErrInvalidServer，实际=%v", raw, err)
		}
	}
}

func assertParseServerSpecList(t *testing.T) {
	t.Helper()
	specs, err := domdns.ParseServerSpecList([]string{"1.1.1.1, 8.8.8.8", "tls://9.9.9.9"})
	if err != nil || len(specs) != 3 || specs[0].String() != "1.1.1.1:53" ||
		specs[1].String() != "8.8.8.8:53" || specs[2].String() != "tls://9.9.9.9:853" {
		t.Fatalf("ParseServerSpecList 正常解析异常: specs=%v err=%v", specs, err)
	}

	badLists := [][]string{
		nil,
		{},
		{""},
		{"   "},
		{","},
		{",,,"},
		{"1.1.1.1", ""},
		{"1.1.1.1", " , "},
		{"1.1.1.1,,8.8.8.8"},
		{",1.1.1.1"},
		{"1.1.1.1,"},
		{"1.1.1.1", "1.1.1.1:053"},
		{"http://1.1.1.1/dns-query"},
	}
	for _, items := range badLists {
		_, err := domdns.ParseServerSpecList(items)
		if !errors.Is(err, domdns.ErrInvalidConfig) || !errors.Is(err, domdns.ErrInvalidServer) {
			t.Fatalf("ParseServerSpecList(%v) 期望同时匹配 ErrInvalidConfig 与 ErrInvalidServer，实际=%v", items, err)
		}
	}
}

func assertWithOverrideServerSpecs(t *testing.T) {
	t.Helper()
	sOrig, _ := domdns.ParseServerSpec("10.0.0.53")
	sOv1, _ := domdns.ParseServerSpec("192.168.99.53")
	sOv2, _ := domdns.ParseServerSpec("tls://1.1.1.1:853#cloudflare-dns.com")
	rCorp, _ := domdns.NewRouteRule(domdns.RouteRuleSpec{Domains: []string{"corp.internal"}, Servers: []domdns.ServerSpec{sOrig}})
	to := algebraic.FromStdDuration(7 * time.Second)
	cfg, err := domdns.NewConfig(domdns.ConfigSpec{
		Servers:          []domdns.ServerSpec{sOrig},
		Routes:           []domdns.RouteRule{rCorp},
		SearchDomains:    []string{"corp.internal"},
		Timeout:          algebraic.Some(to),
		FallbackToSystem: false,
		TrustAD:          true,
	})
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}

	ov, err := cfg.WithOverrideServerSpecs([]domdns.ServerSpec{sOv1, sOv2, sOv1})
	if err != nil {
		t.Fatalf("WithOverrideServerSpecs: %v", err)
	}
	if len(ov.Routes()) != 0 || len(ov.Servers()) != 2 || !ov.Servers()[0].Equal(sOv1) || !ov.Servers()[1].Equal(sOv2) ||
		!slices.Equal(ov.SearchDomains(), []string{"corp.internal"}) || ov.Timeout().Std() != 7*time.Second ||
		ov.FallbackToSystem() || !ov.TrustAD() {
		t.Fatalf("WithOverrideServerSpecs 结果与预期不符: servers=%v routes=%v search=%v timeout=%v fb=%v ad=%v",
			ov.Servers(), ov.Routes(), ov.SearchDomains(), ov.Timeout().Std(), ov.FallbackToSystem(), ov.TrustAD())
	}

	// 与 WithOverrideServers([]string) 保持强等价。
	ovStr, err := cfg.WithOverrideServers([]string{"192.168.99.53", "tls://1.1.1.1:853#cloudflare-dns.com"})
	if err != nil || !ov.Equal(ovStr) {
		t.Fatalf("WithOverrideServers 与 WithOverrideServerSpecs 不等价: ov=%+v ovStr=%+v err=%v", ov, ovStr, err)
	}

	assertWithOverrideServerSpecsRejections(t, cfg, sOv1)
}

func assertWithOverrideServerSpecsRejections(t *testing.T, cfg domdns.Config, validSrv domdns.ServerSpec) {
	t.Helper()
	var zeroCfg domdns.Config
	if _, err := zeroCfg.WithOverrideServerSpecs([]domdns.ServerSpec{validSrv}); !errors.Is(err, domdns.ErrInvalidConfig) {
		t.Fatalf("零值 Config.WithOverrideServerSpecs 期望 ErrInvalidConfig，实际=%v", err)
	}
	if _, err := cfg.WithOverrideServerSpecs(nil); !errors.Is(err, domdns.ErrInvalidConfig) {
		t.Fatalf("WithOverrideServerSpecs(nil) 期望 ErrInvalidConfig，实际=%v", err)
	}
	if _, err := cfg.WithOverrideServerSpecs([]domdns.ServerSpec{}); !errors.Is(err, domdns.ErrInvalidConfig) {
		t.Fatalf("WithOverrideServerSpecs([]) 期望 ErrInvalidConfig，实际=%v", err)
	}
	var zeroSrv domdns.ServerSpec
	if _, err := cfg.WithOverrideServerSpecs([]domdns.ServerSpec{validSrv, zeroSrv}); !errors.Is(err, domdns.ErrInvalidConfig) {
		t.Fatalf("WithOverrideServerSpecs(含零值成员) 期望 ErrInvalidConfig，实际=%v", err)
	}
	tooMany := make([]domdns.ServerSpec, domdns.MaxConfiguredServers+1)
	for i := range tooMany {
		tooMany[i] = validSrv
	}
	if _, err := cfg.WithOverrideServerSpecs(tooMany); !errors.Is(err, domdns.ErrInvalidConfig) {
		t.Fatalf("WithOverrideServerSpecs(超限) 期望 ErrInvalidConfig，实际=%v", err)
	}
	// WithOverrideServers 兼容：空切片返回原配置，无效字符串返回 ErrInvalidServer。
	if unchanged, err := cfg.WithOverrideServers(nil); err != nil || !unchanged.Equal(cfg) {
		t.Fatalf("WithOverrideServers(nil) 应保留原配置: err=%v", err)
	}
	if _, err := cfg.WithOverrideServers([]string{"1.1.1.1:053"}); !errors.Is(err, domdns.ErrInvalidServer) {
		t.Fatalf("WithOverrideServers(前导零端口) 期望 ErrInvalidServer，实际=%v", err)
	}
}
