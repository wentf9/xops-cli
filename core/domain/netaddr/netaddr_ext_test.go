package netaddr_test

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

// TestExternalOpaqueContract 验证外部包经导出构造器使用 netaddr 值对象（遵循 //xops:opaque 契约）。
func TestExternalOpaqueContract(t *testing.T) {
	host, err := netaddr.ParseCanonicalHost("FE80::1%eth0")
	if err != nil {
		t.Fatalf("ParseCanonicalHost 失败: %v", err)
	}
	hp, err := netaddr.NewHostPort(host, 2222)
	if err != nil {
		t.Fatalf("NewHostPort 失败: %v", err)
	}
	ep, err := netaddr.NewEndpointFromHostPort(hp)
	if err != nil {
		t.Fatalf("NewEndpointFromHostPort 失败: %v", err)
	}
	if ep.String() != "[fe80::1%eth0]:2222" || ep.KnownHostsKey() != "[fe80::1%eth0]:2222" {
		t.Fatalf("外置包 Endpoint 格式化异常: str=%q kh=%q", ep.String(), ep.KnownHostsKey())
	}

	raw, err := jsonv2.Marshal(ep, jsonv2.Deterministic(true))
	if err != nil || string(raw) != `"[fe80::1%eth0]:2222"` {
		t.Fatalf("外置包 Marshal(Endpoint) = (%s, %v)", raw, err)
	}
	var decoded netaddr.Endpoint
	if err := jsonv2.Unmarshal(raw, &decoded); err != nil || !decoded.Equal(ep) {
		t.Fatalf("外置包 Unmarshal(Endpoint) = (%+v, %v)", decoded, err)
	}
	assertExternalIPPrefixContract(t)
}

func assertExternalIPPrefixContract(t *testing.T) {
	t.Helper()
	pfx, err := netaddr.ParseIPPrefix("10.20.30.40/16")
	if err != nil || pfx.String() != "10.20.0.0/16" || pfx.Bits() != 16 || !pfx.Is4() {
		t.Fatalf("外置包 ParseIPPrefix 异常: pfx=%q bits=%d err=%v", pfx.String(), pfx.Bits(), err)
	}
	v4Host, _ := netaddr.ParseCanonicalHost("10.20.1.9")
	v4In6Host, _ := netaddr.ParseCanonicalHost("::ffff:10.20.1.9")
	if !pfx.ContainsHost(v4Host) || pfx.ContainsHost(v4In6Host) {
		t.Fatal("外置包 IPPrefix.ContainsHost 违反 R-M2 地址族隔离")
	}
	pfxRaw, err := jsonv2.Marshal(pfx, jsonv2.Deterministic(true))
	if err != nil || string(pfxRaw) != `"10.20.0.0/16"` {
		t.Fatalf("外置包 Marshal(IPPrefix) = (%s, %v)", pfxRaw, err)
	}
	var decodedPfx netaddr.IPPrefix
	if err := jsonv2.Unmarshal(pfxRaw, &decodedPfx); err != nil || !decodedPfx.Equal(pfx) {
		t.Fatalf("外置包 Unmarshal(IPPrefix) = (%+v, %v)", decodedPfx, err)
	}
}

// TestHasForbiddenTextCharMatrix 验证纯文本安全谓词覆盖非 UTF-8、空白、控制字符、Unicode Cf 与行/段分隔符，
// 并验证 CanonicalHost / HostPort / Endpoint / IPPrefix 均同步拒绝 Unicode Cf 字符。
func TestHasForbiddenTextCharMatrix(t *testing.T) {
	safeInputs := []string{
		"", "example.com", "192.0.2.1", "[2001:db8::1]:443",
		"https://1.1.1.1/dns-query", "café", "web-01_a.b",
	}
	for _, s := range safeInputs {
		if netaddr.HasForbiddenTextChar(s) {
			t.Fatalf("HasForbiddenTextChar(%q) = true, 期望 false", s)
		}
	}

	forbiddenInputs := []struct {
		name string
		raw  string
	}{
		{"invalid_utf8_ff", string([]byte{0xff})},
		{"invalid_utf8_80", string([]byte{'a', 0x80, 'b'})},
		{"ascii_space", "a b"},
		{"ascii_tab", "a\tb"},
		{"ascii_lf", "a\nb"},
		{"ascii_cr", "a\rb"},
		{"ascii_nul", "a\x00b"},
		{"ascii_del", "a\x7fb"},
		{"c1_nel", "a\u0085b"},
		{"c1_csi", "a\u009bb"},
		{"nbsp", "a\u00a0b"},
		{"ideographic_space", "a\u3000b"},
		{"line_sep", "a\u2028b"},
		{"para_sep", "a\u2029b"},
		{"cf_zwsp", "a\u200bb"},
		{"cf_zwnj", "a\u200cb"},
		{"cf_lrm", "a\u200eb"},
		{"cf_rlo", "a\u202eb"},
		{"cf_lri", "a\u2066b"},
		{"cf_pdi", "a\u2069b"},
		{"cf_bom", "\ufeffa"},
		{"cf_soft_hyphen", "a\u00adb"},
	}
	for _, tc := range forbiddenInputs {
		if !netaddr.HasForbiddenTextChar(tc.raw) {
			t.Fatalf("HasForbiddenTextChar(%s=%q) = false, 期望 true", tc.name, tc.raw)
		}
	}

	// 验证所有 netaddr 解析入口均委托 HasForbiddenTextChar 并拦截 Unicode Cf / Bidi 字符。
	for _, cf := range []string{"\u200b", "\u202e", "\ufeff", "\u2066"} {
		if _, err := netaddr.ParseCanonicalHost("example.com" + cf); !errors.Is(err, netaddr.ErrInvalidHost) {
			t.Fatalf("ParseCanonicalHost 未拦截 Cf(%q): %v", cf, err)
		}
		if _, err := netaddr.ParseHostPort("example.com" + cf + ":22"); !errors.Is(err, netaddr.ErrInvalidHostPort) {
			t.Fatalf("ParseHostPort 未拦截 Cf(%q): %v", cf, err)
		}
		if _, err := netaddr.ParseEndpoint("example.com" + cf + ":22"); !errors.Is(err, netaddr.ErrInvalidEndpoint) {
			t.Fatalf("ParseEndpoint 未拦截 Cf(%q): %v", cf, err)
		}
		if _, err := netaddr.ParseIPPrefix("10.0.0.0/8" + cf); !errors.Is(err, netaddr.ErrInvalidPrefix) {
			t.Fatalf("ParseIPPrefix 未拦截 Cf(%q): %v", cf, err)
		}
	}
}

// TestParsePortStrictMatrix 验证导出端口原语 ParsePort 仅接受无前导零纯 ASCII 十进制 [1, 65535]。
func TestParsePortStrictMatrix(t *testing.T) {
	validCases := []struct {
		raw  string
		want uint16
	}{
		{"1", 1},
		{"22", 22},
		{"53", 53},
		{"443", 443},
		{"853", 853},
		{"8080", 8080},
		{"65535", 65535},
	}
	for _, tc := range validCases {
		got, err := netaddr.ParsePort(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("ParsePort(%q) = (%d, %v), 期望 (%d, nil)", tc.raw, got, err, tc.want)
		}
	}

	invalidCases := []string{
		"", " ", "0", "00", "01", "022", "053", "0080",
		"+22", "-1", "-22", "65536", "70000", "99999999999999999999",
		" 22", "22 ", "2 2", "22\n", "22\u200b", "22\u202e",
		string([]byte{'2', '2', 0xff}), "abc", "22a", "0x16", "٢٢",
	}
	for _, raw := range invalidCases {
		got, err := netaddr.ParsePort(raw)
		if got != 0 || !errors.Is(err, netaddr.ErrInvalidPort) {
			t.Fatalf("ParsePort(%q) = (%d, %v), 期望 (0, ErrInvalidPort)", raw, got, err)
		}
	}
}
