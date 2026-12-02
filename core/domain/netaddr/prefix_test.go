package netaddr

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/netip"
	"testing"
)

func TestIPPrefixZeroAndConstructors(t *testing.T) {
	assertZeroIPPrefixFailClosed(t)

	validCases := []struct {
		raw      string
		wantStr  string
		wantBits int
		wantIs4  bool
		wantIs6  bool
	}{
		{"0.0.0.0/0", "0.0.0.0/0", 0, true, false},
		{"10.20.30.40/16", "10.20.0.0/16", 16, true, false},
		{"192.0.2.123/24", "192.0.2.0/24", 24, true, false},
		{"192.0.2.1/32", "192.0.2.1/32", 32, true, false},
		{"::/0", "::/0", 0, false, true},
		{"2001:0DB8:0000:0000::0001/32", "2001:db8::/32", 32, false, true},
		{"fd00:20::abcd/48", "fd00:20::/48", 48, false, true},
		{"::1/128", "::1/128", 128, false, true},
		{"::ffff:192.0.2.99/120", "::ffff:192.0.2.0/120", 120, false, true},
		{"::FFFF:192.0.2.1/128", "::ffff:192.0.2.1/128", 128, false, true},
	}
	for _, tc := range validCases {
		assertValidIPPrefix(t, tc.raw, tc.wantStr, tc.wantBits, tc.wantIs4, tc.wantIs6)
	}

	rawNetip := netip.MustParsePrefix("10.20.30.40/16")
	fromNetip, err := NewIPPrefix(rawNetip)
	if err != nil || !fromNetip.IsValid() || fromNetip.String() != "10.20.0.0/16" || fromNetip.Bits() != 16 {
		t.Fatalf("NewIPPrefix(unmasked) 异常: p=%q bits=%d err=%v", fromNetip.String(), fromNetip.Bits(), err)
	}
	if _, err := NewIPPrefix(netip.Prefix{}); !errors.Is(err, ErrInvalidPrefix) {
		t.Fatalf("NewIPPrefix(零值) 期望 ErrInvalidPrefix，实际=%v", err)
	}
}

func assertZeroIPPrefixFailClosed(t *testing.T) {
	t.Helper()
	var zero IPPrefix
	hostV4, _ := ParseCanonicalHost("10.20.1.1")
	if zero.IsValid() || !zero.IsZero() || zero.Bits() != -1 || zero.Is4() || zero.Is6() ||
		zero.String() != "" || zero.Equal(zero) || zero.ContainsHost(hostV4) ||
		zero.ContainsAddr(netip.MustParseAddr("10.20.1.1")) {
		t.Fatalf("零值 IPPrefix 必须严格失败关闭: %+v", zero)
	}
	if _, ok := zero.Prefix(); ok {
		t.Fatal("零值 IPPrefix.Prefix() 应返回 false")
	}
	if _, ok := zero.Addr(); ok {
		t.Fatal("零值 IPPrefix.Addr() 应返回 false")
	}
	if _, err := zero.AppendText(nil); !errors.Is(err, ErrInvalidPrefix) {
		t.Fatalf("零值 AppendText = %v, 期望 ErrInvalidPrefix", err)
	}
	if _, err := zero.MarshalText(); !errors.Is(err, ErrInvalidPrefix) {
		t.Fatalf("零值 MarshalText = %v, 期望 ErrInvalidPrefix", err)
	}
}

func assertValidIPPrefix(t *testing.T, raw, wantStr string, wantBits int, wantIs4, wantIs6 bool) {
	t.Helper()
	p, err := ParseIPPrefix(raw)
	if err != nil {
		t.Fatalf("ParseIPPrefix(%q) 意外失败: %v", raw, err)
	}
	if !p.IsValid() || p.IsZero() || p.String() != wantStr || p.Bits() != wantBits || p.Is4() != wantIs4 || p.Is6() != wantIs6 {
		t.Fatalf("ParseIPPrefix(%q) = (str=%q bits=%d v4=%v v6=%v)", raw, p.String(), p.Bits(), p.Is4(), p.Is6())
	}
	gotPfx, okPfx := p.Prefix()
	gotAddr, okAddr := p.Addr()
	if !okPfx || !okAddr || gotPfx.String() != wantStr || gotAddr != gotPfx.Addr() {
		t.Fatalf("Prefix/Addr 访问器异常: pfx=%v(%v) addr=%v(%v)", gotPfx, okPfx, gotAddr, okAddr)
	}
	p2, err := ParseIPPrefix(p.String())
	if err != nil || !p.Equal(p2) || p.Compare(p2) != 0 {
		t.Fatalf("IPPrefix 幂等性失败: raw=%q canon=%q err=%v", raw, p.String(), err)
	}
}

func TestIPPrefixContainsHostStrictAFIsolationMatrix(t *testing.T) {
	mustPfx := func(s string) IPPrefix {
		t.Helper()
		p, err := ParseIPPrefix(s)
		if err != nil {
			t.Fatalf("ParseIPPrefix(%q) 失败: %v", s, err)
		}
		return p
	}
	mustHost := func(s string) CanonicalHost {
		t.Helper()
		h, err := ParseCanonicalHost(s)
		if err != nil {
			t.Fatalf("ParseCanonicalHost(%q) 失败: %v", s, err)
		}
		return h
	}

	v4Net := mustPfx("192.0.2.99/24")
	v4All := mustPfx("0.0.0.0/0")
	v6Net := mustPfx("2001:db8:1::/48")
	v6LinkLocal := mustPfx("fe80::/10")
	v6All := mustPfx("::/0")
	v4MappedNet := mustPfx("::ffff:192.0.2.0/120")

	hV4 := mustHost("192.0.2.1")
	hV4Out := mustHost("192.0.3.1")
	hV6 := mustHost("2001:db8:1::42")
	hV6Link := mustHost("fe80::1")
	hV6Zoned := mustHost("fe80::1%eth0")
	hV4In6 := mustHost("::ffff:192.0.2.1")
	hDNS := mustHost("web01.prod.internal")
	var hZero CanonicalHost

	matrix := []struct {
		name string
		pfx  IPPrefix
		host CanonicalHost
		want bool
	}{
		{"v4 in v4/24", v4Net, hV4, true},
		{"v4 out v4/24", v4Net, hV4Out, false},
		{"v4 in v4/0", v4All, hV4, true},
		{"v4-mapped NOT in v4/24 (R-M2)", v4Net, hV4In6, false},
		{"v4-mapped NOT in v4/0 (R-M2)", v4All, hV4In6, false},
		{"v4-mapped in v6-mapped/120 (R-M2)", v4MappedNet, hV4In6, true},
		{"v4-mapped in v6/0 (R-M2)", v6All, hV4In6, true},
		{"pure v4 NOT in v6-mapped/120 (R-M2)", v4MappedNet, hV4, false},
		{"pure v4 NOT in v6/0 (R-M2)", v6All, hV4, false},
		{"v6 in v6/48", v6Net, hV6, true},
		{"v6 in v6/0", v6All, hV6, true},
		{"v6 link-local without zone in fe80::/10", v6LinkLocal, hV6Link, true},
		{"v6 link-local WITH zone NOT in fe80::/10 (R-M2)", v6LinkLocal, hV6Zoned, false},
		{"v6 WITH zone NOT in ::/0 (R-M2)", v6All, hV6Zoned, false},
		{"DNS host NOT in v4/0", v4All, hDNS, false},
		{"DNS host NOT in v6/0", v6All, hDNS, false},
		{"zero host NOT in v4/0", v4All, hZero, false},
		{"zero host NOT in v6/0", v6All, hZero, false},
	}
	for _, tc := range matrix {
		if got := tc.pfx.ContainsHost(tc.host); got != tc.want {
			t.Fatalf("%s: %s.ContainsHost(%q) = %v, 期望 %v", tc.name, tc.pfx, tc.host, got, tc.want)
		}
	}
	// ContainsAddr 同步验证带 zone、IPv4-mapped 与无效零值。
	if v6LinkLocal.ContainsAddr(netip.MustParseAddr("fe80::1%eth0")) ||
		v4Net.ContainsAddr(netip.MustParseAddr("::ffff:192.0.2.1")) ||
		!v4MappedNet.ContainsAddr(netip.MustParseAddr("::ffff:192.0.2.1")) ||
		v4All.ContainsAddr(netip.Addr{}) {
		t.Fatal("ContainsAddr 违反 R-M2 地址族隔离或 zone 拒绝不变量")
	}
}

func TestIPPrefixRejectionsCodecsAndOrdering(t *testing.T) {
	badInputs := []string{
		"", " ", " 10.0.0.0/8", "10.0.0.0/8 ", "10.0.0.0/8\n", "10.0.0.0/8\x00",
		"10.0.0.0/8\u2028", "10.0.0.0/8\u2029", string([]byte{0xff, 0xfe}),
		"10.0.0.1", "2001:db8::1", "10.0.0.0/", "/24", "10.0.0.0/-1", "10.0.0.0/33",
		"10.0.0.0/08", "10.0.0.0/+8", "2001:db8::/129", "2001:db8::/064",
		"[2001:db8::]/32", "fe80::1%eth0/64", "fe80::%eth0/10", "example.com/24",
		"999.0.0.0/24", "10.0.0.0/24/24",
	}
	for _, bad := range badInputs {
		if _, err := ParseIPPrefix(bad); !errors.Is(err, ErrInvalidPrefix) {
			t.Fatalf("ParseIPPrefix(%q) = %v, 期望 ErrInvalidPrefix", bad, err)
		}
	}
	assertIPPrefixJSONv2AndReset(t)
	assertIPPrefixCompareTotalOrder(t)
}

func assertIPPrefixJSONv2AndReset(t *testing.T) {
	t.Helper()
	type dto struct {
		Net      IPPrefix `json:"net"`
		Optional IPPrefix `json:"optional,omitzero"`
	}
	p, err := ParseIPPrefix("10.20.30.40/16")
	if err != nil {
		t.Fatalf("ParseIPPrefix 失败: %v", err)
	}
	appended, err := p.AppendText([]byte("cidr="))
	if err != nil || string(appended) != "cidr=10.20.0.0/16" {
		t.Fatalf("AppendText = (%q, %v)", appended, err)
	}
	raw, err := jsonv2.Marshal(dto{Net: p}, jsonv2.Deterministic(true))
	want := `{"net":"10.20.0.0/16"}`
	if err != nil || string(raw) != want {
		t.Fatalf("Marshal(dto) = (%s, %v), 期望 %s", raw, err, want)
	}
	var dec dto
	if err := jsonv2.Unmarshal(raw, &dec); err != nil || !dec.Net.Equal(p) || dec.Optional.IsValid() {
		t.Fatalf("Unmarshal(dto) 异常: dec=%+v err=%v", dec, err)
	}
	var buf bytes.Buffer
	if err := jsonv2.MarshalWrite(&buf, dto{Net: p}, jsonv2.Deterministic(true)); err != nil || buf.String() != want {
		t.Fatalf("MarshalWrite(dto) = (%q, %v)", buf.String(), err)
	}
	// UnmarshalText 失败重置为零值，nil 接收者返回 ErrNilReceiver。
	reset := p
	if err := reset.UnmarshalText([]byte("fe80::1%eth0/64")); !errors.Is(err, ErrInvalidPrefix) || reset.IsValid() {
		t.Fatalf("UnmarshalText 失败后未归零: p=%+v err=%v", reset, err)
	}
	var nilPfx *IPPrefix
	if err := nilPfx.UnmarshalText([]byte("10.0.0.0/8")); !errors.Is(err, ErrNilReceiver) {
		t.Fatalf("nil IPPrefix.UnmarshalText = %v, 期望 ErrNilReceiver", err)
	}
}

func assertIPPrefixCompareTotalOrder(t *testing.T) {
	t.Helper()
	var zero IPPrefix
	p1, _ := ParseIPPrefix("10.0.0.0/8")
	p2, _ := ParseIPPrefix("10.0.0.0/16")
	p3, _ := ParseIPPrefix("192.0.2.0/24")
	p4, _ := ParseIPPrefix("2001:db8::/32")
	ordered := []IPPrefix{zero, p1, p2, p3, p4}
	for i := range ordered {
		if ordered[i].Compare(ordered[i]) != 0 {
			t.Fatalf("IPPrefix.Compare 自反律失败: i=%d", i)
		}
		for j := i + 1; j < len(ordered); j++ {
			if ordered[i].Compare(ordered[j]) >= 0 || ordered[j].Compare(ordered[i]) <= 0 {
				t.Fatalf("IPPrefix.Compare 全序律失败: i=%d (%q) vs j=%d (%q)", i, ordered[i], j, ordered[j])
			}
		}
	}
}

func FuzzParseIPPrefix(f *testing.F) {
	for _, seed := range []string{"10.20.30.40/16", "0.0.0.0/0", "2001:0DB8::1/32", "::ffff:192.0.2.1/120", "fe80::1%eth0/64", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		p, err := ParseIPPrefix(raw)
		if err != nil {
			if !errors.Is(err, ErrInvalidPrefix) || p.IsValid() {
				t.Fatalf("ParseIPPrefix(%q) 错误或有效态异常: p=%+v err=%v", raw, p, err)
			}
			return
		}
		p2, err := ParseIPPrefix(p.String())
		if err != nil || !p.Equal(p2) {
			t.Fatalf("IPPrefix 幂等性失败: raw=%q canon=%q err=%v", raw, p.String(), err)
		}
	})
}
