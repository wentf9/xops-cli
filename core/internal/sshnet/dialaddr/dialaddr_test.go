package dialaddr_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dialaddr"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestDialTarget_ZeroValueFailClosed(t *testing.T) {
	var zero dialaddr.DialTarget
	if zero.IsValid() || !zero.IsZero() {
		t.Fatalf("零值 DialTarget 必须无效: valid=%v zero=%v", zero.IsValid(), zero.IsZero())
	}
	if zero.Addr().IsValid() || zero.Network() != "" || zero.JoinHostPort(22) != "" {
		t.Fatalf("零值 DialTarget 访问器须返回空/零值: addr=%v net=%q hp=%q",
			zero.Addr(), zero.Network(), zero.JoinHostPort(22))
	}
	if zero.Equal(zero) {
		t.Fatal("零值 DialTarget 不得与自身相等")
	}
}

func TestTCPNetworkForFamily(t *testing.T) {
	cases := []struct {
		af      option.AddressFamily
		want    string
		wantErr error
	}{
		{option.AddressFamilyAny, "tcp", nil},
		{option.AddressFamilyInet, "tcp4", nil},
		{option.AddressFamilyInet6, "tcp6", nil},
		{option.AddressFamilyUnset, "", ports.ErrInvalidArgument},
		{option.AddressFamily(99), "", ports.ErrInvalidArgument},
	}
	for _, tc := range cases {
		got, err := dialaddr.TCPNetworkForFamily(tc.af)
		if tc.wantErr != nil {
			if !errors.Is(err, tc.wantErr) || got != "" {
				t.Fatalf("TCPNetworkForFamily(%v) = (%q, %v)，期望 Err=%v", tc.af, got, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("TCPNetworkForFamily(%v) = (%q, %v)，期望 (%q, nil)", tc.af, got, err, tc.want)
		}
	}
}

func TestMatchesAddressFamily_PreUnmapMatrix(t *testing.T) {
	v4 := netip.MustParseAddr("127.0.0.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	v6Zone := netip.MustParseAddr("fe80::1%eth0")
	v4In6 := netip.MustParseAddr("::ffff:127.0.0.1")
	v4In6Zone := netip.MustParseAddr("::ffff:127.0.0.1%eth0")
	var invalid netip.Addr

	cases := []struct {
		name string
		addr netip.Addr
		af   option.AddressFamily
		want bool
	}{
		{"invalid_any", invalid, option.AddressFamilyAny, false},
		{"v4_unset", v4, option.AddressFamilyUnset, false},
		{"v6_unknown_enum", v6, option.AddressFamily(77), false},
		{"v4_inet", v4, option.AddressFamilyInet, true},
		{"v6_inet", v6, option.AddressFamilyInet, false},
		{"4in6_inet", v4In6, option.AddressFamilyInet, false},
		{"4in6_zone_inet", v4In6Zone, option.AddressFamilyInet, false},
		{"v4_inet6", v4, option.AddressFamilyInet6, false},
		{"v6_inet6", v6, option.AddressFamilyInet6, true},
		{"v6_zone_inet6", v6Zone, option.AddressFamilyInet6, true},
		{"4in6_inet6", v4In6, option.AddressFamilyInet6, false},
		{"4in6_zone_inet6", v4In6Zone, option.AddressFamilyInet6, false},
		{"v4_any", v4, option.AddressFamilyAny, true},
		{"v6_any", v6, option.AddressFamilyAny, true},
		{"v6_zone_any", v6Zone, option.AddressFamilyAny, true},
		{"4in6_any", v4In6, option.AddressFamilyAny, true},
		{"4in6_zone_any_rejected", v4In6Zone, option.AddressFamilyAny, false},
	}
	for _, tc := range cases {
		if got := dialaddr.MatchesAddressFamily(tc.addr, tc.af); got != tc.want {
			t.Errorf("%s: MatchesAddressFamily(%v, %v) = %v, want %v", tc.name, tc.addr, tc.af, got, tc.want)
		}
	}
}

func TestNormalizeAndFilter_OrderDedupUnmapAndZone(t *testing.T) {
	v4A := netip.MustParseAddr("127.0.0.1")
	v4In6A := netip.MustParseAddr("::ffff:127.0.0.1")
	v4In6B := netip.MustParseAddr("::ffff:192.0.2.5")
	v6A := netip.MustParseAddr("2001:db8::1")
	v6Zone := netip.MustParseAddr("fe80::1%eth0")
	v4In6Zone := netip.MustParseAddr("::ffff:127.0.0.1%eth0")
	v6BadZone := netip.MustParseAddr("fe80::1%eth0;evil")

	// 1. AddressFamilyAny：Unmap 4-in-6 为纯 IPv4 绑定 tcp4、保序去重，拒带区段 4-in-6。
	targets, err := dialaddr.NormalizeAndFilter(
		[]netip.Addr{v4In6A, v6A, v4A, v4In6Zone, v4In6B, v6Zone, v6A},
		option.AddressFamilyAny,
	)
	if err != nil {
		t.Fatalf("NormalizeAndFilter(Any): %v", err)
	}
	want := []struct {
		net  string
		addr string
		hp   string
	}{
		{"tcp4", "127.0.0.1", "127.0.0.1:2222"},
		{"tcp6", "2001:db8::1", "[2001:db8::1]:2222"},
		{"tcp4", "192.0.2.5", "192.0.2.5:2222"},
		{"tcp6", "fe80::1%eth0", "[fe80::1%eth0]:2222"},
	}
	if len(targets) != len(want) {
		t.Fatalf("NormalizeAndFilter(Any) 返回 %d 项，期望 %d: %+v", len(targets), len(want), targets)
	}
	for i, w := range want {
		got := targets[i]
		if !got.IsValid() || got.Network() != w.net || got.Addr().String() != w.addr || got.JoinHostPort(2222) != w.hp {
			t.Fatalf("targets[%d] = (%q, %q, %q)，期望 (%q, %q, %q)",
				i, got.Network(), got.Addr().String(), got.JoinHostPort(2222), w.net, w.addr, w.hp)
		}
	}
	if !targets[0].Equal(targets[0]) || targets[0].Equal(targets[1]) {
		t.Fatal("DialTarget.Equal 语义异常")
	}

	// 2. AddressFamilyInet6 严拒 4-in-6，结果为空返回 ports.ErrNotFound。
	if _, err := dialaddr.NormalizeAndFilter([]netip.Addr{v4A, v4In6A}, option.AddressFamilyInet6); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("Inet6 仅含 IPv4/4-in-6 期望 ErrNotFound，实际=%v", err)
	}

	// 3. AddressFamilyInet 严拒 4-in-6 与纯 IPv6；先族过滤使得无关的坏区段 IPv6 不阻塞 -4 拨号。
	v4Only, err := dialaddr.NormalizeAndFilter([]netip.Addr{v4In6A, v6BadZone, v4A}, option.AddressFamilyInet)
	if err != nil || len(v4Only) != 1 || v4Only[0].Network() != "tcp4" || v4Only[0].Addr() != v4A {
		t.Fatalf("Inet 过滤异常: targets=%+v err=%v", v4Only, err)
	}

	// 4. 通过族过滤但携带非法 IPv6 区段 -> 失败关闭返回 ErrInvalidArgument + ErrInvalidZone。
	if _, err := dialaddr.NormalizeAndFilter([]netip.Addr{v6BadZone}, option.AddressFamilyInet6); !errors.Is(err, ports.ErrInvalidArgument) || !errors.Is(err, netaddr.ErrInvalidZone) {
		t.Fatalf("非法 IPv6 区段期望 ErrInvalidArgument+ErrInvalidZone，实际=%v", err)
	}

	// 5. AddressFamilyUnset / 非法枚举 -> 返回 ErrInvalidArgument；空列表 -> 返回 ErrNotFound。
	if _, err := dialaddr.NormalizeAndFilter([]netip.Addr{v4A}, option.AddressFamilyUnset); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("Unset 期望 ErrInvalidArgument，实际=%v", err)
	}
	if _, err := dialaddr.NormalizeAndFilter(nil, option.AddressFamilyAny); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("空列表期望 ErrNotFound，实际=%v", err)
	}
}
