package x11

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
)

func TestParseDisplayValid(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name       string
		raw        string
		wantKind   DisplayKind
		wantHost   string
		wantIP     string
		wantSock   string
		wantDisp   uint32
		wantScreen uint32
		wantPort   uint16
	}{
		{
			name:       "local_colon_zero",
			raw:        ":0",
			wantKind:   DisplayKindUnixLocal,
			wantSock:   "/tmp/.X11-unix/X0",
			wantDisp:   0,
			wantScreen: 0,
			wantPort:   6000,
		},
		{
			name:       "local_colon_with_screen",
			raw:        ":10.2",
			wantKind:   DisplayKindUnixLocal,
			wantSock:   "/tmp/.X11-unix/X10",
			wantDisp:   10,
			wantScreen: 2,
			wantPort:   6010,
		},
		{
			name:       "local_max_bounds",
			raw:        ":59535.65535",
			wantKind:   DisplayKindUnixLocal,
			wantSock:   "/tmp/.X11-unix/X59535",
			wantDisp:   59535,
			wantScreen: 65535,
			wantPort:   65535,
		},
		{
			name:       "unix_prefix",
			raw:        "unix:0",
			wantKind:   DisplayKindUnixLocal,
			wantSock:   "/tmp/.X11-unix/X0",
			wantDisp:   0,
			wantScreen: 0,
			wantPort:   6000,
		},
		{
			name:       "unix_prefix_with_screen",
			raw:        "unix:12.3",
			wantKind:   DisplayKindUnixLocal,
			wantSock:   "/tmp/.X11-unix/X12",
			wantDisp:   12,
			wantScreen: 3,
			wantPort:   6012,
		},
		{
			name:       "macos_xquartz_launchd",
			raw:        "/private/tmp/com.apple.launchd.abc123/org.xquartz:0",
			wantKind:   DisplayKindUnixPath,
			wantSock:   "/private/tmp/com.apple.launchd.abc123/org.xquartz:0",
			wantDisp:   0,
			wantScreen: 0,
			wantPort:   6000,
		},
		{
			name:       "macos_xquartz_launchd_with_screen",
			raw:        "/private/tmp/com.apple.launchd.abc123/org.xquartz:0.1",
			wantKind:   DisplayKindUnixPath,
			wantSock:   "/private/tmp/com.apple.launchd.abc123/org.xquartz:0",
			wantDisp:   0,
			wantScreen: 1,
			wantPort:   6000,
		},
		{
			name:       "unix_abs_short_colon",
			raw:        "/tmp/launch-xyz/:3.4",
			wantKind:   DisplayKindUnixPath,
			wantSock:   "/tmp/launch-xyz/:3",
			wantDisp:   3,
			wantScreen: 4,
			wantPort:   6003,
		},
		{
			name:       "tcp_localhost",
			raw:        "localhost:10.0",
			wantKind:   DisplayKindTCP,
			wantHost:   "localhost",
			wantDisp:   10,
			wantScreen: 0,
			wantPort:   6010,
		},
		{
			name:       "tcp_ipv4",
			raw:        "127.0.0.1:0",
			wantKind:   DisplayKindTCP,
			wantHost:   "127.0.0.1",
			wantIP:     "127.0.0.1",
			wantDisp:   0,
			wantScreen: 0,
			wantPort:   6000,
		},
		{
			name:       "tcp_ipv4_screen",
			raw:        "192.0.2.15:5.2",
			wantKind:   DisplayKindTCP,
			wantHost:   "192.0.2.15",
			wantIP:     "192.0.2.15",
			wantDisp:   5,
			wantScreen: 2,
			wantPort:   6005,
		},
		{
			name:       "tcp_hostname_fqdn",
			raw:        "xserv-01.corp.example.:1.0",
			wantKind:   DisplayKindTCP,
			wantHost:   "xserv-01.corp.example.",
			wantDisp:   1,
			wantScreen: 0,
			wantPort:   6001,
		},
		{
			name:       "tcp_ipv6_loopback",
			raw:        "[::1]:2.1",
			wantKind:   DisplayKindTCP,
			wantHost:   "::1",
			wantIP:     "::1",
			wantDisp:   2,
			wantScreen: 1,
			wantPort:   6002,
		},
		{
			name:       "tcp_ipv6_global",
			raw:        "[2001:db8::10]:11",
			wantKind:   DisplayKindTCP,
			wantHost:   "2001:db8::10",
			wantIP:     "2001:db8::10",
			wantDisp:   11,
			wantScreen: 0,
			wantPort:   6011,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := ParseDisplay(tc.raw)
			if err != nil {
				t.Fatalf("ParseDisplay(%q) unexpected error: %v", tc.raw, err)
			}
			if !d.IsValid() || d.IsZero() {
				t.Fatalf("ParseDisplay(%q) returned invalid Display: %+v", tc.raw, d)
			}
			if d.Raw() != tc.raw || d.Kind() != tc.wantKind || d.Host() != tc.wantHost ||
				d.SocketPath() != tc.wantSock || d.DisplayNumber() != tc.wantDisp ||
				d.ScreenNumber() != tc.wantScreen || d.TCPPort() != tc.wantPort {
				t.Fatalf("ParseDisplay(%q) = {kind:%v host:%q sock:%q disp:%d scr:%d port:%d}, want {kind:%v host:%q sock:%q disp:%d scr:%d port:%d}",
					tc.raw, d.Kind(), d.Host(), d.SocketPath(), d.DisplayNumber(), d.ScreenNumber(), d.TCPPort(),
					tc.wantKind, tc.wantHost, tc.wantSock, tc.wantDisp, tc.wantScreen, tc.wantPort)
			}
			if tc.wantIP == "" {
				if d.IP().IsSome() {
					t.Fatalf("ParseDisplay(%q) IP expected None, got %v", tc.raw, d.IP())
				}
			} else {
				wantAddr := netip.MustParseAddr(tc.wantIP)
				gotAddr, ok := d.IP().Get()
				if !ok || gotAddr != wantAddr {
					t.Fatalf("ParseDisplay(%q) IP = (%v, %v), want %v", tc.raw, gotAddr, ok, wantAddr)
				}
			}
		})
	}
}

func TestParseDisplayInvalidAndZeroFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	var zero Display
	if zero.IsValid() || !zero.IsZero() || zero.Kind() != DisplayKindInvalid || zero.Raw() != "" ||
		zero.Host() != "" || zero.SocketPath() != "" || zero.TCPPort() != 0 || zero.DisplayNumberString() != "" {
		t.Fatalf("zero Display must fail closed: %+v", zero)
	}

	invalidCases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"spaces_only", "   "},
		{"leading_space", " :0"},
		{"trailing_space", ":0 "},
		{"newline", ":0\n"},
		{"carriage_return", ":0\r"},
		{"nul_byte", ":0\x00"},
		{"tab", ":0\t"},
		{"esc", ":0\x1b"},
		{"bidi_rlo", ":0\u202e"},
		{"oversized_513", "/" + strings.Repeat("a", 510) + ":0"},
		{"display_port_overflow", ":59536"},
		{"display_huge", ":99999"},
		{"tcp_port_overflow", "localhost:59536"},
		{"screen_overflow", ":0.65536"},
		{"negative_display", ":-1"},
		{"plus_display", ":+0"},
		{"non_digit_display", ":abc"},
		{"leading_zero_display", ":00"},
		{"leading_zero_screen", ":0.01"},
		{"empty_screen_after_dot", ":0."},
		{"empty_display_before_dot", ":.0"},
		{"double_dot_screen", ":0.1.2"},
		{"bare_colon", ":"},
		{"unix_no_number", "unix:"},
		{"localhost_no_number", "localhost:"},
		{"host_no_colon", "localhost"},
		{"unbracketed_ipv6", "::1:0"},
		{"bracket_missing_close", "[::1:0"},
		{"bracket_missing_colon", "[::1]0"},
		{"bracket_ipv4", "[127.0.0.1]:0"},
		{"bracket_empty", "[]:0"},
		{"bracket_zone", "[fe80::1%eth0]:0"},
		{"leading_dash_host", "-evil:0"},
		{"shell_semicolon", "host;id:0"},
		{"shell_pipe", "host|sh:0"},
		{"space_in_host", "host name:0"},
		{"empty_label_host", "a..b:0"},
		{"slash_in_host", "foo/bar:0"},
		{"unix_double_slash", "//tmp/xquartz:0"},
		{"unix_dotdot", "/tmp/../etc/x:0"},
		{"unix_dot_seg", "/tmp/./x:0"},
		{"unix_no_colon", "/tmp/no-colon-socket"},
		{"unix_backslash", `/tmp/foo\bar:0`},
		{"unix_colon_in_parent_dir", "/tmp/dir:0/sock"},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := ParseDisplay(tc.raw)
			if !errors.Is(err, ports.ErrInvalidArgument) {
				t.Fatalf("ParseDisplay(%q) error = %v, want ErrInvalidArgument", tc.raw, err)
			}
			if d.IsValid() || !d.IsZero() {
				t.Fatalf("ParseDisplay(%q) returned non-zero Display on error: %+v", tc.raw, d)
			}
		})
	}
}
