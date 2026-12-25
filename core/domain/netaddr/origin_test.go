package netaddr

import (
	"net/netip"
	"testing"
)

func TestParseAndValidateHTTPOrigin(t *testing.T) {
	valid := []struct {
		raw       string
		origin    string
		authority string
	}{
		{"http://localhost", "http://localhost", "localhost"},
		{"HTTP://LOCALHOST:80/", "http://localhost", "localhost"},
		{"https://MCP.Example.COM:443/", "https://mcp.example.com", "mcp.example.com"},
		{"https://mcp.example.com:8443", "https://mcp.example.com:8443", "mcp.example.com:8443"},
		{"http://127.0.0.1:8080/", "http://127.0.0.1:8080", "127.0.0.1:8080"},
		{"https://[2001:0DB8::1]:443", "https://[2001:db8::1]", "[2001:db8::1]"},
		{"http://[::1]:9000", "http://[::1]:9000", "[::1]:9000"},
	}
	for _, tc := range valid {
		origin, auth, err := ParseHTTPOrigin(tc.raw)
		if err != nil {
			t.Errorf("ParseHTTPOrigin(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if origin != tc.origin || auth != tc.authority {
			t.Errorf("ParseHTTPOrigin(%q) = (%q, %q), want (%q, %q)", tc.raw, origin, auth, tc.origin, tc.authority)
		}
		if err := ValidateHTTPOriginURL(tc.raw); err != nil {
			t.Errorf("ValidateHTTPOriginURL(%q) unexpected error: %v", tc.raw, err)
		}
	}

	invalid := []string{
		"", "ftp://example.com", "https://", "https://example.com/sub",
		"https://example.com//", "https://example.com?a=1", "https://example.com#frag",
		"https://user:pass@example.com", "https://*.example.com", "https://example.com:",
		"https://example.com:0", "https://example.com:080", "https://example.com:70000",
		"https://[fe80::1%eth0]:8443", "https://[127.0.0.1]:8443",
		"https://example.com\u202e", "https://example.com\x00", " https://example.com",
		"https://bad\\host", "https://127.1:8080",
		"http\u017f://example.com", "https://localho\u017ft", "https://xop\u017f.example.com",
	}
	for _, raw := range invalid {
		if _, _, err := ParseHTTPOrigin(raw); err == nil {
			t.Errorf("ParseHTTPOrigin(%q) succeeded, want error", raw)
		}
		if err := ValidateHTTPOriginURL(raw); err == nil {
			t.Errorf("ValidateHTTPOriginURL(%q) succeeded, want error", raw)
		}
	}
}

func TestValidateListenAddr(t *testing.T) {
	validListen := []string{":8080", ":0", "127.0.0.1:0", "127.0.0.1:8080", "[::1]:8443", "localhost:9000", "[fe80::1%eth0]:8080"}
	for _, raw := range validListen {
		if err := ValidateListenAddr(raw); err != nil {
			t.Errorf("ValidateListenAddr(%q) unexpected error: %v", raw, err)
		}
	}
	invalidListen := []string{"", "not-a-port", "*:8080", "127.0.0.1:080", "127.0.0.1:70000", "127.0.0.1:", "127.0.0.1:80\n", " 127.0.0.1:80", "[127.0.0.1]:80", "::1:80"}
	for _, raw := range invalidListen {
		if err := ValidateListenAddr(raw); err == nil {
			t.Errorf("ValidateListenAddr(%q) succeeded, want error", raw)
		}
	}
}

func TestIsLoopbackAddrAndBindHost(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "127.255.0.1", "::1", "::ffff:127.0.0.1"} {
		if !IsLoopbackAddr(netip.MustParseAddr(s)) {
			t.Errorf("IsLoopbackAddr(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"0.0.0.0", "::", "192.0.2.1", "::1%lo0", "::ffff:127.0.0.1%eth0", "fe80::1%eth0"} {
		if IsLoopbackAddr(netip.MustParseAddr(s)) {
			t.Errorf("IsLoopbackAddr(%q) = true, want false", s)
		}
	}
	if IsLoopbackAddr(netip.Addr{}) {
		t.Error("zero netip.Addr must not be loopback")
	}
	for _, h := range []string{"localhost", "LOCALHOST", "127.0.0.1", "::1", "[::1]", "0:0:0:0:0:0:0:1", "::ffff:127.0.0.1", "[::ffff:127.0.0.1]", "::ffff:7f00:1", "0:0:0:0:0:ffff:127.0.0.1"} {
		if !IsLoopbackBindHost(h) || ValidateLoopbackBindHost(h) != nil {
			t.Errorf("loopback host %q: bool=%v err=%v, want (true, nil)", h, IsLoopbackBindHost(h), ValidateLoopbackBindHost(h))
		}
	}
	nonLoopbackHosts := []string{
		"", "*", "0.0.0.0", "::", "[::]", ":::1", "127.0.0.01", "::1%lo0", "[::1%lo0]",
		"[127.0.0.1]", "example.com", "127.0.0.1 ", "localhost\x00",
		"localho\u017ft", "LOCALHO\u017fT", "Localho\u017ft", "[localho\u017ft]",
	}
	for _, h := range nonLoopbackHosts {
		if IsLoopbackBindHost(h) || ValidateLoopbackBindHost(h) == nil {
			t.Errorf("non-loopback host %q: bool=%v err=%v, want (false, err)", h, IsLoopbackBindHost(h), ValidateLoopbackBindHost(h))
		}
	}
}

func TestASCIIFoldHelpersRejectUnicodeCrossFold(t *testing.T) {
	if !EqualFoldASCII("LocalHost", "localhost") || !EqualFoldASCII("HTTPS://", "https://") {
		t.Fatal("EqualFoldASCII must match ASCII case variants")
	}
	for _, pair := range [][2]string{
		{"localho\u017ft", "localhost"},
		{"http\u017f://", "https://"},
		{"\u212a8s.local", "k8s.local"},
		{"g\u0130thub.com", "github.com"},
		{"a", "ab"},
	} {
		if EqualFoldASCII(pair[0], pair[1]) || EqualFoldASCII(pair[1], pair[0]) {
			t.Errorf("EqualFoldASCII(%q, %q) = true, want false", pair[0], pair[1])
		}
	}
	if got := ToLowerASCII("MCP.Example.COM"); got != "mcp.example.com" {
		t.Errorf("ToLowerASCII(ASCII) = %q, want mcp.example.com", got)
	}
	for _, raw := range []string{"g\u0130thub.com", "\u212a8s.local", "localho\u017ft"} {
		if got := ToLowerASCII(raw); got != raw {
			t.Errorf("ToLowerASCII(%q) = %q, want non-ASCII unchanged", raw, got)
		}
	}
}

func FuzzParsePureNoZoneIPParity(f *testing.F) {
	for _, seed := range []string{
		"", "127.0.0.1", "127.0.0.01", "::1", "::", ":::1", "0:0:0:0:0:0:0:1",
		"::ffff:127.0.0.1", "0000:0000:0000:0000:0000:ffff:255.255.255.255",
		"0:0:0:0:0:0::1", "0:0:0:0:0:0:0.0.0.1", "::0.0.0.1", "fe80::1%eth0",
		"127.0.0.1::", "1:2:3:4:5:6::1.2.3.4", "0:0:0:0:0:0:0:0:1",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		gotAddr, gotOK := parsePureNoZoneIP(raw)
		stdAddr, stdErr := netip.ParseAddr(raw)
		stdOK := stdErr == nil && stdAddr.Zone() == ""
		if gotOK != stdOK || (gotOK && gotAddr != stdAddr) {
			t.Fatalf("parsePureNoZoneIP(%q) = (%v, %v), netip.ParseAddr(no-zone) = (%v, %v)", raw, gotAddr, gotOK, stdAddr, stdOK)
		}
	})
}
