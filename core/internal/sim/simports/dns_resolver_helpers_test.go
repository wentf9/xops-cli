package simports

import (
	"strings"
	"testing"
)

func TestNormalizeDNSHost_StrictValidation(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"example.com", "example.com"},
		{"APP.CORP.INTERNAL.", "app.corp.internal"},
		{"app", "app"},
		{"a-1.b-2.example", "a-1.b-2.example"},
		{strings.Repeat("a", 63) + ".example", strings.Repeat("a", 63) + ".example"},
	}
	for _, tc := range valid {
		got, ok := normalizeDNSHost(tc.in)
		if !ok || got != tc.want {
			t.Fatalf("normalizeDNSHost(%q) = (%q, %v)，期望 (%q, true)", tc.in, got, ok, tc.want)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"app..",
		".example",
		"app..example",
		" leading.example",
		"trailing.example ",
		"bad host",
		"ctrl\n.example",
		"bidi\u202e.example",
		"zwsp\u200b.example",
		"sep\u2028.example",
		"bad\xff.example",
		"-lead.example",
		"trail-.example",
		"bad_under.example",
		strings.Repeat("a", 64) + ".example",
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62),
	}
	for _, raw := range invalid {
		if got, ok := normalizeDNSHost(raw); ok || got != "" {
			t.Fatalf("normalizeDNSHost(%q) 应拒绝，实际=(%q, %v)", raw, got, ok)
		}
	}
}
