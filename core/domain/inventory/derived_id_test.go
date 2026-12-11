package inventory

import (
	"strings"
	"testing"
)

func TestAgentSpecPredicatesAndBoundedDerivedID(t *testing.T) {
	var zero AgentSpec
	if zero.IsDefault() || zero.IsDisabled() || zero.IsCustom() {
		t.Fatal("zero AgentSpec predicates must all be false")
	}
	for _, raw := range []string{"default", "DEFAULT", "SSH_AUTH_SOCK", "$SSH_AUTH_SOCK"} {
		sp, err := ParseAgentSpec(raw)
		if err != nil || !sp.IsDefault() || sp.IsDisabled() || sp.IsCustom() {
			t.Fatalf("ParseAgentSpec(%q) predicates mismatch: err=%v", raw, err)
		}
	}
	disabled, err := ParseAgentSpec("None")
	if err != nil || !disabled.IsDisabled() || disabled.IsDefault() || disabled.IsCustom() {
		t.Fatalf("ParseAgentSpec(None) predicates mismatch: err=%v", err)
	}
	custom, err := ParseAgentSpec("/run/user/1000/ssh.sock")
	if err != nil || !custom.IsCustom() || custom.IsDefault() || custom.IsDisabled() {
		t.Fatalf("ParseAgentSpec(custom) predicates mismatch: err=%v", err)
	}

	if got := FormatBoundedDerivedID("host-", "web-01"); got != "host-web-01" {
		t.Fatalf("short FormatBoundedDerivedID = %q", got)
	}
	longNode := strings.Repeat("node-", 25) + "中文"
	derivedHost := FormatBoundedDerivedID("host-", longNode)
	if len(derivedHost) > 128 {
		t.Fatalf("derivedHost exceeded 128 bytes: len=%d", len(derivedHost))
	}
	if _, err := ParseHostID(derivedHost); err != nil {
		t.Fatalf("ParseHostID(%q) failed: %v", derivedHost, err)
	}
	derivedID := FormatBoundedDerivedID("id-", longNode)
	if _, err := ParseIdentityID(derivedID); err != nil {
		t.Fatalf("ParseIdentityID(%q) failed: %v", derivedID, err)
	}

	used := map[string]bool{
		"host-web":   true,
		"host-web-2": true,
	}
	alloc := AllocateBoundedDerivedID("host-", "web", func(cand string) bool { return used[cand] })
	if alloc != "host-web-3" {
		t.Fatalf("AllocateBoundedDerivedID = %q, want host-web-3", alloc)
	}
}
