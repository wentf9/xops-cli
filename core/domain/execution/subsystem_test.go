package execution

import (
	"strings"
	"testing"
)

func TestIsValidSubsystemName(t *testing.T) {
	for _, ok := range []string{"sftp", "netconf", "a", strings.Repeat("x", MaxSubsystemNameBytes), "custom.sub-1_v2@host"} {
		if !IsValidSubsystemName(ok) {
			t.Errorf("IsValidSubsystemName(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{
		"",
		" ",
		"sftp ",
		" sftp",
		"sf tp",
		"sftp\t",
		"sftp\n",
		"sftp\x00",
		"sftp\x1f",
		"sftp\x7f",
		"子系统",
		strings.Repeat("x", MaxSubsystemNameBytes+1),
	} {
		if IsValidSubsystemName(bad) {
			t.Errorf("IsValidSubsystemName(%q) = true, want false", bad)
		}
	}
}
