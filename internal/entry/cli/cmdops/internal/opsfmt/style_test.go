package opsfmt_test

import (
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops/internal/opsfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestRoleMappings_ExhaustiveAndFailClosed(t *testing.T) {
	nodeCases := []struct {
		in   playbook.NodeStatus
		want termstyle.Role
	}{
		{playbook.NodeStatusInvalid, termstyle.RoleNone},
		{playbook.NodeStatusSucceeded, termstyle.RoleSuccess},
		{playbook.NodeStatusChanged, termstyle.RoleChanged},
		{playbook.NodeStatusFailed, termstyle.RoleError},
		{playbook.NodeStatusAborted, termstyle.RoleWarn},
		{playbook.NodeStatusOutcomeUnknown, termstyle.RoleWarn},
	}
	for _, tc := range nodeCases {
		if got := opsfmt.PlaybookNodeStatusRole(tc.in); got != tc.want {
			t.Fatalf("PlaybookNodeStatusRole(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}

	stepCases := []struct {
		in   playbook.StepStatus
		want termstyle.Role
	}{
		{playbook.StepStatusInvalid, termstyle.RoleNone},
		{playbook.StepStatusSucceeded, termstyle.RoleSuccess},
		{playbook.StepStatusChanged, termstyle.RoleChanged},
		{playbook.StepStatusSkipped, termstyle.RoleMuted},
		{playbook.StepStatusFailed, termstyle.RoleError},
		{playbook.StepStatusAborted, termstyle.RoleWarn},
		{playbook.StepStatusOutcomeUnknown, termstyle.RoleWarn},
	}
	for _, tc := range stepCases {
		if got := opsfmt.PlaybookStepStatusRole(tc.in); got != tc.want {
			t.Fatalf("PlaybookStepStatusRole(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}

	assertDoctorAndAuditRoles(t)
}

func assertDoctorAndAuditRoles(t *testing.T) {
	t.Helper()
	sevCases := []struct {
		in   engine.DoctorSeverity
		want termstyle.Role
	}{
		{engine.DoctorSeverityInvalid, termstyle.RoleNone},
		{engine.DoctorSeverityInfo, termstyle.RoleInfo},
		{engine.DoctorSeverityWarn, termstyle.RoleWarn},
		{engine.DoctorSeverityError, termstyle.RoleErrorStrong},
	}
	for _, tc := range sevCases {
		if got := opsfmt.DoctorSeverityRole(tc.in); got != tc.want {
			t.Fatalf("DoctorSeverityRole(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}

	fixCases := []struct {
		in   engine.DoctorFixStatus
		want termstyle.Role
	}{
		{engine.DoctorFixStatusInvalid, termstyle.RoleNone},
		{engine.DoctorFixStatusPlanned, termstyle.RoleChanged},
		{engine.DoctorFixStatusApplied, termstyle.RoleSuccess},
		{engine.DoctorFixStatusNoOp, termstyle.RoleMuted},
		{engine.DoctorFixStatusSkipped, termstyle.RoleWarn},
		{engine.DoctorFixStatusFailed, termstyle.RoleErrorStrong},
	}
	for _, tc := range fixCases {
		if got := opsfmt.DoctorFixStatusRole(tc.in); got != tc.want {
			t.Fatalf("DoctorFixStatusRole(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}

	riskCases := []struct {
		in   security.RiskLevel
		want termstyle.Role
	}{
		{security.RiskSafe, termstyle.RoleSuccess},
		{security.RiskModerate, termstyle.RoleWarn},
		{security.RiskDangerous, termstyle.RoleErrorStrong},
		{security.RiskUnknown, termstyle.RoleWarn},
	}
	for _, tc := range riskCases {
		if got := opsfmt.AuditRiskRole(tc.in); got != tc.want {
			t.Fatalf("AuditRiskRole(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}

	outcomeCases := []struct {
		in   string
		want termstyle.Role
	}{
		{"succeeded", termstyle.RoleSuccess},
		{"failed", termstyle.RoleError},
		{"denied", termstyle.RoleError},
		{"aborted_by_crash", termstyle.RoleError},
		{"pending", termstyle.RoleWarn},
		{"canceled", termstyle.RoleWarn},
		{"outcome_unknown", termstyle.RoleWarn},
		{"escalated", termstyle.RoleChanged},
		{"other", termstyle.RoleNone},
	}
	for _, tc := range outcomeCases {
		if got := opsfmt.AuditOutcomeRole(tc.in); got != tc.want {
			t.Fatalf("AuditOutcomeRole(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestPaintParamAndSanitizeBeforeTruncate(t *testing.T) {
	stOn := termstyle.NewStyler(termstyle.ProfileANSI16)
	stOff := termstyle.Disabled()

	payload := "\x1b[31m\x1b]52;c;ZXZpbA==\x07\u202e" + strings.Repeat("a", 2048)
	gotOn := opsfmt.PaintParam(stOn, termstyle.RoleAccent, payload)
	if !strings.HasPrefix(gotOn, "\x1b[36m") || !strings.HasSuffix(gotOn, "\x1b[0m") {
		t.Fatalf("PaintParam must wrap cleanly with opening and closing SGR: %q", gotOn)
	}
	if strings.Contains(gotOn, "52;c") || strings.ContainsRune(gotOn, '\u202e') || strings.Contains(gotOn, "\x1b[31m") {
		t.Fatalf("PaintParam leaked injected escapes: %q", gotOn)
	}
	gotOff := opsfmt.PaintParam(stOff, termstyle.RoleAccent, payload)
	if strings.Contains(gotOff, "\x1b") || strings.ContainsRune(gotOff, '\u202e') {
		t.Fatalf("PaintParam disabled leaked escapes: %q", gotOff)
	}

	detail := opsfmt.CompactAuditDetail("\x1b[31m"+"\x1b]52;c;bad\x07"+"echo hello-world", "", nil, nil, 16)
	if detail != "echo hello-world" || strings.Contains(detail, "\x1b") {
		t.Fatalf("CompactAuditDetail did not sanitize before width check: %q", detail)
	}

	lines := opsfmt.ConciseStderrLines("\x1b[31merr1\x1b[0m\n\x1b]52;c;ZXZpbA==\x07err2\u202e")
	if len(lines) != 2 || lines[0] != "err1" || lines[1] != "err2" {
		t.Fatalf("ConciseStderrLines mismatch: %#v", lines)
	}

	plain := "  inventory: [ok]"
	styled := opsfmt.StyleLeadingPrefix(plain, stOn, termstyle.RoleHeading)
	if termkit.SanitizeDisplay(styled) != plain || !strings.Contains(styled, stOn.Heading("inventory:")) {
		t.Fatalf("StyleLeadingPrefix mismatch: %q", styled)
	}
	if opsfmt.StyleLeadingPrefix(plain, stOff, termstyle.RoleHeading) != plain {
		t.Fatalf("StyleLeadingPrefix disabled must be identical")
	}
}
