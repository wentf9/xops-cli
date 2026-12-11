package clikit

import (
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestFormatDiagnosticHost_SanitizesUntrustedANSI(t *testing.T) {
	enabled := termstyle.NewStyler(termstyle.ProfileANSI16)
	disabled := termstyle.Disabled()

	for _, tc := range []struct {
		name        string
		raw         string
		wantColored string
		wantPlain   string
	}{
		{"csi_osc52_bidi", "\x1b[31mweb\x1b]52;c;YQ==\x07\u202e-1\x1b[0m", "\x1b[36m[web-1]\x1b[0m", "[web-1]"},
		{"trailing_bare_esc", "web\x1b", "\x1b[36m[web]\x1b[0m", "[web]"},
		{"unterminated_csi", "web\x1b[31", "\x1b[36m[web]\x1b[0m", "[web]"},
		{"unterminated_osc", "web\x1b]0;evil", "\x1b[36m[web]\x1b[0m", "[web]"},
		{"only_csi", "\x1b[31m", "", ""},
		{"only_bidi", "\u202e", "", ""},
		{"only_csi_whitespace", "\x1b[31m   \x1b[0m", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotColored := formatDiagnosticHost(enabled, tc.raw)
			if gotColored != tc.wantColored {
				t.Fatalf("enabled formatDiagnosticHost(%q) got=%q want=%q", tc.raw, gotColored, tc.wantColored)
			}
			if strings.Contains(gotColored, "\x1b[31m") || strings.Contains(gotColored, "\x1b]52") || strings.Contains(gotColored, "\x1b]0") || strings.ContainsRune(gotColored, '\u202e') {
				t.Fatalf("着色主机标签泄露未净化转义序列: %q", gotColored)
			}
			gotPlain := formatDiagnosticHost(disabled, tc.raw)
			if gotPlain != tc.wantPlain {
				t.Fatalf("disabled formatDiagnosticHost(%q) got=%q want=%q", tc.raw, gotPlain, tc.wantPlain)
			}
		})
	}
}

func TestFormatDiagnosticLine_OmitsEmptyHostWithoutDoubleSpace(t *testing.T) {
	enabled := termstyle.NewStyler(termstyle.ProfileANSI16)
	for _, rawHost := range []string{"", "   "} {
		ev, err := engine.NewDiagnosticEvent(engine.DiagnosticEventSpec{
			Level:     1,
			Scope:     "conn",
			HostLabel: rawHost,
			Message:   "handshake ready",
		})
		if err != nil {
			t.Fatalf("NewDiagnosticEvent(%q): %v", rawHost, err)
		}
		if got := formatDiagnosticLine(ev, false, enabled); got != "\x1b[2mdebug1:\x1b[0m handshake ready\n" {
			t.Fatalf("空主机标签着色行不得含 [] 或双空格: got=%q", got)
		}
		if got := formatDiagnosticLine(ev, false, termstyle.Disabled()); got != "debug1: handshake ready\n" {
			t.Fatalf("空主机标签纯文本行不得含 [] 或双空格: got=%q", got)
		}
	}
}
