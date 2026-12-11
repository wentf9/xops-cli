package termstyle

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestStylerZeroAndConstructors(t *testing.T) {
	var zero Styler
	if zero.Enabled() || zero.Profile() != ProfileNone {
		t.Fatalf("zero Styler = (enabled=%v, profile=%v), want (false, ProfileNone)", zero.Enabled(), zero.Profile())
	}
	if got := zero.Paint(RoleError, "boom"); got != "boom" {
		t.Errorf("zero Styler.Paint = %q, want %q", got, "boom")
	}
	if Disabled() != zero {
		t.Error("Disabled() must equal zero Styler")
	}
	invalid := NewStyler(Profile(99))
	if invalid.Enabled() || invalid.Profile() != ProfileNone {
		t.Errorf("NewStyler(99) = (enabled=%v, profile=%v), want (false, ProfileNone)", invalid.Enabled(), invalid.Profile())
	}
	corrupt := Styler{profile: Profile(99)}
	if corrupt.Enabled() || corrupt.Profile() != ProfileNone || corrupt.Paint(RoleError, "x") != "x" {
		t.Error("corrupt internal Styler must fail closed")
	}
	for _, p := range []Profile{ProfileANSI16, ProfileANSI256, ProfileTrueColor} {
		st := NewStyler(p)
		if !st.Enabled() || st.Profile() != p {
			t.Errorf("NewStyler(%v) = (enabled=%v, profile=%v)", p, st.Enabled(), st.Profile())
		}
	}
}

func TestStylerPaintAllRoles(t *testing.T) {
	st := NewStyler(ProfileANSI16)
	cases := []struct {
		role Role
		want string
	}{
		{role: RoleNone, want: "txt"},
		{role: Role(99), want: "txt"},
		{role: RoleError, want: "\x1b[31mtxt\x1b[0m"},
		{role: RoleErrorStrong, want: "\x1b[1;31mtxt\x1b[0m"},
		{role: RoleWarn, want: "\x1b[33mtxt\x1b[0m"},
		{role: RoleSuccess, want: "\x1b[32mtxt\x1b[0m"},
		{role: RoleInfo, want: "\x1b[34mtxt\x1b[0m"},
		{role: RoleChanged, want: "\x1b[36mtxt\x1b[0m"},
		{role: RoleDebug, want: "\x1b[2mtxt\x1b[0m"},
		{role: RoleHeading, want: "\x1b[1mtxt\x1b[0m"},
		{role: RoleTableHeader, want: "\x1b[2mtxt\x1b[0m"},
		{role: RoleLabel, want: "\x1b[2mtxt\x1b[0m"},
		{role: RoleMuted, want: "\x1b[2mtxt\x1b[0m"},
		{role: RoleAccent, want: "\x1b[36mtxt\x1b[0m"},
		{role: RoleHint, want: "\x1b[36mtxt\x1b[0m"},
		{role: RoleHighlight, want: "\x1b[7mtxt\x1b[0m"},
		{role: RoleMatch, want: "\x1b[1;4mtxt\x1b[0m"},
		{role: RoleMatchSel, want: "\x1b[7;1;4mtxt\x1b[0m"},
		{role: RoleDir, want: "\x1b[1;34mtxt\x1b[0m"},
		{role: RoleSymlink, want: "\x1b[36mtxt\x1b[0m"},
		{role: RoleExecutable, want: "\x1b[32mtxt\x1b[0m"},
		{role: RoleSpecial, want: "\x1b[33mtxt\x1b[0m"},
	}
	for _, tc := range cases {
		if got := st.Paint(tc.role, "txt"); got != tc.want {
			t.Errorf("Paint(%v, \"txt\") = %q, want %q", tc.role, got, tc.want)
		}
		if got := st.Paint(tc.role, ""); got != "" {
			t.Errorf("Paint(%v, \"\") = %q, want empty", tc.role, got)
		}
		if got := Disabled().Paint(tc.role, "txt"); got != "txt" {
			t.Errorf("Disabled().Paint(%v, \"txt\") = %q, want \"txt\"", tc.role, got)
		}
	}
}

func TestStylerConvenienceMethods(t *testing.T) {
	st := NewStyler(ProfileTrueColor)
	off := Disabled()
	checks := []struct {
		name string
		fn   func(Styler, string) string
		role Role
	}{
		{name: "Error", fn: Styler.Error, role: RoleError},
		{name: "ErrorStrong", fn: Styler.ErrorStrong, role: RoleErrorStrong},
		{name: "Warn", fn: Styler.Warn, role: RoleWarn},
		{name: "Success", fn: Styler.Success, role: RoleSuccess},
		{name: "Info", fn: Styler.Info, role: RoleInfo},
		{name: "Changed", fn: Styler.Changed, role: RoleChanged},
		{name: "Debug", fn: Styler.Debug, role: RoleDebug},
		{name: "Heading", fn: Styler.Heading, role: RoleHeading},
		{name: "TableHeader", fn: Styler.TableHeader, role: RoleTableHeader},
		{name: "Label", fn: Styler.Label, role: RoleLabel},
		{name: "Muted", fn: Styler.Muted, role: RoleMuted},
		{name: "Accent", fn: Styler.Accent, role: RoleAccent},
		{name: "Hint", fn: Styler.Hint, role: RoleHint},
		{name: "Highlight", fn: Styler.Highlight, role: RoleHighlight},
		{name: "Dir", fn: Styler.Dir, role: RoleDir},
		{name: "Symlink", fn: Styler.Symlink, role: RoleSymlink},
		{name: "Executable", fn: Styler.Executable, role: RoleExecutable},
		{name: "Special", fn: Styler.Special, role: RoleSpecial},
	}
	for _, tc := range checks {
		if got, want := tc.fn(st, "val"), st.Paint(tc.role, "val"); got != want {
			t.Errorf("%s enabled = %q, want %q", tc.name, got, want)
		}
		if got := tc.fn(off, "val"); got != "val" {
			t.Errorf("%s disabled = %q, want \"val\"", tc.name, got)
		}
	}
}

func TestStylerPaintMultiline(t *testing.T) {
	st := NewStyler(ProfileANSI16)
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "two_LF_lines", in: "a\nb", want: "\x1b[31ma\x1b[0m\n\x1b[31mb\x1b[0m"},
		{name: "blank_middle_LF", in: "a\n\nb", want: "\x1b[31ma\x1b[0m\n\n\x1b[31mb\x1b[0m"},
		{name: "trailing_LF", in: "a\n", want: "\x1b[31ma\x1b[0m\n"},
		{name: "only_LF", in: "\n\n", want: "\n\n"},
		{name: "CRLF_lines", in: "a\r\nb\r\n", want: "\x1b[31ma\x1b[0m\r\n\x1b[31mb\x1b[0m\r\n"},
		{name: "blank_middle_CRLF", in: "a\r\n\r\nb", want: "\x1b[31ma\x1b[0m\r\n\r\n\x1b[31mb\x1b[0m"},
		{name: "only_CRLF", in: "\r\n", want: "\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := st.Paint(RoleError, tc.in); got != tc.want {
				t.Errorf("Paint(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if got := Disabled().Paint(RoleError, tc.in); got != tc.in {
				t.Errorf("Disabled().Paint(%q) = %q, want unchanged", tc.in, got)
			}
		})
	}
}

func TestStylerPaintUntrustedSanitization(t *testing.T) {
	st := NewStyler(ProfileANSI16)
	off := Disabled()
	cases := []struct {
		name      string
		raw       string
		wantClean string
	}{
		{name: "CSI_SGR_injection", raw: "ok\x1b[0m\x1b[31mfake", wantClean: "okfake"},
		{name: "OSC52_clipboard_BEL", raw: "host\x1b]52;c;SGVsbG8=\x07name", wantClean: "hostname"},
		{name: "OSC_title_ST", raw: "a\x1b]0;pwned\x1b\\b", wantClean: "ab"},
		{name: "C1_8bit_CSI", raw: "a\u009b31mb", wantClean: "ab"},
		{name: "C1_8bit_OSC", raw: "a\u009d0;evil\u009cb", wantClean: "ab"},
		{name: "Bidi_RLO_U202E", raw: "safe\u202eevil", wantClean: "safeevil"},
		{name: "C0_controls", raw: "a\x00\x07\nb", wantClean: "ab"},
		{name: "escape_only", raw: "\x1b[31m\x1b]52;c;YQ==\x07", wantClean: ""},
		{name: "invalid_UTF8_bytes", raw: string([]byte{'a', 0xff, 0xfe, 'b'}), wantClean: "ab"},
		{name: "invalid_UTF8_with_escape", raw: string([]byte{'a', 0xff, 0x1b, '[', '3', '1', 'm', 0xfe, 'b'}), wantClean: "ab"},
		{name: "invalid_UTF8_only", raw: string([]byte{0xff, 0xfe, 0x80}), wantClean: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertUntrustedSanitization(t, off, st, tc.raw, tc.wantClean)
		})
	}
}

func assertUntrustedSanitization(t *testing.T, off, on Styler, raw, wantClean string) {
	t.Helper()
	gotOff := off.PaintUntrusted(RoleSuccess, raw)
	if gotOff != wantClean {
		t.Errorf("Disabled().PaintUntrusted(%q) = %q, want %q", raw, gotOff, wantClean)
	}
	if !utf8.ValidString(gotOff) {
		t.Errorf("Disabled().PaintUntrusted(%q) produced invalid UTF-8: %q", raw, gotOff)
	}
	if strings.ContainsRune(gotOff, '\x1b') {
		t.Errorf("Disabled().PaintUntrusted(%q) leaked ESC: %q", raw, gotOff)
	}
	wantOn := ""
	if wantClean != "" {
		wantOn = "\x1b[32m" + wantClean + "\x1b[0m"
	}
	gotOn := on.PaintUntrusted(RoleSuccess, raw)
	if gotOn != wantOn {
		t.Errorf("Enabled.PaintUntrusted(%q) = %q, want %q", raw, gotOn, wantOn)
	}
	if !utf8.ValidString(gotOn) {
		t.Errorf("Enabled.PaintUntrusted(%q) produced invalid UTF-8: %q", raw, gotOn)
	}
	if gotOn != "" {
		inner := strings.TrimSuffix(strings.TrimPrefix(gotOn, "\x1b[32m"), "\x1b[0m")
		if inner != gotOff || strings.ContainsRune(inner, '\x1b') {
			t.Errorf("Enabled.PaintUntrusted(%q) inner payload = %q, want %q with no stray escapes", raw, inner, gotOff)
		}
	}
}

func TestStylerPaintSpans(t *testing.T) {
	st := NewStyler(ProfileANSI16)
	cases := []struct {
		name      string
		text      string
		spans     []Span
		baseRole  Role
		matchRole Role
		want      string
	}{
		{
			name:      "empty_runes",
			text:      "",
			spans:     []Span{{Start: 0, End: 1}},
			baseRole:  RoleHighlight,
			matchRole: RoleMatchSel,
			want:      "",
		},
		{
			name:      "no_spans_uses_baseRole",
			text:      "ls -la",
			spans:     nil,
			baseRole:  RoleHighlight,
			matchRole: RoleMatchSel,
			want:      "\x1b[7mls -la\x1b[0m",
		},
		{
			name:      "unselected_single_match",
			text:      "git status",
			spans:     []Span{{Start: 4, End: 10}},
			baseRole:  RoleNone,
			matchRole: RoleMatch,
			want:      "git \x1b[1;4mstatus\x1b[0m",
		},
		{
			name:      "selected_single_match",
			text:      "git status",
			spans:     []Span{{Start: 4, End: 10}},
			baseRole:  RoleHighlight,
			matchRole: RoleMatchSel,
			want:      "\x1b[7mgit \x1b[0m\x1b[7;1;4mstatus\x1b[0m",
		},
		{
			name:      "baseRole_with_RoleNone_match_before_inside_after",
			text:      "git status now",
			spans:     []Span{{Start: 4, End: 10}},
			baseRole:  RoleHighlight,
			matchRole: RoleNone,
			want:      "\x1b[7mgit \x1b[0mstatus\x1b[7m now\x1b[0m",
		},
		{
			name:      "all_out_of_bounds_and_inverted_spans_preserve_baseRole",
			text:      "ls -la",
			spans:     []Span{{Start: -5, End: -1}, {Start: 6, End: 10}, {Start: 4, End: 2}, {Start: 3, End: 3}},
			baseRole:  RoleHighlight,
			matchRole: RoleMatchSel,
			want:      "\x1b[7mls -la\x1b[0m",
		},
		{
			name:      "unsorted_overlapping_adjacent_out_of_bounds",
			text:      "abcdef",
			spans:     []Span{{Start: 10, End: 20}, {Start: 4, End: 2}, {Start: -3, End: 2}, {Start: 2, End: 4}, {Start: 1, End: 3}},
			baseRole:  RoleNone,
			matchRole: RoleMatch,
			want:      "\x1b[1;4mabcd\x1b[0mef",
		},
		{
			name:      "equal_start_and_disjoint_spans",
			text:      "abcdef",
			spans:     []Span{{Start: 4, End: 5}, {Start: 1, End: 3}, {Start: 1, End: 2}, {Start: 1, End: 2}},
			baseRole:  RoleNone,
			matchRole: RoleMatch,
			want:      "a\x1b[1;4mbc\x1b[0md\x1b[1;4me\x1b[0mf",
		},
		{
			name:      "CJK_and_Emoji_rune_boundaries",
			text:      "a\u4e2d\U0001f680\u6587z",
			spans:     []Span{{Start: 1, End: 3}},
			baseRole:  RoleNone,
			matchRole: RoleMatch,
			want:      "a\x1b[1;4m\u4e2d\U0001f680\x1b[0m\u6587z",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runes := []rune(tc.text)
			if got := st.PaintSpans(runes, tc.spans, tc.baseRole, tc.matchRole); got != tc.want {
				t.Errorf("PaintSpans = %q, want %q", got, tc.want)
			}
			if got := Disabled().PaintSpans(runes, tc.spans, tc.baseRole, tc.matchRole); got != tc.text {
				t.Errorf("Disabled().PaintSpans = %q, want %q", got, tc.text)
			}
		})
	}
}

func TestStylerPaintSpansDoesNotMutateInput(t *testing.T) {
	st := NewStyler(ProfileANSI16)
	spans := []Span{{Start: 4, End: 6}, {Start: 0, End: 2}}
	_ = st.PaintSpans([]rune("abcdef"), spans, RoleNone, RoleMatch)
	if spans[0] != (Span{Start: 4, End: 6}) || spans[1] != (Span{Start: 0, End: 2}) {
		t.Fatalf("PaintSpans mutated caller spans: %+v", spans)
	}
}

func TestStylerHostPrefix(t *testing.T) {
	st := NewStyler(ProfileANSI16)
	off := Disabled()

	if got := st.HostPrefix(""); got != "" {
		t.Errorf("HostPrefix(\"\") = %q, want empty", got)
	}
	if got := off.HostPrefix(""); got != "" {
		t.Errorf("Disabled().HostPrefix(\"\") = %q, want empty", got)
	}
	if got := st.HostPrefix("\x1b[31m\x1b]52;c;YQ==\x07"); got != "" {
		t.Errorf("HostPrefix(escape-only) = %q, want empty", got)
	}

	raw := "web-\x1b[0m01\u202e"
	if got := off.HostPrefix(raw); got != "[web-01]" {
		t.Errorf("Disabled().HostPrefix(%q) = %q, want %q", raw, got, "[web-01]")
	}
	p1 := st.HostPrefix(raw)
	p2 := NewStyler(ProfileTrueColor).HostPrefix("web-01")
	if p1 != p2 {
		t.Errorf("HostPrefix determinism mismatch: %q vs %q", p1, p2)
	}
	if !strings.HasSuffix(p1, "[web-01]\x1b[0m") {
		t.Errorf("HostPrefix(%q) = %q, want suffix %q", raw, p1, "[web-01]\x1b[0m")
	}

	allowed := map[string]bool{
		"\x1b[36m": true,
		"\x1b[32m": true,
		"\x1b[33m": true,
		"\x1b[34m": true,
		"\x1b[35m": true,
		"\x1b[96m": true,
	}
	hit := make(map[string]bool, len(allowed))
	for i := range 64 {
		label := "host-" + string(rune('a'+i%26)) + string(rune('0'+i/26))
		got := st.HostPrefix(label)
		wantSuffix := "[" + label + "]\x1b[0m"
		prefix, ok := strings.CutSuffix(got, wantSuffix)
		if !ok || !allowed[prefix] {
			t.Fatalf("HostPrefix(%q) = %q has unexpected open sequence %q", label, got, prefix)
		}
		hit[prefix] = true
	}
	if len(hit) != len(allowed) {
		t.Errorf("HostPrefix hit %d/%d palette colors, want all 6", len(hit), len(allowed))
	}
}
