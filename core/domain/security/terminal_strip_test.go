package security

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestStripTerminalEscapes_AdversarialCorpus(t *testing.T) {
	multiline := TerminalStripOptions{PreserveNewlines: true}
	multilineCases := []struct {
		name string
		in   string
		want string
	}{
		{"plain_fast_path", "hello\tworld\r\nline2\n", "hello\tworld\r\nline2\n"},
		{"sgr_colors", "\x1b[1;32mOK\x1b[0m: \x1b[31merr\x1b[m\n", "OK: err\n"},
		{"osc_st_and_bel", "\x1b]3008;start=id1\x1b\\ops\x1b]0;title\x07\n", "ops\n"},
		{"8bit_csi_and_osc_and_st", "\u009b31mred\u009b0m \u009d0;spoof\u009cok \u009d2;t\x07end", "red ok end"},
		{"dcs_sos_pm_apc_7bit_and_8bit", "\x1bP+q54\x1b\\\x1bXabc\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\\u0090dcs\u009c\u0098sos\u009c\u009epm\u009c\u009fapc\u009cclean", "clean"},
		{"two_byte_and_nf_esc", "\x1b(B\x1b)0\x1b=hello\x1b>\x1b7\x1b8world", "helloworld"},
		{"c0_del_c1_bidi_cf_ls_ps", "a\x00\x07\x08\x7f\u0085\u202e\u200b\ufeff\u2028\u2029b\t\r\n", "ab\t\r\n"},
		{"broken_esc_before_utf8", "\x1b中文\n\x1b[31中文\n\x1b(中文\n\x1b]0;title\x1b中文\n", "中文\n中文\n中文\n中文\n"},
		{"unterminated_osc_and_csi", "keep\x1b[31;1", "keep"},
		{"invalid_utf8_bytes_dropped", "ok\xff\xfeend", "okend"},
	}
	for _, tc := range multilineCases {
		t.Run("multiline/"+tc.name, func(t *testing.T) {
			got := StripTerminalEscapes(tc.in, multiline)
			if got != tc.want {
				t.Fatalf("StripTerminalEscapes(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if !utf8.ValidString(got) {
				t.Fatalf("invalid utf-8 output: %q", got)
			}
		})
	}

	collapsed := TerminalStripOptions{CollapseSpaces: true, MaxBytes: 12}
	if got := StripTerminalEscapes("  \x1b[31merr\x1b[0m\r\n\t\u009d0;t\u009c  hello world  ", collapsed); got != "err hello wo" {
		t.Fatalf("collapsed with maxBytes = %q, want %q", got, "err hello wo")
	}
	if got := StripTerminalEscapes("a\tb\nc", TerminalStripOptions{ExpandTabs: true}); got != "a    bc" {
		t.Fatalf("expandTabs = %q, want %q", got, "a    bc")
	}
	if got := SanitizePromptText("a\u202eb"); got != `a\u202eb` {
		t.Fatalf("SanitizePromptText changed unexpectedly: %q", got)
	}
}

func TestPolicyProfile(t *testing.T) {
	if PolicyProfileInvalid.IsValid() || !PolicyProfileInvalid.IsZero() || PolicyProfileInvalid.String() != "invalid" {
		t.Fatal("PolicyProfile zero value must be fail-closed")
	}
	for _, tc := range []struct {
		raw  string
		want PolicyProfile
		str  string
	}{
		{"direct_operator", PolicyProfileDirectOperator, "direct_operator"},
		{"strict", PolicyProfileStrictOperator, "strict_operator"},
		{"STRICT_OPERATOR", PolicyProfileStrictOperator, "strict_operator"},
		{" strict_agent ", PolicyProfileStrictAgent, "strict_agent"},
	} {
		assertPolicyProfileRoundTrip(t, tc.raw, tc.want, tc.str)
	}
	if _, err := ParsePolicyProfile("unknown"); !errors.Is(err, ErrInvalidPolicyProfile) {
		t.Fatalf("ParsePolicyProfile(unknown) = %v, want ErrInvalidPolicyProfile", err)
	}
	bad := PolicyProfileDirectOperator
	if err := bad.UnmarshalText([]byte("invalid")); !errors.Is(err, ErrInvalidPolicyProfile) || !bad.IsZero() {
		t.Fatalf("UnmarshalText invalid must reset to zero: bad=%v err=%v", bad, err)
	}
}

func assertPolicyProfileRoundTrip(t *testing.T, raw string, want PolicyProfile, wantStr string) {
	t.Helper()
	got, err := ParsePolicyProfile(raw)
	if err != nil || got != want || got.String() != wantStr || !got.IsValid() || got.IsZero() {
		t.Fatalf("ParsePolicyProfile(%q) = (%v, %v), want (%v, nil)", raw, got, err, want)
	}
	txt, err := got.MarshalText()
	if err != nil || string(txt) != wantStr {
		t.Fatalf("MarshalText(%v) = (%q, %v)", got, string(txt), err)
	}
	var round PolicyProfile
	if err := round.UnmarshalText(txt); err != nil || round != got {
		t.Fatalf("UnmarshalText(%q) = (%v, %v)", string(txt), round, err)
	}
}

func TestSharedValidators(t *testing.T) {
	if !HasForbiddenStrictRune('\u202e') || !HasForbiddenStrictRune('\x00') || HasForbiddenStrictRune('A') {
		t.Error("HasForbiddenStrictRune mismatch")
	}
	if !HasForbiddenStrictText("bad\xff") || !HasForbiddenStrictText("a\u2028b") || HasForbiddenStrictText("ok-123") {
		t.Error("HasForbiddenStrictText mismatch")
	}
	if !IsValidEnvVarName("XOPS_TOKEN_1") || IsValidEnvVarName("1BAD") || IsValidEnvVarName("") || IsValidEnvVarName(strings.Repeat("A", 129)) {
		t.Error("IsValidEnvVarName mismatch")
	}
	if !IsValidEnvVarNameMax(strings.Repeat("A", 200), 256) || IsValidEnvVarNameMax(strings.Repeat("A", 200), 128) {
		t.Error("IsValidEnvVarNameMax mismatch")
	}
	if got := TruncateUTF8Bytes("你好世界", 7); got != "你好" {
		t.Errorf("TruncateUTF8Bytes = %q, want %q", got, "你好")
	}
	if !IsValidRFC3339Time(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) || IsValidRFC3339Time(time.Time{}) || IsValidRFC3339Time(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("IsValidRFC3339Time mismatch")
	}
}
