package probe

import (
	"testing"
	"unicode/utf8"
)

func TestSanitizeProbeDiag_StripsANSIAndRespectsUTF8ByteBudget(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		maxBytes int
		want     string
	}{
		{
			name:     "csi_7bit_and_8bit",
			raw:      "\x1b[31merror:\x1b[0m \u009b1;33mpermission denied\u009b0m",
			maxBytes: 128,
			want:     "error: permission denied",
		},
		{
			name:     "osc_bel_and_st",
			raw:      "\x1b]0;spoofed title\x07ok \x1b]2;another\x1b\\done \u009d0;c1osc\u009cend",
			maxBytes: 128,
			want:     "ok done end",
		},
		{
			name:     "bidi_invalid_utf8_and_whitespace",
			raw:      "  \u202ebad\xff\t\nline  ",
			maxBytes: 128,
			want:     "bad line",
		},
		{
			name:     "multibyte_utf8_exact_budget",
			raw:      "ab中文测试",
			maxBytes: 5,
			want:     "ab中",
		},
		{
			name:     "multibyte_utf8_does_not_overflow_budget",
			raw:      "ab中文测试",
			maxBytes: 4,
			want:     "ab",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeProbeDiag(tc.raw, tc.maxBytes)
			if got != tc.want {
				t.Fatalf("sanitizeProbeDiag(%q, %d) = %q, want %q", tc.raw, tc.maxBytes, got, tc.want)
			}
			if len(got) > tc.maxBytes {
				t.Fatalf("输出字节长度 %d 超过上限 %d: %q", len(got), tc.maxBytes, got)
			}
			if !utf8.ValidString(got) {
				t.Fatalf("输出不是合法 UTF-8: %q", got)
			}
		})
	}
}
