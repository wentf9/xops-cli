package progressui

import (
	"strings"
	"testing"
)

// TestSanitizeText_StripsANSI8BitBidiAndInvalidUTF8 验证 sanitizeText 彻底剥离 7-bit/8-bit ANSI 序列、
// Unicode Cf/Bidi 控制字符与非法 UTF-8 字节，同时保留安全多语言文件名。
func TestSanitizeText_StripsANSI8BitBidiAndInvalidUTF8(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"7bit_csi_sgr", "\x1b[31mred\x1b[0m.log", "red.log"},
		{"7bit_osc_bel", "\x1b]0;evil-title\x07safe.txt", "safe.txt"},
		{"7bit_osc_st", "\x1b]2;pwn\x1b\\file.bin", "file.bin"},
		{"8bit_csi", "\u009b31;1mboom\u009b0m", "boom"},
		{"8bit_osc_st", "\u009d0;hijack\u009cok.dat", "ok.dat"},
		{"unicode_bidi_and_seps", "doc\u202eexe.txt\u2066\u2069\u2028\u2029", "docexe.txt"},
		{"invalid_utf8_bytes", "\xff\xfehello-\x80world", "hello-world"},
		{"cjk_preserved", "日志-2026.tar.gz", "日志-2026.tar.gz"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeText(tc.in)
			if got != tc.want {
				t.Fatalf("sanitizeText(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if strings.ContainsAny(got, "\x1b\x07\x00\r\n") {
				t.Fatalf("输出残留控制字符: %q", got)
			}
		})
	}
}
