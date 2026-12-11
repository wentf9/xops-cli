package progressui

import (
	"strings"
	"testing"
)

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

func TestTruncatePathTail_UnicodeAndSeparators(t *testing.T) {
	cases := []struct {
		name    string
		path    string
		maxCols int
		want    string
	}{
		{"fits_verbatim", "a/b/foo.bin", 20, "a/b/foo.bin"},
		{"unix_tail_segments", "very/deep/nested/dir/foo.bin", 12, "\u2026/foo.bin"},
		{"unix_multi_tail_segments", "very/deep/nested/dir/foo.bin", 16, "\u2026/dir/foo.bin"},
		{"windows_tail_segments", `C:\Users\demo\release\foo.bin`, 12, "\u2026\\foo.bin"},
		{"long_basename_tail", "a/b/very_long_archive.tar.gz", 12, "\u2026hive.tar.gz"},
		{"cjk_basename_exact", "a/b/中文报告.bin", 14, "\u2026/中文报告.bin"},
		{"cjk_basename_tight_11", "a/b/中文报告.bin", 11, "\u2026文报告.bin"},
		{"cjk_basename_tight_10", "a/b/中文报告.bin", 10, "\u2026报告.bin"},
		{"combining_mark_safe", "yx\u0301a", 2, "\u2026a"},
		{"single_col_budget", "a/b/foo.bin", 1, "\u2026"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := truncatePathTail(tc.path, tc.maxCols)
			if got != tc.want {
				t.Fatalf("truncatePathTail(%q, %d) = %q, want %q", tc.path, tc.maxCols, got, tc.want)
			}
			if w := stringDisplayWidth(got); w > tc.maxCols {
				t.Fatalf("truncatePathTail(%q, %d) 显示宽度越界: %d > %d", tc.path, tc.maxCols, w, tc.maxCols)
			}
		})
	}
}
