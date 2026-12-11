package termkit_test

import (
	"testing"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
)

func TestFormatIECAndCompact(t *testing.T) {
	cases := []struct {
		size    int64
		spaced  string
		compact string
	}{
		{-1, "-", ""},
		{0, "0 B", "0B"},
		{512, "512 B", "512B"},
		{1024, "1.0 KiB", "1.0KiB"},
		{1536, "1.5 KiB", "1.5KiB"},
		{2 * 1024 * 1024, "2.0 MiB", "2.0MiB"},
		{3 * 1024 * 1024 * 1024, "3.0 GiB", "3.0GiB"},
	}
	for _, tc := range cases {
		if got := termkit.FormatIEC(tc.size); got != tc.spaced {
			t.Fatalf("FormatIEC(%d) = %q, want %q", tc.size, got, tc.spaced)
		}
		if tc.size >= 0 {
			if got := termkit.FormatIECCompact(uint64(tc.size)); got != tc.compact {
				t.Fatalf("FormatIECCompact(%d) = %q, want %q", tc.size, got, tc.compact)
			}
		}
	}
	if got := termkit.FormatIECRateCompact(2048); got != "2.0KiB/s" {
		t.Fatalf("FormatIECRateCompact(2048) = %q, want 2.0KiB/s", got)
	}
}

func TestParseByteSize(t *testing.T) {
	valid := map[string]int64{
		"0":     0,
		"128":   128,
		"64KiB": 64 * 1024,
		"10m":   10 * 1024 * 1024,
		"2KB":   2000,
		"1GiB":  1024 * 1024 * 1024,
	}
	for raw, want := range valid {
		got, ok := termkit.ParseByteSize(raw)
		if !ok || got != want {
			t.Fatalf("ParseByteSize(%q) = (%d, %v), want (%d, true)", raw, got, ok, want)
		}
	}
	for _, bad := range []string{"", "-5", "abc", "10XB", "99999999999999999999GiB"} {
		if _, ok := termkit.ParseByteSize(bad); ok {
			t.Fatalf("ParseByteSize(%q) 应失败", bad)
		}
	}
}

func TestWidthEmojiAndPadRightCols(t *testing.T) {
	if w := termkit.StringWidth("中文"); w != 4 {
		t.Fatalf("StringWidth(中文) = %d, want 4", w)
	}
	for _, s := range []string{"✅", "⚡", "⭐", "⌚", "🇨🇳"} {
		if w := termkit.StringWidth(s); w != 2 {
			t.Fatalf("StringWidth(%q) = %d, want 2", s, w)
		}
	}
	padded := termkit.PadRightCols("节点ID", 10)
	if termkit.StringWidth(padded) != 10 {
		t.Fatalf("PadRightCols 宽度 = %d, want 10", termkit.StringWidth(padded))
	}
	if got := termkit.TruncateCols("中文abc", 5); got != "中文a" {
		t.Fatalf("TruncateCols = %q, want 中文a", got)
	}
}

func TestSanitizeDisplayAndLogLine(t *testing.T) {
	raw := "\x1b[31mhi\x1b[0m\t\u202eevil\xc2\x9b31m!"
	if got := termkit.SanitizeDisplay(raw); got != "hievil!" {
		t.Fatalf("SanitizeDisplay = %q, want hievil!", got)
	}
	if got := termkit.SanitizeLogLine(raw); got != "hi    evil!" {
		t.Fatalf("SanitizeLogLine = %q, want 'hi    evil!'", got)
	}
}

func TestLineBufEditingAndViewport(t *testing.T) {
	lb := termkit.NewLineBuf(32)
	lb.SetText("hello世界")
	if lb.Cursor() != 7 {
		t.Fatalf("cursor = %d, want 7", lb.Cursor())
	}
	lb.MoveLeft()
	lb.InsertText("!")
	if lb.Text() != "hello世!界" {
		t.Fatalf("after middle insert = %q", lb.Text())
	}
	lb.MoveHome()
	lb.Delete()
	if lb.Text() != "ello世!界" {
		t.Fatalf("after home+delete = %q", lb.Text())
	}
	lb.MoveEnd()
	lb.InsertPaste("\x1b[31m\n ok\u202e")
	if lb.Text() != "ello世!界 ok" {
		t.Fatalf("after paste = %q", lb.Text())
	}
	vis, curCol := lb.VisibleWindow(6)
	if termkit.StringWidth(vis) > 6 || curCol > 6 {
		t.Fatalf("viewport overflow: vis=%q w=%d curCol=%d", vis, termkit.StringWidth(vis), curCol)
	}
}
