package termkit_test

import (
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestFormatDuration(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want string
	}{
		{0, "0ms"},
		{10 * time.Microsecond, "<0.1ms"},
		{50 * time.Microsecond, "0.1ms"},
		{400 * time.Microsecond, "0.4ms"},
		{949 * time.Microsecond, "0.9ms"},
		{950 * time.Microsecond, "1ms"},
		{116 * time.Millisecond, "116ms"},
		{115923671 * time.Nanosecond, "116ms"},
		{999 * time.Millisecond, "999ms"},
		{999500 * time.Microsecond, "1.0s"},
		{1420 * time.Millisecond, "1.4s"},
		{59900 * time.Millisecond, "59.9s"},
		{60 * time.Second, "1m"},
		{135 * time.Second, "2m15s"},
		{3665 * time.Second, "1h1m5s"},
		{3600 * time.Second, "1h"},
		{-1400 * time.Millisecond, "-1.4s"},
	}
	for _, tc := range cases {
		if got := termkit.FormatDuration(tc.in); got != tc.want {
			t.Errorf("FormatDuration(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestShortRevision(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"  ", ""},
		{"v2-13-9ceb2b6dd0026dc8905badc8c2e56f91", "v2-13 (9ceb2b6)"},
		{"rev-1", "rev-1"},
		{"v2-1-nothexvaluehere", "v2-1-nothexvaluehere"},
		{"9ceb2b6dd0026dc8905badc8c2e56f91", "9ceb2b6"},
	}
	for _, tc := range cases {
		if got := termkit.ShortRevision(tc.in); got != tc.want {
			t.Errorf("ShortRevision(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestTruncateMiddle(t *testing.T) {
	if got := termkit.TruncateMiddle("short.txt", 20); got != "short.txt" {
		t.Fatalf("short string should stay intact, got %q", got)
	}
	longWin := "win:C:/Users/wentf/AppData/Local/Temp/xops-ux-test/hello.txt"
	got := termkit.TruncateMiddle(longWin, 30)
	if w := termkit.StringWidth(got); w > 30 {
		t.Fatalf("TruncateMiddle width=%d > 30: %q", w, got)
	}
	if !strings.HasPrefix(got, "win:") || !strings.HasSuffix(got, "hello.txt") || !strings.Contains(got, "...") {
		t.Fatalf("TruncateMiddle must keep prefix and filename: %q", got)
	}

	cjk := "生产环境主机节点/核心数据库/配置文件.yaml"
	gotCJK := termkit.TruncateMiddle(cjk, 18)
	if w := termkit.StringWidth(gotCJK); w > 18 {
		t.Fatalf("CJK TruncateMiddle width=%d > 18: %q", w, gotCJK)
	}
	if !strings.Contains(gotCJK, "...") || !strings.HasSuffix(gotCJK, ".yaml") {
		t.Fatalf("CJK TruncateMiddle unexpected: %q", gotCJK)
	}

	if gotSmall := termkit.TruncateMiddle("abcdef", 3); gotSmall != "abc" {
		t.Fatalf("maxCols=3 got %q", gotSmall)
	}
	if gotZero := termkit.TruncateMiddle("abcdef", 0); gotZero != "" {
		t.Fatalf("maxCols=0 got %q", gotZero)
	}
}

func TestVisibleWidthAndPadRightVisible(t *testing.T) {
	plain := termstyle.Disabled()
	if got := plain.Success("ok"); got != "ok" {
		t.Fatalf("disabled Styler must emit plain text, got %q", got)
	}
	colored := termstyle.NewStyler(termstyle.ProfileANSI16)
	got := colored.Success("成功")
	if !strings.Contains(got, "\x1b[32m") || !strings.HasSuffix(got, "\x1b[0m") {
		t.Fatalf("colored styler missing ANSI codes: %q", got)
	}
	if w := termkit.VisibleWidth(got); w != 4 {
		t.Fatalf("VisibleWidth(%q) = %d, want 4", got, w)
	}
	padded := termkit.PadRightVisible(got, 6)
	if !strings.HasSuffix(padded, "  ") || termkit.VisibleWidth(padded) != 6 {
		t.Fatalf("PadRightVisible(%q, 6) = %q (visible=%d)", got, padded, termkit.VisibleWidth(padded))
	}
}
