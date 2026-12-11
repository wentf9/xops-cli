package termkit_test

import (
	"testing"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
)

func TestLineBuf_VisibleWindowCJKCursorRightEdge(t *testing.T) {
	cases := []struct {
		name      string
		text      string
		cursor    int
		availCols int
		wantVis   string
		wantCol   int
	}{
		{
			name:      "cjk_under_cursor_at_right_edge",
			text:      "abcd界",
			cursor:    4,
			availCols: 5,
			wantVis:   "bcd界",
			wantCol:   3,
		},
		{
			name:      "emoji_under_cursor_at_right_edge",
			text:      "abcd🚀",
			cursor:    4,
			availCols: 5,
			wantVis:   "bcd🚀",
			wantCol:   3,
		},
		{
			name:      "narrow_1col_wider_glyph_no_loop",
			text:      "ab界",
			cursor:    2,
			availCols: 1,
			wantVis:   "",
			wantCol:   0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lb := termkit.NewLineBuf(64)
			lb.SetText(tc.text)
			lb.SetCursor(tc.cursor)
			vis, col := lb.VisibleWindow(tc.availCols)
			if vis != tc.wantVis || col != tc.wantCol {
				t.Fatalf("VisibleWindow(%d) = (%q, %d), want (%q, %d)", tc.availCols, vis, col, tc.wantVis, tc.wantCol)
			}
			if w := termkit.StringWidth(vis); w > tc.availCols {
				t.Fatalf("VisibleWindow(%d) 宽度越界: %d > %d (vis=%q)", tc.availCols, w, tc.availCols, vis)
			}
		})
	}
}

func TestLineBuf_GraphemeWordMotionKillAndSafeTruncate(t *testing.T) {
	lb := termkit.NewLineBuf(64)
	lb.SetText("👨‍👩‍👧/e\u0301x")
	lb.MoveHome()
	if !lb.MoveWordRight() {
		t.Fatal("MoveWordRight 应跨越 ZWJ 词段")
	}
	if lb.Cursor() != len([]rune("👨‍👩‍👧")) {
		t.Fatalf("首个 MoveWordRight 光标 = %d, want %d", lb.Cursor(), len([]rune("👨‍👩‍👧")))
	}
	if !lb.MoveWordRight() || lb.Cursor() != len(lb.Runes()) {
		t.Fatalf("次个 MoveWordRight 光标 = %d, want %d", lb.Cursor(), len(lb.Runes()))
	}
	if !lb.MoveWordLeft() || lb.Cursor() != len([]rune("👨‍👩‍👧/")) {
		t.Fatalf("MoveWordLeft 光标 = %d, want %d", lb.Cursor(), len([]rune("👨‍👩‍👧/")))
	}
	if !lb.KillWordBack() || lb.Text() != "e\u0301x" || lb.Cursor() != 0 {
		t.Fatalf("KillWordBack 结果 = (%q, cur=%d), want (%q, 0)", lb.Text(), lb.Cursor(), "e\u0301x")
	}

	bounded := termkit.NewLineBuf(4)
	bounded.SetText("ab")
	if !bounded.InsertRunes([]rune("xe\u0301")) {
		t.Fatal("InsertRunes 应插入完整前缀 'x'")
	}
	if bounded.Text() != "abx" {
		t.Fatalf("字素簇安全截断 = %q, want %q", bounded.Text(), "abx")
	}
	if bounded.InsertRunes([]rune("e\u0301")) {
		t.Fatalf("不足容纳完整字素簇时应返回 false，实际文本=%q", bounded.Text())
	}
	if bounded.Text() != "abx" {
		t.Fatalf("拒绝撕裂后文本被意外篡改: %q", bounded.Text())
	}
}

func TestLineBuf_InsertPasteReplacesTabsWithSpace(t *testing.T) {
	lb := termkit.NewLineBuf(64)
	if !lb.InsertPaste("foo\tbar\t\x1b[31mbaz\x1b[0m\r\n\u202e!") {
		t.Fatal("InsertPaste 应返回 true")
	}
	if got := lb.Text(); got != "foo bar baz!" {
		t.Fatalf("InsertPaste = %q, want %q", got, "foo bar baz!")
	}
}

func TestNextCluster_NegativePosClampedToZero(t *testing.T) {
	if got := termkit.NextCluster(nil, -1); got != 0 {
		t.Fatalf("NextCluster(nil, -1) = %d, want 0", got)
	}
	if got := termkit.NextCluster([]rune("abc"), -5); got != 1 {
		t.Fatalf("NextCluster(abc, -5) = %d, want 1", got)
	}
	if got := termkit.NextCluster([]rune("e\u0301x"), -2); got != 2 {
		t.Fatalf("NextCluster(e\\u0301x, -2) = %d, want 2", got)
	}
	if got := termkit.NextCluster([]rune("🇨🇳x"), -1); got != 2 {
		t.Fatalf("NextCluster(🇨🇳x, -1) = %d, want 2", got)
	}
}

func TestLineBuf_ClusterBoundaryAlignmentOnSetCursorAndViewport(t *testing.T) {
	lbCur := termkit.NewLineBuf(64)
	lbCur.SetText("e\u0301👍🏽x")
	lbCur.SetCursor(1)
	if lbCur.Cursor() != 0 {
		t.Fatalf("SetCursor(1) 指向组合附标应回退至 0, got=%d", lbCur.Cursor())
	}
	lbCur.SetCursor(3)
	if lbCur.Cursor() != 2 {
		t.Fatalf("SetCursor(3) 指向肤色修饰符应回退至 2, got=%d", lbCur.Cursor())
	}
	lbCur.SetCursor(4)
	if lbCur.Cursor() != 4 {
		t.Fatalf("SetCursor(4) 指向 'x' 应保持 4, got=%d", lbCur.Cursor())
	}

	lbComb := termkit.NewLineBuf(64)
	lbComb.SetText("abcde")
	if vis, col := lbComb.VisibleWindow(3); vis != "de" || col != 2 {
		t.Fatalf("预热滚动视口 = (%q, %d), want (%q, 2)", vis, col, "de")
	}
	lbComb.SetCursor(3)
	if !lbComb.InsertText("\u0301") {
		t.Fatal("InsertText 组合附标应返回 true")
	}
	visComb, colComb := lbComb.VisibleWindow(3)
	if visComb != "c\u0301de" || colComb != 1 {
		t.Fatalf("插入组合附标后 VisibleWindow(3) = (%q, %d), want (%q, 1)", visComb, colComb, "c\u0301de")
	}

	lbSkin := termkit.NewLineBuf(64)
	lbSkin.SetText("ab👍cd")
	if vis, col := lbSkin.VisibleWindow(4); vis != "cd" || col != 2 {
		t.Fatalf("预热肤色测试视口 = (%q, %d), want (%q, 2)", vis, col, "cd")
	}
	lbSkin.SetCursor(3)
	if !lbSkin.InsertText("\U0001F3FD") {
		t.Fatal("InsertText 肤色修饰符应返回 true")
	}
	visSkin, colSkin := lbSkin.VisibleWindow(4)
	if visSkin != "👍🏽cd" || colSkin != 2 {
		t.Fatalf("插入肤色修饰符后 VisibleWindow(4) = (%q, %d), want (%q, 2)", visSkin, colSkin, "👍🏽cd")
	}
}

func TestLineBuf_InsertRunesClusterMergeAlignment(t *testing.T) {
	lbComb := termkit.NewLineBuf(64)
	lbComb.SetText("\u0301")
	lbComb.MoveHome()
	if !lbComb.InsertRunes([]rune{'e'}) {
		t.Fatal("InsertRunes('e') 应返回 true")
	}
	if lbComb.Text() != "e\u0301" || lbComb.Cursor() != 2 {
		t.Fatalf("在 \\u0301 前插入 'e' 后 = (%q, cur=%d), want (%q, 2)", lbComb.Text(), lbComb.Cursor(), "e\u0301")
	}
	if !lbComb.InsertText("x") || lbComb.Text() != "e\u0301x" || lbComb.Cursor() != 3 {
		t.Fatalf("后续插入 'x' 不得撕裂合并字素簇: (%q, cur=%d)", lbComb.Text(), lbComb.Cursor())
	}

	lbFlag := termkit.NewLineBuf(64)
	lbFlag.SetText("🇺🇸")
	lbFlag.MoveHome()
	if !lbFlag.InsertRunes([]rune{'\U0001F1E8'}) {
		t.Fatal("InsertRunes('🇨') 应返回 true")
	}
	if lbFlag.Text() != "🇨🇺🇸" || lbFlag.Cursor() != 2 {
		t.Fatalf("在 🇺🇸 前插入 🇨 后 = (%q, cur=%d), want (%q, 2)", lbFlag.Text(), lbFlag.Cursor(), "🇨🇺🇸")
	}
	if !lbFlag.InsertText("x") || lbFlag.Text() != "🇨🇺x🇸" || lbFlag.Cursor() != 3 {
		t.Fatalf("后续插入 'x' 不得落入 🇨🇺 中段: (%q, cur=%d)", lbFlag.Text(), lbFlag.Cursor())
	}
}
