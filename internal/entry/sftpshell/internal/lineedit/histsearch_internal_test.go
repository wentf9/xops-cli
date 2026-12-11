package lineedit

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestFilter_EmptySmartCaseMultiTokenAndSanitize(t *testing.T) {
	defer goleak.VerifyNone(t)

	lines := []string{
		"pwd",
		"getfile alpha.log",
		"get /var/log/ALPHA.log",
		"put release.tar.gz /srv/app/",
		"get /var/log/app.log",
		"ls \x1b[31mred\u202e.txt",
	}

	all := filterHistSearch(lines, "")
	if len(all) != len(lines) {
		t.Fatalf("空查询返回条数 = %d, want %d", len(all), len(lines))
	}
	if all[0].EntryNum != 6 || all[0].Text != "ls red.txt" || all[5].EntryNum != 1 || all[5].Text != "pwd" {
		t.Fatalf("倒序与清洗结果异常: first=%+v last=%+v", all[0], all[5])
	}

	lower := filterHistSearch(lines, "alpha")
	if len(lower) != 2 || lower[0].EntryNum != 3 || lower[1].EntryNum != 2 {
		t.Fatalf("全小写 smart-case 命中异常: %+v", lower)
	}
	upper := filterHistSearch(lines, "ALPHA")
	if len(upper) != 1 || upper[0].EntryNum != 3 {
		t.Fatalf("含大写 smart-case 命中异常: %+v", upper)
	}

	multi := filterHistSearch(lines, "get log")
	if len(multi) != 3 {
		t.Fatalf("多词 'get log' 期望命中 3 条，实际=%+v", multi)
	}
	if len(multi[0].Spans) < 2 {
		t.Fatalf("多词命中缺少多段高亮区间: %+v", multi[0])
	}
	trailingSpace := filterHistSearch(lines, "get ")
	if len(trailingSpace) != 2 || trailingSpace[0].EntryNum != 5 || trailingSpace[1].EntryNum != 3 {
		t.Fatalf("带尾空格 'get ' 不得误命中 getfile: %+v", trailingSpace)
	}
}

func TestFilter_CombiningClusterHighlightAlignment(t *testing.T) {
	defer goleak.VerifyNone(t)

	matches := filterHistSearch([]string{"get cafe\u0301.txt"}, "e")
	if len(matches) != 1 {
		t.Fatalf("组合附标匹配失败: %+v", matches)
	}
	wantSpans := []histSearchSpan{{Start: 1, End: 2}, {Start: 7, End: 9}}
	if !slices.Equal(matches[0].Spans, wantSpans) {
		t.Fatalf("组合附标高亮区间 = %+v, want %+v", matches[0].Spans, wantSpans)
	}
}

func TestState_NavigationPaginationAndQueryEdits(t *testing.T) {
	defer goleak.VerifyNone(t)

	lines := make([]string, 0, 15)
	for i := 1; i <= 15; i++ {
		lines = append(lines, fmt.Sprintf("get file_%02d.log", i))
	}
	var st histSearchState
	st.Open(lines, []rune("orig"), 2)

	assertStatePaginationAndWrap(t, &st)
	assertStateQueryEditsAndDraft(t, &st, lines)
}

func assertStatePaginationAndWrap(t *testing.T, st *histSearchState) {
	t.Helper()
	if !st.Active || len(st.Matches) != 15 || st.Selected != 0 {
		t.Fatalf("Open 初始态异常: %+v", st)
	}
	if cur, ok := st.Current(); !ok || cur.EntryNum != 15 {
		t.Fatalf("初始选中项 = (%+v, %v), want EntryNum=15", cur, ok)
	}
	if st.StepNewer() || !st.StepOlder() || st.Selected != 1 {
		t.Fatalf("首项 StepNewer/StepOlder 异常: selected=%d", st.Selected)
	}
	st.PageDown(8)
	if st.Selected != 7 {
		t.Fatalf("PageDown 后 selected=%d, want 7", st.Selected)
	}
	st.PageDown(8)
	if st.Selected != 13 {
		t.Fatalf("第二次 PageDown 后 selected=%d, want 13", st.Selected)
	}
	st.PageUp(8)
	if st.Selected != 7 {
		t.Fatalf("PageUp 后 selected=%d, want 7", st.Selected)
	}
	st.Selected = 14
	if st.StepOlder() {
		t.Fatal("末项 StepOlder 应返回 false")
	}
	st.CycleNext()
	if st.Selected != 0 {
		t.Fatalf("CycleNext 末项应回绕至 0，实际=%d", st.Selected)
	}
	st.CyclePrev()
	if st.Selected != 14 {
		t.Fatalf("CyclePrev 首项应回绕至 14，实际=%d", st.Selected)
	}
}

func assertStateQueryEditsAndDraft(t *testing.T, st *histSearchState, lines []string) {
	t.Helper()
	for _, r := range "get 05" {
		st.AppendRune(lines, r, 1024)
	}
	if len(st.Matches) != 1 || st.Matches[0].EntryNum != 5 {
		t.Fatalf("多词查询 'get 05' = %+v", st.Matches)
	}
	if !st.DeletePrevWord(lines) || string(st.Query) != "get " || len(st.Matches) != 15 {
		t.Fatalf("DeletePrevWord 后 query=%q matches=%d", string(st.Query), len(st.Matches))
	}
	if !st.ClearQuery(lines) || len(st.Query) != 0 || len(st.Matches) != 15 {
		t.Fatalf("ClearQuery 后 query=%q matches=%d", string(st.Query), len(st.Matches))
	}
	draft, cur := st.RestoreDraft()
	if string(draft) != "orig" || cur != 2 {
		t.Fatalf("RestoreDraft = (%q, %d), want (orig, 2)", string(draft), cur)
	}
}

func TestRenderLines_HighlightMatchCenteringNarrowBoundsAndNoColor(t *testing.T) {
	defer goleak.VerifyNone(t)

	longCmd := "get /very/long/remote/directory/path/exceeding/width/important_target.log /local/dest"
	lines := []string{"pwd", "get 中文目录/文件.log", longCmd}

	var st histSearchState
	st.Open(lines, nil, 0)
	for _, r := range "important" {
		st.AppendRune(lines, r, 1024)
	}
	assertHighlightAndNoColor(t, &st)

	st.ClearQuery(lines)
	assertRenderBoundsMatrix(t, &st)
}

func assertHighlightAndNoColor(t *testing.T, st *histSearchState) {
	t.Helper()
	tr := testRenderStrings(st)
	colorSt := termstyle.NewStyler(termstyle.ProfileANSI16)
	below, col := st.RenderLines(48, 8, colorSt, tr)
	assertSingleMatchColoredFrame(t, below, col)

	belowNC, colNC := st.RenderLines(48, 8, termstyle.Disabled(), tr)
	if colNC != col {
		t.Fatalf("禁用着色 cursorCol=%d, want %d", colNC, col)
	}
	assertDisabledMatchesStripped(t, below, belowNC)
	assertUnselectedMatchRole(t, colorSt)
}

func assertSingleMatchColoredFrame(t *testing.T, below []string, col int) {
	t.Helper()
	if len(below) != 3 {
		t.Fatalf("期望状态行+1候选+页脚共 3 行，实际=%d lines=%#v", len(below), below)
	}
	if col != termkit.StringWidth("history search: important") {
		t.Fatalf("cursorCol=%d, want %d", col, termkit.StringWidth("history search: important"))
	}
	if !strings.Contains(below[0], "\x1b[2m(1/1)\x1b[0m") || termkit.SanitizeDisplay(below[0]) != "history search: important (1/1)" {
		t.Fatalf("状态行徽章应弱化着色且剥离 SGR 后保持原样: %q", below[0])
	}
	if !strings.Contains(below[1], "\x1b[7m> ") || !strings.Contains(below[1], "\x1b[7;1;4mimportant\x1b[0m") {
		t.Fatalf("长命令选中行缺少反色或关键词窗口高亮: %q", below[1])
	}
	if !strings.HasPrefix(below[2], "\x1b[2m") || !strings.HasSuffix(below[2], "\x1b[0m") {
		t.Fatalf("页脚应使用 Muted 样式: %q", below[2])
	}
}

func assertDisabledMatchesStripped(t *testing.T, colored, plain []string) {
	t.Helper()
	for i, l := range plain {
		if strings.Contains(l, "\x1b[") {
			t.Fatalf("Disabled 第 %d 行泄露 ANSI 序列: %q", i, l)
		}
		if strings.TrimRight(termkit.SanitizeDisplay(colored[i]), " ") != l {
			t.Fatalf("第 %d 行剥离 SGR 后与禁用态失配: colored=%q plain=%q", i, termkit.SanitizeDisplay(colored[i]), l)
		}
	}
}

func assertUnselectedMatchRole(t *testing.T, colorSt termstyle.Styler) {
	t.Helper()
	lines := []string{"get alpha.log", "get beta.log"}
	var multi histSearchState
	multi.Open(lines, nil, 0)
	for _, r := range "get" {
		multi.AppendRune(lines, r, 1024)
	}
	multiOut, _ := multi.RenderLines(48, 8, colorSt, testRenderStrings(&multi))
	if len(multiOut) < 3 {
		t.Fatalf("双候选期望至少 3 行，实际=%#v", multiOut)
	}
	if !strings.Contains(multiOut[1], "\x1b[7;1;4mget\x1b[0m") {
		t.Fatalf("选中行缺少 RoleMatchSel 高亮: %q", multiOut[1])
	}
	if !strings.Contains(multiOut[2], "\x1b[1;4mget\x1b[0m") || strings.Contains(multiOut[2], "\x1b[7m") {
		t.Fatalf("未选中行应使用 RoleMatch 且不得含反色: %q", multiOut[2])
	}
}

func assertRenderBoundsMatrix(t *testing.T, st *histSearchState) {
	t.Helper()
	colorSt := termstyle.NewStyler(termstyle.ProfileANSI16)
	for _, sz := range [][2]int{{1, 1}, {2, 1}, {2, 2}, {3, 2}, {4, 3}, {12, 3}, {18, 4}, {30, 5}, {80, 10}} {
		cols, avail := sz[0], sz[1]
		maxW := max(cols-1, 1)
		out, cCol := st.RenderLines(cols, avail, colorSt, testRenderStrings(st))
		if len(out) > avail {
			t.Fatalf("cols=%d avail=%d 行数越界: got=%d", cols, avail, len(out))
		}
		if cCol < 0 || cCol > max(cols-1, 0) {
			t.Fatalf("cols=%d avail=%d cursorCol 越界: got=%d", cols, avail, cCol)
		}
		for i, l := range out {
			clean := termkit.SanitizeDisplay(l)
			if w := termkit.StringWidth(clean); w > maxW {
				t.Fatalf("cols=%d avail=%d row#%d 宽度越界: w=%d > %d clean=%q", cols, avail, i, w, maxW, clean)
			}
		}
	}
}

func testRenderStrings(st *histSearchState) histSearchRenderStrings {
	q := termkit.SanitizeDisplay(string(st.Query))
	matchCount := ""
	if st.Found() {
		matchCount = fmt.Sprintf("(%d/%d)", st.Selected+1, len(st.Matches))
	}
	return histSearchRenderStrings{
		PromptEmpty:     "history search: ",
		PromptWithQuery: "history search: " + q,
		MatchCount:      matchCount,
		NoMatch:         "(no match)",
		EmptyHistory:    "(no history)",
		Footer: func(page, totalPages, count int) (string, string, string) {
			return fmt.Sprintf("Page %d/%d (%d items) · ↑/↓/Ctrl+R select · Enter edit · Ctrl+G cancel", page, totalPages, count),
				fmt.Sprintf("Page %d/%d (%d items)", page, totalPages, count),
				fmt.Sprintf("%d/%d · %d", page, totalPages, count)
		},
	}
}
