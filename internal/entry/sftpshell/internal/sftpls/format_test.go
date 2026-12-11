package sftpls_test

import (
	"context"
	"io/fs"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpls"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func stripSGRKeepLines(s string) string {
	return security.StripTerminalEscapes(s, security.TerminalStripOptions{PreserveNewlines: true})
}

func TestFormatHumanSizeAndCompactTime(t *testing.T) {
	defer goleak.VerifyNone(t)
	sizeCases := []struct {
		in   int64
		want string
	}{
		{-1, "-"},
		{0, "0 B"},
		{512, "512 B"},
		{1023, "1023 B"},
		{1024, "1.0 KiB"},
		{1229, "1.2 KiB"},
		{3565158, "3.4 MiB"},
		{2 * 1024 * 1024 * 1024, "2.0 GiB"},
	}
	for _, tc := range sizeCases {
		if got := sftpls.FormatHumanSize(tc.in); got != tc.want {
			t.Errorf("FormatHumanSize(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.Local)
	if got := sftpls.FormatCompactTime(time.Time{}, now); got != "-" {
		t.Fatalf("zero time = %q, want -", got)
	}
	recent := time.Date(2026, 5, 2, 9, 5, 0, 0, time.Local)
	if got := sftpls.FormatCompactTime(recent, now); got != "May 02 09:05" {
		t.Fatalf("recent time = %q, want %q", got, "May 02 09:05")
	}
	oldYear := time.Date(2025, 1, 2, 15, 30, 0, 0, time.Local)
	if got := sftpls.FormatCompactTime(oldYear, now); got != "Jan 02  2025" {
		t.Fatalf("old year time = %q, want %q", got, "Jan 02  2025")
	}
}

func TestFormatMultiColumnVertical_OrderAndCJKWidth(t *testing.T) {
	defer goleak.VerifyNone(t)
	got := sftpls.FormatMultiColumnVertical([]string{"a", "b", "c", "d", "e"}, 10)
	want := "a  c  e\nb  d\n"
	if got != want {
		t.Fatalf("vertical layout = %q, want %q", got, want)
	}

	cjkItems := []string{"文档", "代码", "日志", "配置"}
	gotCJK := sftpls.FormatMultiColumnVertical(cjkItems, 12)
	lines := strings.Split(strings.TrimSuffix(gotCJK, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("CJK 12列期望 2 行，实际 %d 行: %q", len(lines), gotCJK)
	}
	if lines[0] != "文档  日志" || lines[1] != "代码  配置" {
		t.Fatalf("CJK 列优先排列失配: %q", gotCJK)
	}
	for _, ln := range lines {
		if w := lineedit.StringWidth(ln); w > 12 {
			t.Fatalf("行宽 %d 超出 12 列: %q", w, ln)
		}
	}

	narrow := sftpls.FormatMultiColumnVertical([]string{"longfilename1", "longfilename2"}, 10)
	if narrow != "longfilename1\nlongfilename2\n" {
		t.Fatalf("窄屏退化失配: %q", narrow)
	}
}

func TestRenderItems_LongAlignedHiddenAndSanitize(t *testing.T) {
	defer goleak.VerifyNone(t)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.Local)
	items := []sftpls.Item{
		{Name: ".hidden", Kind: sftpls.KindRegular, Mode: 0o600, Size: 50, ModTime: now},
		{Name: "sub", Kind: sftpls.KindDir, Mode: fs.ModeDir | 0o755, Size: 4096, ModTime: now.AddDate(-1, 0, 0)},
		{Name: "app.bin", Kind: sftpls.KindRegular, Mode: 0o644, Size: 1536, ModTime: now.Add(-time.Hour)},
		{Name: "link\x1b[31m", Kind: sftpls.KindSymlink, Mode: fs.ModeSymlink | 0o777, Size: 12, ModTime: now},
	}
	out := sftpls.RenderItems(items, sftpls.RenderOptions{Layout: sftpls.LayoutLong, ShowAll: false, Now: now})
	if strings.Contains(out, ".hidden") {
		t.Fatalf("ShowAll=false 不应输出 .hidden: %q", out)
	}
	if !strings.Contains(out, "1.5 KiB") || !strings.Contains(out, "4.0 KiB") || !strings.Contains(out, "sub/") || !strings.Contains(out, "link@") {
		t.Fatalf("长格式输出缺少期望字段: %q", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("展示名未清洗 ANSI 转义: %q", out)
	}

	outAll := sftpls.RenderItems(items, sftpls.RenderOptions{Layout: sftpls.LayoutLong, ShowAll: true, Now: now})
	if !strings.Contains(outAll, ".hidden") {
		t.Fatalf("ShowAll=true 应包含 .hidden: %q", outAll)
	}

	localLink := sftpls.FromLocal("escape", "", false, fs.ModeSymlink|0o777, 12, now)
	if got := sftpls.FormatItemName(localLink); got != "escape@" {
		t.Fatalf("FromLocal symlink FormatItemName = %q, want escape@", got)
	}

	many := make([]string, 2000)
	for i := range many {
		many[i] = "file_item"
	}
	grid := sftpls.FormatMultiColumnVertical(many, 80)
	gridLines := strings.Split(strings.TrimSuffix(grid, "\n"), "\n")
	if len(gridLines) >= 2000 {
		t.Fatalf("80 列排布 2000 个短文件名不应退化为单列，实际行数=%d", len(gridLines))
	}
	for _, ln := range gridLines {
		if w := lineedit.StringWidth(ln); w > 80 {
			t.Fatalf("大列表多列排版行宽 %d 超出 80 列: %q", w, ln)
		}
	}
}

func TestRenderItems_ColorKindsCJKMultiColAlignmentAndStripParity(t *testing.T) {
	defer goleak.VerifyNone(t)

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.Local)
	colorSt := termstyle.NewStyler(termstyle.ProfileANSI16)
	items := []sftpls.Item{
		{Name: "文档", Kind: sftpls.KindDir, Mode: fs.ModeDir | 0o755, Size: 4096, ModTime: now},
		{Name: "运行.sh", Kind: sftpls.KindRegular, Mode: 0o755, Size: 2048, ModTime: now.Add(-time.Hour)},
		{Name: "链接\x1b[31m", Kind: sftpls.KindSymlink, Mode: fs.ModeSymlink | 0o777, Size: 16, ModTime: now},
		{Name: "管道", Kind: sftpls.KindOther, Mode: fs.ModeNamedPipe | 0o600, Size: 0, ModTime: now.AddDate(-1, 0, 0)},
		{Name: "普通.txt", Kind: sftpls.KindRegular, Mode: 0o644, Size: 512, ModTime: now},
	}

	assertColoredMultiColLS(t, items, now, colorSt)
	assertColoredLongLL(t, items, now, colorSt)
	assertColoredGroupsAndLocalSpecial(t, now, colorSt)
}

func assertColoredMultiColLS(t *testing.T, items []sftpls.Item, now time.Time, colorSt termstyle.Styler) {
	t.Helper()
	mcOpts := sftpls.RenderOptions{Layout: sftpls.LayoutMultiCol, TermCols: 20, Now: now}
	plainMC := sftpls.RenderItems(items, mcOpts)
	mcOpts.Style = colorSt
	colorMC := sftpls.RenderItems(items, mcOpts)

	for _, wantSeq := range []string{
		"\x1b[1;34m文档/\x1b[0m",
		"\x1b[32m运行.sh\x1b[0m",
		"\x1b[36m链接@\x1b[0m",
		"\x1b[33m管道\x1b[0m",
		"普通.txt",
	} {
		if !strings.Contains(colorMC, wantSeq) {
			t.Fatalf("彩色多列 ls 缺少期望片段 %q\nout=%q", wantSeq, colorMC)
		}
	}
	if strings.Contains(colorMC, "\x1b[31m") {
		t.Fatalf("不可信文件名中的注入 ANSI 序列未被先净化: %q", colorMC)
	}
	if strings.Contains(colorMC, "\x1b[32m普通.txt") || strings.Contains(colorMC, "\x1b[1;34m普通.txt") {
		t.Fatalf("普通不可执行文件不应被着色: %q", colorMC)
	}
	if stripped := stripSGRKeepLines(colorMC); stripped != plainMC {
		t.Fatalf("彩色多列 ls 剥离 SGR 后与禁用态不一致:\nstripped=%q\nplain   =%q", stripped, plainMC)
	}
	for _, ln := range strings.Split(strings.TrimSuffix(colorMC, "\n"), "\n") {
		if w := termkit.VisibleWidth(ln); w > 20 {
			t.Fatalf("彩色多列行可见宽 %d 超出 20 列: %q", w, ln)
		}
	}
}

func assertColoredLongLL(t *testing.T, items []sftpls.Item, now time.Time, colorSt termstyle.Styler) {
	t.Helper()
	longOpts := sftpls.RenderOptions{Layout: sftpls.LayoutLong, ShowAll: true, Now: now}
	plainLong := sftpls.RenderItems(items, longOpts)
	longOpts.Style = colorSt
	colorLong := sftpls.RenderItems(items, longOpts)

	if !strings.Contains(colorLong, "\x1b[2mdrwxr-xr-x\x1b[0m") || !strings.Contains(colorLong, "\x1b[2mJun 15 12:00\x1b[0m") {
		t.Fatalf("长格式权限/时间列应使用 RoleMuted 着色: %q", colorLong)
	}
	if !strings.Contains(colorLong, "\x1b[1;34m文档/\x1b[0m") || !strings.Contains(colorLong, "\x1b[32m运行.sh\x1b[0m") {
		t.Fatalf("长格式文件名未按类型着色: %q", colorLong)
	}
	if stripped := stripSGRKeepLines(colorLong); stripped != plainLong {
		t.Fatalf("彩色长格式 ll 剥离 SGR 后与禁用态不一致:\nstripped=%q\nplain   =%q", stripped, plainLong)
	}
}

func assertColoredGroupsAndLocalSpecial(t *testing.T, now time.Time, colorSt termstyle.Styler) {
	t.Helper()
	localPipe := sftpls.FromLocal("fifo", "", false, fs.ModeNamedPipe|0o600, 0, now)
	if localPipe.Kind != sftpls.KindOther || sftpls.ItemNameRole(localPipe) != termstyle.RoleSpecial {
		t.Fatalf("FromLocal FIFO 分类/角色异常: kind=%v role=%v", localPipe.Kind, sftpls.ItemNameRole(localPipe))
	}
	grpOut, err := sftpls.RenderGroups(
		context.Background(),
		nil,
		[]sftpls.DirTarget[string]{{Key: "d1", Label: "dirA"}, {Key: "d2", Label: "dirB"}},
		true,
		sftpls.RenderOptions{Style: colorSt, Now: now},
		func(_ context.Context, _ string) ([]sftpls.Item, error) {
			return []sftpls.Item{{Name: "a.txt", Kind: sftpls.KindRegular, Mode: 0o644}}, nil
		},
	)
	if err != nil {
		t.Fatalf("RenderGroups 失败: %v", err)
	}
	if !strings.Contains(grpOut, "\x1b[1mdirA:\x1b[0m\n") || !strings.Contains(grpOut, "\x1b[1mdirB:\x1b[0m\n") {
		t.Fatalf("分组标题缺少 RoleHeading 着色: %q", grpOut)
	}
}
