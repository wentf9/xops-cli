package lineedit_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestReadLine_ZshHistoryListBrowsePaginateAndReverseForwardNav(t *testing.T) {
	defer goleak.VerifyNone(t)

	entries := make([]string, 0, 10)
	for i := 1; i <= 10; i++ {
		entries = append(entries, fmt.Sprintf("get item_%02d.log", i))
	}
	hist := history.New(20, entries)

	input := "\x12" +
		"\x1b[6~" +
		"\x1b[B" +
		"\x13" +
		"\x1b[A" +
		"\x01# \r"
	term := newFakeTerm(input, 90, 12)
	res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:    "sftp:/> ",
		History:   hist,
		Localizer: mustLocalizer(t, domi18n.LocaleEn),
	}, term)
	if err != nil {
		t.Fatalf("历史列表浏览失败: %v", err)
	}
	if res.Line != "# get item_05.log" {
		t.Fatalf("历史列表选择 + Home 编辑结果 = %q, want %q", res.Line, "# get item_05.log")
	}
	out := term.out.String()
	for _, want := range []string{
		"history search:  (1/10)",
		"> 10  get item_10.log",
		"   9  get item_09.log",
		"Page 1/2 (10 items)",
		"Page 2/2 (10 items)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("历史列表输出缺少 %q\nout=%q", want, out)
		}
	}

	termWrap := newFakeTerm("\x13\x1b[Z\t\t\r\r", 80, 12)
	resWrap, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:  "sftp:/> ",
		History: hist,
	}, termWrap)
	if err != nil || resWrap.Line != "get item_09.log" {
		t.Fatalf("Ctrl+S + Shift+Tab + 2xTab 回绕结果 = (%+v, %v), want %q", resWrap, err, "get item_09.log")
	}
}

func TestReadLine_ZshHistoryMultiTokenSmartCaseQueryEditsAndEmptyHistory(t *testing.T) {
	defer goleak.VerifyNone(t)

	hist := history.New(20, []string{
		"pwd",
		"get /var/log/APP.log",
		"put release.bin /srv/",
		"get /tmp/app.log",
	})

	term := newFakeTerm("\x12get APP\x17\x15\x1b[B\x0c\r\r", 90, 12)
	res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:    "sftp:/> ",
		History:   hist,
		Localizer: mustLocalizer(t, domi18n.LocaleZh),
		Style:     termstyle.NewStyler(termstyle.ProfileANSI16),
	}, term)
	if err != nil || res.Line != "put release.bin /srv/" {
		t.Fatalf("多词/删词/清空/清屏搜索结果 = (%+v, %v), want %q", res, err, "put release.bin /srv/")
	}
	out := term.out.String()
	if !strings.Contains(out, "历史搜索：get APP \x1b[2m（1/1）\x1b[0m") || !strings.Contains(out, "\x1b[7;1;4mAPP\x1b[0m") {
		t.Fatalf("智能大小写精确匹配或高亮缺失: %q", out)
	}
	if !strings.Contains(out, "历史搜索：get  \x1b[2m（1/2）\x1b[0m") || !strings.Contains(out, "历史搜索： \x1b[2m（2/4）\x1b[0m") {
		t.Fatalf("Ctrl+W / Ctrl+U 状态更新缺失: %q", out)
	}

	emptyHist := history.New(10, nil)
	termEmptyZH := newFakeTerm("\x12\x04\x1b[3~\x07ok\r", 80, 10)
	resEmpty, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:    "sftp:/> ",
		History:   emptyHist,
		Localizer: mustLocalizer(t, domi18n.LocaleZh),
		Style:     termstyle.Disabled(),
	}, termEmptyZH)
	if err != nil || resEmpty.EOF || resEmpty.Line != "ok" {
		t.Fatalf("空历史搜索 Ctrl+D/Delete 后取消结果 = (%+v, %v), want Line=ok EOF=false", resEmpty, err)
	}
	if !strings.Contains(termEmptyZH.out.String(), "（暂无历史记录）") {
		t.Fatalf("空历史缺少中文提示: %q", termEmptyZH.out.String())
	}

	termNoColor := newFakeTerm("\x12get log\r\r", 80, 10)
	resNC, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:    "sftp:/> ",
		History:   hist,
		Localizer: mustLocalizer(t, domi18n.LocaleEn),
		Style:     termstyle.Disabled(),
	}, termNoColor)
	if err != nil || resNC.Line != "get /tmp/app.log" {
		t.Fatalf("Disabled 搜索结果 = (%+v, %v)", resNC, err)
	}
	if strings.Contains(termNoColor.out.String(), "\x1b[7m") || strings.Contains(termNoColor.out.String(), "\x1b[1;4m") || strings.Contains(termNoColor.out.String(), "\x1b[7;1;4m") {
		t.Fatalf("Disabled Styler 禁止输出反色或下划线 SGR 序列: %q", termNoColor.out.String())
	}
}

func TestReadLine_ZshPrefixHistoryBrowseUpDown(t *testing.T) {
	defer goleak.VerifyNone(t)

	hist := history.New(20, []string{
		"get alpha.log",
		"pwd",
		"get beta.log",
		"put gamma.bin",
	})

	term1 := newFakeTerm("get \x1b[A\x1b[A\x1b[A\x1b[B\x1b[Bnew.txt\r", 80, 24)
	res1, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:  "sftp:/> ",
		History: hist,
	}, term1)
	if err != nil || res1.Line != "get new.txt" {
		t.Fatalf("前缀 Up/Down 还原草稿后提交 = (%+v, %v), want %q", res1, err, "get new.txt")
	}
	if !strings.Contains(term1.out.String(), "\a") {
		t.Fatalf("前缀 Up 到达最早匹配后应响铃提示: %q", term1.out.String())
	}

	term2 := newFakeTerm("xyz\x1b[A\r", 80, 24)
	res2, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:  "sftp:/> ",
		History: hist,
	}, term2)
	if err != nil || res2.Line != "xyz" {
		t.Fatalf("无匹配前缀 Up 应保留草稿 'xyz'，实际=(%+v, %v)", res2, err)
	}
	if !strings.Contains(term2.out.String(), "\a") {
		t.Fatalf("无匹配前缀 Up 应响铃: %q", term2.out.String())
	}

	term3 := newFakeTerm("\x1b[A\x15p\x1b[A\x1b[A\r", 80, 24)
	res3, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:  "sftp:/> ",
		History: hist,
	}, term3)
	if err != nil || res3.Line != "pwd" {
		t.Fatalf("编辑重置前缀回溯后结果 = (%+v, %v), want %q", res3, err, "pwd")
	}
}

func TestReadLine_HistorySearchNarrowBoundsSanitizeResizeAndSuppressOutput(t *testing.T) {
	defer goleak.VerifyNone(t)

	hist := history.New(20, []string{
		"get 中文目录/非常长的远端路径/测试文件_01.log",
		"put 中文目录/非常长的远端路径/测试文件_02.bin",
		"ls \x1b]0;evil\x07\xc2\x9b2J\u202e中文.txt",
	})

	assertHistorySearchNarrowAndSanitized(t, hist)
	assertHistorySearchLiveResize(t, hist)
	assertHistorySearchSuppressOutput(t, hist)
}

func assertHistorySearchNarrowAndSanitized(t *testing.T, hist *history.Ring) {
	t.Helper()
	for _, sz := range [][2]int{{2, 2}, {3, 2}, {4, 3}, {14, 3}, {20, 4}, {40, 8}} {
		cols, rows := sz[0], sz[1]
		term := newFakeTerm("\x12中文\x1b[B\x1b[A\r\r", cols, rows)
		res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
			Prompt:    "sftp:/very/long/path> ",
			History:   hist,
			Localizer: mustLocalizer(t, domi18n.LocaleZh),
		}, term)
		if err != nil {
			t.Fatalf("cols=%d rows=%d 搜索失败: %v", cols, rows, err)
		}
		if res.Line != "ls 中文.txt" {
			t.Fatalf("cols=%d rows=%d 结果=%q, want %q", cols, rows, res.Line, "ls 中文.txt")
		}
		out := term.out.String()
		if strings.Contains(out, "\x1b]0;") || strings.Contains(out, "\u202e") || strings.Contains(out, "evil") {
			t.Fatalf("搜索候选列表泄露未清洗转义/Bidi: %q", out)
		}
		assertAllFramesWithinBounds(t, out, cols, rows)
	}
}

func assertHistorySearchLiveResize(t *testing.T, hist *history.Ring) {
	t.Helper()
	aTerm := newAsyncTerm(80, 20)
	doneCh := make(chan lineedit.Result, 1)
	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gCtx context.Context) error {
			res, rErr := lineedit.ReadLine(gCtx, lineedit.Config{
				Prompt:    "sftp:/> ",
				History:   hist,
				Localizer: mustLocalizer(t, domi18n.LocaleEn),
			}, aTerm)
			if rErr != nil {
				return rErr
			}
			doneCh <- res
			return nil
		}); gErr != nil {
			return gErr
		}
		aTerm.waitOutputContains(t, "sftp:/> ")
		aTerm.feed("\x12")
		aTerm.waitOutputContains(t, "history search:  (1/3)")
		before := len(aTerm.outputString())
		aTerm.setSize(24, 4)
		waitOutputAfterContains(t, aTerm, before, "\r\x1b[J")
		aTerm.feed("\x1b[B\r\r")
		if res := <-doneCh; !strings.HasPrefix(res.Line, "put 中文目录/") {
			t.Fatalf("缩放后选择候选结果异常: %q", res.Line)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("搜索态 SIGWINCH 测试失败: %v", err)
	}
}

func assertHistorySearchSuppressOutput(t *testing.T, hist *history.Ring) {
	t.Helper()
	termSilent := newFakeTerm("zzz\x1b[A\x15\x12\x1b[B\x1b[B\x1b[B\x1b[A\x1b[A\x1b[A\r\r", 80, 24)
	resSilent, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:         "sftp:/> ",
		History:        hist,
		SuppressOutput: true,
	}, termSilent)
	if err != nil || resSilent.Line != "ls 中文.txt" {
		t.Fatalf("SuppressOutput 历史搜索结果 = (%+v, %v)", resSilent, err)
	}
	if termSilent.out.Len() != 0 {
		t.Fatalf("SuppressOutput=true 泄露 %d 字节: %q", termSilent.out.Len(), termSilent.out.String())
	}
}
