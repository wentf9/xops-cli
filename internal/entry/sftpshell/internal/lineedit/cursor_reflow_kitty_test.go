package lineedit_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestReadLine_CtrlRCursorOnSearchRowAndHideShowWrap(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertCtrlRCursorEN(t)
	assertCtrlRCursorZH(t)
}

func assertCtrlRCursorEN(t *testing.T) {
	t.Helper()
	term := newAsyncTerm(80, 24)
	hist := history.New(10, []string{"get alpha.log", "put beta.bin"})
	doneCh := make(chan lineedit.Result, 1)

	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gCtx context.Context) error {
			res, rErr := lineedit.ReadLine(gCtx, lineedit.Config{
				Prompt:  "sftp:/> ",
				History: hist,
				Style:   termstyle.NewStyler(termstyle.ProfileANSI16),
			}, term)
			if rErr != nil {
				return rErr
			}
			doneCh <- res
			return nil
		}); gErr != nil {
			return gErr
		}

		term.waitOutputContains(t, "\x1b[36msftp\x1b[0m\x1b[2m:\x1b[0m\x1b[1;34m/\x1b[0m\x1b[2m> \x1b[0m")
		if !strings.HasPrefix(term.outputString(), "\x1b[?25h\x1b[?2004h") {
			t.Fatalf("ReadLine 入口未先恢复光标并开启括号粘贴: %q", term.outputString())
		}

		term.feed("\x12alpha")
		term.waitOutputContains(t, "history search: alpha \x1b[2m(1/1)\x1b[0m")
		snap1 := term.outputString()
		if !strings.Contains(snap1, "\x1b[7m> 1  get \x1b[0m\x1b[7;1;4malpha\x1b[0m\x1b[7m.log") {
			t.Fatalf("Ctrl+R 候选列表缺少语义高亮候选项: %q", snap1)
		}
		assertSearchFrameCursor(t, snap1, "history search: alpha \x1b[2m(1/1)\x1b[0m", "\x1b[2A\r\x1b[21C\x1b[?25h")

		term.feed("z")
		term.waitOutputContains(t, "history search: alphaz \x1b[2m(no match)\x1b[0m")
		delta2 := term.outputString()[len(snap1):]
		if !strings.Contains(delta2, "\x1b[?25l\x1b[1A\r\x1b[J") {
			t.Fatalf("第二帧未按 prevCursorRow=1 上移一行并包裹隐显光标: %q", delta2)
		}
		assertSearchFrameCursor(t, delta2, "history search: alphaz \x1b[2m(no match)\x1b[0m", "\r\x1b[22C\x1b[?25h")

		term.feed("\x07\r")
		<-doneCh
		return nil
	})
	if err != nil {
		t.Fatalf("EN Ctrl+R 光标测试失败: %v", err)
	}
}

func assertCtrlRCursorZH(t *testing.T) {
	t.Helper()
	term := newAsyncTerm(80, 24)
	hist := history.New(10, []string{"get alpha.log"})
	loc := mustLocalizer(t, domi18n.LocaleZh)
	doneCh := make(chan lineedit.Result, 1)

	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gCtx context.Context) error {
			res, rErr := lineedit.ReadLine(gCtx, lineedit.Config{
				Prompt:    "sftp:/> ",
				History:   hist,
				Localizer: loc,
			}, term)
			if rErr != nil {
				return rErr
			}
			doneCh <- res
			return nil
		}); gErr != nil {
			return gErr
		}

		term.waitOutputContains(t, "sftp:/> ")
		term.feed("\x12a")
		term.waitOutputContains(t, "历史搜索：a （1/1）")
		assertSearchFrameCursor(t, term.outputString(), "历史搜索：a （1/1）", "\x1b[2A\r\x1b[11C\x1b[?25h")

		term.feed("\x07\r")
		<-doneCh
		return nil
	})
	if err != nil {
		t.Fatalf("ZH Ctrl+R 光标测试失败: %v", err)
	}
}

func assertSearchFrameCursor(t *testing.T, out, marker, wantEnd string) {
	t.Helper()
	idx := strings.LastIndex(out, marker)
	if idx < 0 {
		t.Fatalf("输出缺少搜索标记 %q: %q", marker, out)
	}
	tail := out[idx+len(marker):]
	endPos := strings.Index(tail, "\x1b[?25h")
	if endPos < 0 {
		t.Fatalf("搜索帧缺少显示光标终止序列: tail=%q", tail)
	}
	frameEnd := tail[:endPos+len("\x1b[?25h")]
	if !strings.HasSuffix(frameEnd, wantEnd) {
		t.Fatalf("Ctrl+R 光标定位尾序列=%q, 期望后缀=%q", frameEnd, wantEnd)
	}
}

func TestReadLine_ResizeShrinkReflowRewind(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertResizeReflowRewind(t, strings.Repeat("a", 40), "\x1b[2A\r\x1b[J")
	assertResizeReflowRewind(t, strings.Repeat("b", 32), "\x1b[1A\r\x1b[J")
}

func assertResizeReflowRewind(t *testing.T, payload, wantRewind string) {
	t.Helper()
	term := newAsyncTerm(80, 24)
	doneCh := make(chan lineedit.Result, 1)

	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gCtx context.Context) error {
			res, rErr := lineedit.ReadLine(gCtx, lineedit.Config{Prompt: "sftp:/> "}, term)
			if rErr != nil {
				return rErr
			}
			doneCh <- res
			return nil
		}); gErr != nil {
			return gErr
		}

		term.waitOutputContains(t, "sftp:/> ")
		term.feed(payload)
		term.waitOutputContains(t, payload)
		before := len(term.outputString())

		term.setSize(20, 24)
		waitOutputAfterContains(t, term, before, wantRewind)

		term.feed("\r")
		res := <-doneCh
		if res.Line != payload {
			t.Fatalf("缩宽重绘后行内容=%q, want=%q", res.Line, payload)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("缩宽 reflow 测试失败: %v", err)
	}
}

func waitOutputAfterContains(t *testing.T, term *asyncTerm, offset int, sub string) {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		out := term.outputString()
		if len(out) > offset && strings.Contains(out[offset:], sub) {
			return
		}
		select {
		case <-term.outCh:
		case <-timer.C:
			t.Fatalf("等待增量输出包含 %q 超时，delta=%q", sub, term.outputString()[min(offset, len(term.outputString())):])
		}
	}
}

func TestReadLine_SuppressOutputWritesZeroBytes(t *testing.T) {
	defer goleak.VerifyNone(t)

	term := newFakeTerm("abc\x1b[Dx\x0c\r", 80, 24)
	res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:         "sftp:/> ",
		SuppressOutput: true,
	}, term)
	if err != nil {
		t.Fatalf("ReadLine 失败: %v", err)
	}
	if res.Line != "abxc" || res.EOF || res.Interrupted {
		t.Fatalf("SuppressOutput 结果 = %+v, want Line=%q", res, "abxc")
	}
	if term.out.Len() != 0 {
		t.Fatalf("SuppressOutput=true 禁止写入任何终端字节，实际写入 %d 字节: %q", term.out.Len(), term.out.String())
	}
}

func TestVTParser_KittyCSIuModifiedKeysAndMetaArrows(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name string
		seq  string
		want []lineedit.Event
	}{
		{name: "kitty_enter", seq: "\x1b[13u", want: []lineedit.Event{{Kind: lineedit.EventEnter}}},
		{name: "kitty_enter_mod1", seq: "\x1b[13;1u", want: []lineedit.Event{{Kind: lineedit.EventEnter}}},
		{name: "kitty_esc", seq: "\x1b[27u", want: []lineedit.Event{{Kind: lineedit.EventEscape}}},
		{name: "kitty_bs_127", seq: "\x1b[127u", want: []lineedit.Event{{Kind: lineedit.EventBackspace}}},
		{name: "kitty_bs_8", seq: "\x1b[8u", want: []lineedit.Event{{Kind: lineedit.EventBackspace}}},
		{name: "kitty_alt_bs", seq: "\x1b[127;3u", want: []lineedit.Event{{Kind: lineedit.EventAltBackspace}}},
		{name: "kitty_tab", seq: "\x1b[9u", want: []lineedit.Event{{Kind: lineedit.EventTab}}},
		{name: "kitty_shift_tab", seq: "\x1b[9;2u", want: []lineedit.Event{{Kind: lineedit.EventShiftTab}}},
		{name: "kitty_release_ignored", seq: "\x1b[13;1:3u\x1b[27;1:3u\x1b[127;1:3u", want: nil},
		{name: "kitty_release_with_text_ignored", seq: "\x1b[13;1:3;13u\x1b[13;65:3;13u", want: nil},
		{name: "kitty_release_extra_subparam_ignored", seq: "\x1b[13;1:3:0u", want: nil},
		{name: "kitty_unknown_evtype_99_ignored", seq: "\x1b[13;1:99u", want: nil},
		{name: "kitty_repeat_evtype_2_allowed", seq: "\x1b[13;1:2u", want: []lineedit.Event{{Kind: lineedit.EventEnter}}},
		{name: "kitty_enter_with_text", seq: "\x1b[13;1;13u", want: []lineedit.Event{{Kind: lineedit.EventEnter}}},
		{name: "kitty_enter_capslock_65", seq: "\x1b[13;65u", want: []lineedit.Event{{Kind: lineedit.EventEnter}}},
		{name: "kitty_enter_numlock_129", seq: "\x1b[13;129u", want: []lineedit.Event{{Kind: lineedit.EventEnter}}},
		{name: "kitty_enter_bothlocks_193", seq: "\x1b[13;193u", want: []lineedit.Event{{Kind: lineedit.EventEnter}}},
		{name: "kitty_enter_capslock_press_text", seq: "\x1b[13;65:1;13u", want: []lineedit.Event{{Kind: lineedit.EventEnter}}},
		{name: "kitty_shift_tab_capslock_66", seq: "\x1b[9;66u", want: []lineedit.Event{{Kind: lineedit.EventShiftTab}}},
		{name: "kitty_alt_bs_numlock_131", seq: "\x1b[127;131u", want: []lineedit.Event{{Kind: lineedit.EventAltBackspace}}},
		{name: "kitty_ctrl_enter_ignored", seq: "\x1b[13;5u", want: nil},
		{name: "kitty_trailing_colon_ignored", seq: "\x1b[13;1:u", want: nil},
		{name: "kitty_invalid_key_subparam_ignored", seq: "\x1b[13:???;1u", want: nil},
		{name: "kitty_too_many_semicolons_ignored", seq: "\x1b[13;1;13;14u", want: nil},
		{name: "kitty_invalid_text_segment_ignored", seq: "\x1b[13;1;???u", want: nil},
		{name: "kitty_trailing_semicolon_ignored", seq: "\x1b[13;1;u\x1b[13;u", want: nil},
		{name: "kitty_valid_base_layout_and_text", seq: "\x1b[13::13;1;13:10u", want: []lineedit.Event{{Kind: lineedit.EventEnter}}},
		{name: "ctrl_home", seq: "\x1b[1;5H", want: []lineedit.Event{{Kind: lineedit.EventHome}}},
		{name: "alt_home", seq: "\x1b[1;3H", want: []lineedit.Event{{Kind: lineedit.EventHome}}},
		{name: "shift_end", seq: "\x1b[1;2F", want: []lineedit.Event{{Kind: lineedit.EventEnd}}},
		{name: "ctrl_end_tilde", seq: "\x1b[4;5~", want: []lineedit.Event{{Kind: lineedit.EventEnd}}},
		{name: "ctrl_delete_word", seq: "\x1b[3;5~", want: []lineedit.Event{{Kind: lineedit.EventAltD}}},
		{name: "alt_delete_word", seq: "\x1b[3;3~", want: []lineedit.Event{{Kind: lineedit.EventAltD}}},
		{name: "shift_delete", seq: "\x1b[3;2~", want: []lineedit.Event{{Kind: lineedit.EventDelete}}},
		{name: "esc_esc_csi_right", seq: "\x1b\x1b[C", want: []lineedit.Event{{Kind: lineedit.EventWordRight}}},
		{name: "esc_esc_csi_left", seq: "\x1b\x1b[D", want: []lineedit.Event{{Kind: lineedit.EventWordLeft}}},
		{name: "esc_esc_ss3_right", seq: "\x1b\x1bOC", want: []lineedit.Event{{Kind: lineedit.EventWordRight}}},
		{name: "esc_esc_ss3_left", seq: "\x1b\x1bOD", want: []lineedit.Event{{Kind: lineedit.EventWordLeft}}},
	}

	for _, tc := range cases {
		var p lineedit.VTParser
		got := p.Feed([]byte(tc.seq))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s (%q) = %+v, want %+v", tc.name, tc.seq, got, tc.want)
		}
	}

	var pFlush lineedit.VTParser
	if got := pFlush.Feed([]byte{0x1b, 0x1b}); len(got) != 0 || !pFlush.PendingEsc() {
		t.Fatalf("双 ESC 未进入挂起态: got=%+v pending=%v", got, pFlush.PendingEsc())
	}
	wantTwoEsc := []lineedit.Event{{Kind: lineedit.EventEscape}, {Kind: lineedit.EventEscape}}
	if got := pFlush.FlushPendingEsc(); !slices.Equal(got, wantTwoEsc) || pFlush.PendingEsc() {
		t.Fatalf("双 ESC FlushPendingEsc = %+v (pending=%v), want %+v", got, pFlush.PendingEsc(), wantTwoEsc)
	}
}

func TestReadConfirm_SuppressOutputWritesZeroBytes(t *testing.T) {
	defer goleak.VerifyNone(t)

	termSingle := newFakeTerm("y\r", 80, 24)
	resSingle, err := lineedit.ReadConfirm(context.Background(), lineedit.ConfirmConfig{
		Prompt:         "Overwrite /a? [y/N]: ",
		SuppressOutput: true,
	}, termSingle)
	if err != nil || resSingle.Outcome != lineedit.ConfirmYes {
		t.Fatalf("单确认结果 = (%+v, %v), want ConfirmYes", resSingle, err)
	}
	if termSingle.out.Len() != 0 {
		t.Fatalf("ConfirmConfig.SuppressOutput=true 禁止写入任何字节: %q", termSingle.out.String())
	}

	termMulti := newFakeTerm("a\r", 80, 24)
	resMulti, err := lineedit.ReadConfirm(context.Background(), lineedit.ConfirmConfig{
		Prompt:         "Overwrite /b? [y/n/a/s/q]: ",
		Mode:           lineedit.ConfirmModeMulti,
		SuppressOutput: true,
	}, termMulti)
	if err != nil || resMulti.Outcome != lineedit.ConfirmAll {
		t.Fatalf("多文件确认结果 = (%+v, %v), want ConfirmAll", resMulti, err)
	}
	if termMulti.out.Len() != 0 {
		t.Fatalf("多文件 ConfirmConfig.SuppressOutput=true 禁止写入任何字节: %q", termMulti.out.String())
	}
}

func TestReadLine_SuppressOutputSuppressesBellOnTabAndCtrlR(t *testing.T) {
	defer goleak.VerifyNone(t)

	hist := history.New(8, []string{"get alpha.bin"})
	term1 := newFakeTerm("\t\x12\x12\x07hi\r", 80, 24)
	res1, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:         "sftp:/> ",
		History:        hist,
		SuppressOutput: true,
	}, term1)
	if err != nil || res1.Line != "hi" {
		t.Fatalf("SuppressOutput+Tab+CtrlR 结果 = (%+v, %v), want Line=%q", res1, err, "hi")
	}
	if term1.out.Len() != 0 {
		t.Fatalf("SuppressOutput=true 下 Tab/Ctrl+R 响铃泄露 %d 字节: %q", term1.out.Len(), term1.out.String())
	}

	term2 := newFakeTerm("x\t\r", 80, 24)
	res2, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:         "sftp:/> ",
		SuppressOutput: true,
		Complete: func(context.Context, []rune, int) complete.Result {
			return complete.Result{}
		},
	}, term2)
	if err != nil || res2.Line != "x" {
		t.Fatalf("SuppressOutput+空补全结果 = (%+v, %v), want Line=%q", res2, err, "x")
	}
	if term2.out.Len() != 0 {
		t.Fatalf("SuppressOutput=true 下空补全响铃泄露 %d 字节: %q", term2.out.Len(), term2.out.String())
	}
}

func TestReadLine_ResizeShrinkOddWidthCJKReflowRewind(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertCJKShrinkRewind(t, "", "一二三四五六七八九十甲", 40, 11, "\x1b[2A\r\x1b[J")
	assertCJKShrinkRewind(t, "sftp:/> ", "一二三四五六七八九十甲乙", 40, 11, "\x1b[3A\r\x1b[J")
}

func assertCJKShrinkRewind(t *testing.T, prompt, payload string, fromCols, toCols int, wantRewind string) {
	t.Helper()
	term := newAsyncTerm(fromCols, 24)
	doneCh := make(chan lineedit.Result, 1)

	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gCtx context.Context) error {
			res, rErr := lineedit.ReadLine(gCtx, lineedit.Config{Prompt: prompt}, term)
			if rErr != nil {
				return rErr
			}
			doneCh <- res
			return nil
		}); gErr != nil {
			return gErr
		}

		term.waitOutputContains(t, "\r\x1b[J")
		term.feed(payload)
		term.waitOutputContains(t, payload)
		before := len(term.outputString())

		term.setSize(toCols, 24)
		waitOutputAfterContains(t, term, before, wantRewind)

		term.feed("\r")
		res := <-doneCh
		if res.Line != payload {
			t.Fatalf("CJK 缩宽重绘后行内容=%q, want=%q", res.Line, payload)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("CJK 缩宽 reflow 测试失败: %v", err)
	}
}

func TestReadLine_ViewportRetainsCharUnderCursor(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name      string
		input     string
		wantLine  string
		wantFrame string
	}{
		{
			name:      "wide_cjk_under_cursor",
			input:     "ab中\x1b[D\r",
			wantLine:  "ab中",
			wantFrame: "sftp> b中",
		},
		{
			name:      "ascii_under_cursor",
			input:     "abcd\x1b[D\r",
			wantLine:  "abcd",
			wantFrame: "sftp> bcd",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			term := newFakeTerm(tc.input, 10, 4)
			res, err := lineedit.ReadLine(context.Background(), lineedit.Config{Prompt: "sftp> "}, term)
			if err != nil || res.Line != tc.wantLine {
				t.Fatalf("ReadLine = (%+v, %v), want Line=%q", res, err, tc.wantLine)
			}
			frames := extractInlineFrames(term.out.String())
			if len(frames) == 0 {
				t.Fatalf("未提取到内联帧: %q", term.out.String())
			}
			last := frames[len(frames)-1]
			if !slices.Contains(last, tc.wantFrame) {
				t.Fatalf("光标下字符被右边界裁切: lastFrame=%#v wantContains=%q", last, tc.wantFrame)
			}
			assertAllFramesWithinBounds(t, term.out.String(), 10, 4)
		})
	}
}

func TestReadLine_InsertClusterMergeKeepsCursorAligned(t *testing.T) {
	defer goleak.VerifyNone(t)

	term1 := newFakeTerm("\u0301\x01ex\r", 80, 24)
	res1, err := lineedit.ReadLine(context.Background(), lineedit.Config{Prompt: "sftp> "}, term1)
	if err != nil || res1.Line != "e\u0301x" {
		t.Fatalf("组合附标前插对齐结果 = (%+v, %v), want %q", res1, err, "e\u0301x")
	}

	term2 := newFakeTerm("🇺🇸\x01🇨x\r", 80, 24)
	res2, err := lineedit.ReadLine(context.Background(), lineedit.Config{Prompt: "sftp> "}, term2)
	if err != nil || res2.Line != "🇨🇺x🇸" {
		t.Fatalf("国旗前插对齐结果 = (%+v, %v), want %q", res2, err, "🇨🇺x🇸")
	}
}
