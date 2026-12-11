package lineedit_test

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type coloredPromptCase struct {
	name           string
	prompt         string
	wantStyledPart string
	wantColAfterAB string
}

func TestReadLine_ColoredPromptSingleLineCursorAndTranscript(t *testing.T) {
	defer goleak.VerifyNone(t)

	colorSt := termstyle.NewStyler(termstyle.ProfileANSI16)
	cases := []coloredPromptCase{
		{
			name:           "dynamic_sftp_colon_dir",
			prompt:         "sftp:/work> ",
			wantStyledPart: "\x1b[36msftp\x1b[0m\x1b[2m:\x1b[0m\x1b[1;34m/work\x1b[0m\x1b[2m> \x1b[0m",
			wantColAfterAB: "\r\x1b[14C",
		},
		{
			name:           "dynamic_sftp_host_dir",
			prompt:         "sftp web-01:/var/log> ",
			wantStyledPart: "\x1b[1msftp\x1b[0m \x1b[36mweb-01\x1b[0m\x1b[2m:\x1b[0m\x1b[1;34m/var/log\x1b[0m\x1b[2m> \x1b[0m",
			wantColAfterAB: "\r\x1b[24C",
		},
		{
			name:           "default_sftp_prompt",
			prompt:         "sftp> ",
			wantStyledPart: "\x1b[36msftp\x1b[0m\x1b[2m> \x1b[0m",
			wantColAfterAB: "\r\x1b[8C",
		},
		{
			name:           "custom_prompt",
			prompt:         "ops$ ",
			wantStyledPart: "\x1b[36mops$ \x1b[0m",
			wantColAfterAB: "\r\x1b[7C",
		},
		{
			name:           "cjk_dir_prompt",
			prompt:         "sftp:/中文> ",
			wantStyledPart: "\x1b[36msftp\x1b[0m\x1b[2m:\x1b[0m\x1b[1;34m/中文\x1b[0m\x1b[2m> \x1b[0m",
			wantColAfterAB: "\r\x1b[14C",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertColoredPromptCase(t, tc, colorSt)
		})
	}
}

func TestReadLine_ColoredPromptIPv6AndColonDir(t *testing.T) {
	defer goleak.VerifyNone(t)

	colorSt := termstyle.NewStyler(termstyle.ProfileANSI16)
	cases := []coloredPromptCase{
		{
			name:           "ipv6_host_dir",
			prompt:         "sftp [::1]:/var/log> ",
			wantStyledPart: "\x1b[1msftp\x1b[0m \x1b[36m[::1]\x1b[0m\x1b[2m:\x1b[0m\x1b[1;34m/var/log\x1b[0m\x1b[2m> \x1b[0m",
			wantColAfterAB: "\r\x1b[23C",
		},
		{
			name:           "user_ipv6_host_colon_dir",
			prompt:         "sftp ops@[2001:db8::1]:/tmp/a:b> ",
			wantStyledPart: "\x1b[1msftp\x1b[0m \x1b[36mops@[2001:db8::1]\x1b[0m\x1b[2m:\x1b[0m\x1b[1;34m/tmp/a:b\x1b[0m\x1b[2m> \x1b[0m",
			wantColAfterAB: "\r\x1b[35C",
		},
		{
			name:           "ipv6_host_only_no_dir",
			prompt:         "sftp [::1]> ",
			wantStyledPart: "\x1b[1msftp\x1b[0m \x1b[36m[::1]\x1b[0m\x1b[2m> \x1b[0m",
			wantColAfterAB: "\r\x1b[14C",
		},
		{
			name:           "hostname_colon_dir",
			prompt:         "sftp web-01:/tmp/a:b> ",
			wantStyledPart: "\x1b[1msftp\x1b[0m \x1b[36mweb-01\x1b[0m\x1b[2m:\x1b[0m\x1b[1;34m/tmp/a:b\x1b[0m\x1b[2m> \x1b[0m",
			wantColAfterAB: "\r\x1b[24C",
		},
		{
			name:           "hostname_dir_with_brackets_and_colon",
			prompt:         "sftp web-01:/tmp/[a]:b> ",
			wantStyledPart: "\x1b[1msftp\x1b[0m \x1b[36mweb-01\x1b[0m\x1b[2m:\x1b[0m\x1b[1;34m/tmp/[a]:b\x1b[0m\x1b[2m> \x1b[0m",
			wantColAfterAB: "\r\x1b[26C",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertColoredPromptCase(t, tc, colorSt)
		})
	}
}

func assertColoredPromptCase(t *testing.T, tc coloredPromptCase, colorSt termstyle.Styler) {
	t.Helper()
	termC := newFakeTerm("ab\r", 80, 24)
	resC, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt: tc.prompt,
		Style:  colorSt,
	}, termC)
	if err != nil || resC.Line != "ab" {
		t.Fatalf("colored ReadLine = (%+v, %v)", resC, err)
	}
	outC := termC.out.String()
	styledPrompt := extractTranscriptPrompt(t, outC, "ab\r\n\x1b[?2004l")
	if styledPrompt != tc.wantStyledPart {
		t.Fatalf("彩色提示符分段不匹配:\n got=%q\nwant=%q", styledPrompt, tc.wantStyledPart)
	}
	if gotW, wantW := termkit.VisibleWidth(styledPrompt), lineedit.StringWidth(tc.prompt); gotW != wantW {
		t.Fatalf("彩色提示符可见宽 = %d, 期望与纯文本宽度 %d 一致: styled=%q", gotW, wantW, styledPrompt)
	}
	if gotPlain := lineedit.SanitizeDisplay(styledPrompt); gotPlain != tc.prompt {
		t.Fatalf("剥离 SGR 后文本不匹配:\n got=%q\nwant=%q", gotPlain, tc.prompt)
	}
	if !strings.Contains(outC, tc.wantColAfterAB) {
		t.Fatalf("彩色提示符输入 ab 后光标列偏移错误，期望包含 %q\nout=%q", tc.wantColAfterAB, outC)
	}
	assertPlainPromptBaseline(t, tc)
}

func assertPlainPromptBaseline(t *testing.T, tc coloredPromptCase) {
	t.Helper()
	termP := newFakeTerm("ab\r", 80, 24)
	resP, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt: tc.prompt,
		Style:  termstyle.Disabled(),
	}, termP)
	if err != nil || resP.Line != "ab" {
		t.Fatalf("plain ReadLine = (%+v, %v)", resP, err)
	}
	outP := termP.out.String()
	if plainPrompt := extractTranscriptPrompt(t, outP, "ab\r\n\x1b[?2004l"); plainPrompt != tc.prompt {
		t.Fatalf("Disabled 模式提示符不一致: got=%q want=%q", plainPrompt, tc.prompt)
	}
	if !strings.Contains(outP, tc.wantColAfterAB) {
		t.Fatalf("禁用着色基线光标列 = %q 缺失: %q", tc.wantColAfterAB, outP)
	}
	if strings.Contains(outP, "\x1b[1m") || strings.Contains(outP, "\x1b[36m") || strings.Contains(outP, "\x1b[2m") || strings.Contains(outP, "\x1b[1;34m") {
		t.Fatalf("Disabled 模式泄露 SGR: %q", outP)
	}
}

func extractTranscriptPrompt(t *testing.T, out, suffix string) string {
	t.Helper()
	idx := strings.LastIndex(out, "\r\x1b[J")
	if idx < 0 {
		t.Fatalf("输出缺少 transcript 擦除标记 \\r\\x1b[J: %q", out)
	}
	tail := out[idx+len("\r\x1b[J"):]
	prompt, ok := strings.CutSuffix(tail, suffix)
	if !ok {
		t.Fatalf("输出 transcript 未以 %q 结尾: %q", suffix, tail)
	}
	return prompt
}

func TestReadLine_ColoredPromptNarrowFoldedAndCtrlC(t *testing.T) {
	defer goleak.VerifyNone(t)

	colorSt := termstyle.NewStyler(termstyle.ProfileANSI16)
	longPrompt := "sftp:/very/long/remote/directory/path> "

	assertNarrowFoldedColoredPrompt(t, longPrompt, colorSt)
	assertTinyColoredPrompt(t, longPrompt, colorSt)
	assertColoredCtrlCAndConfirm(t, colorSt)
}

func assertNarrowFoldedColoredPrompt(t *testing.T, longPrompt string, colorSt termstyle.Styler) {
	t.Helper()
	term := newFakeTerm("xy\r", 14, 10)
	res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt: longPrompt,
		Style:  colorSt,
	}, term)
	if err != nil || res.Line != "xy" {
		t.Fatalf("窄屏彩色折叠 ReadLine = (%+v, %v)", res, err)
	}
	out := term.out.String()
	assertAllFramesWithinBounds(t, out, 14, 10)
	if !strings.Contains(out, "\x1b[2m> \x1b[0mxy") {
		t.Fatalf("折叠输入前缀应使用 Muted 样式且紧接输入文本: %q", out)
	}
	if !strings.Contains(out, "\r\x1b[4C\x1b[?25h") {
		t.Fatalf("折叠彩色提示符光标列偏移错误，期望 \\r\\x1b[4C\\x1b[?25h: %q", out)
	}
	assertFoldedPrefixClosedSGR(t, out, 13)
}

func assertFoldedPrefixClosedSGR(t *testing.T, out string, maxCols int) {
	t.Helper()
	segs := strings.Split(out, "\r\x1b[J")
	if len(segs) < 3 {
		t.Fatalf("未提取到折叠内联帧: %q", out)
	}
	firstFrame := strings.Split(segs[1], "\r\n")
	if len(firstFrame) < 3 {
		t.Fatalf("期望至少 2 行折叠前缀 + 1 行输入，实际=%#v", firstFrame)
	}
	for i := range len(firstFrame) - 1 {
		ln := firstFrame[i]
		if !strings.HasPrefix(ln, "\x1b[36m") || !strings.HasSuffix(ln, "\x1b[0m") {
			t.Fatalf("折叠前缀行 #%d 未独立开闭 RoleAccent SGR: %q", i, ln)
		}
		if w := termkit.VisibleWidth(ln); w > maxCols {
			t.Fatalf("折叠前缀行 #%d 可见宽 %d 超出 %d: %q", i, w, maxCols, ln)
		}
	}
}

func assertTinyColoredPrompt(t *testing.T, longPrompt string, colorSt termstyle.Styler) {
	t.Helper()
	termTiny := newFakeTerm("a\r", 3, 6)
	resTiny, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt: longPrompt,
		Style:  colorSt,
	}, termTiny)
	if err != nil || resTiny.Line != "a" {
		t.Fatalf("极窄屏彩色 ReadLine = (%+v, %v)", resTiny, err)
	}
	assertAllFramesWithinBounds(t, termTiny.out.String(), 3, 6)
}

func assertColoredCtrlCAndConfirm(t *testing.T, colorSt termstyle.Styler) {
	t.Helper()
	termInt := newFakeTerm("ab\x03", 80, 24)
	resInt, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt: "sftp:/> ",
		Style:  colorSt,
	}, termInt)
	if err != nil || !resInt.Interrupted {
		t.Fatalf("Ctrl+C ReadLine = (%+v, %v)", resInt, err)
	}
	if !strings.Contains(termInt.out.String(), "ab\x1b[2m^C\x1b[0m\r\n") {
		t.Fatalf("Ctrl+C transcript 缺少 Muted ^C: %q", termInt.out.String())
	}

	termConf := newFakeTerm("y\r", 80, 24)
	cRes, err := lineedit.ReadConfirm(context.Background(), lineedit.ConfirmConfig{
		Prompt: "Overwrite /a? [y/N]: ",
		Style:  colorSt,
	}, termConf)
	if err != nil || cRes.Outcome != lineedit.ConfirmYes {
		t.Fatalf("彩色 ReadConfirm = (%+v, %v)", cRes, err)
	}
	if !strings.Contains(termConf.out.String(), "\x1b[33mOverwrite /a? [y/N]: \x1b[0m") ||
		!strings.Contains(termConf.out.String(), "\r\x1b[22C") {
		t.Fatalf("ReadConfirm 彩色提示符或光标列异常: %q", termConf.out.String())
	}
}
