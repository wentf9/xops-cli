package lineedit_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type fakeTerm struct {
	in       *bytes.Buffer
	out      bytes.Buffer
	cols     int
	rows     int
	resizeCh chan struct{}
}

func newFakeTerm(input string, cols, rows int) *fakeTerm {
	return &fakeTerm{
		in:       bytes.NewBufferString(input),
		cols:     cols,
		rows:     rows,
		resizeCh: make(chan struct{}, 2),
	}
}

func (f *fakeTerm) Read(p []byte) (int, error)    { return f.in.Read(p) }
func (f *fakeTerm) Write(p []byte) (int, error)   { return f.out.Write(p) }
func (f *fakeTerm) Size() (int, int, bool)        { return f.cols, f.rows, true }
func (f *fakeTerm) ResizeEvents() <-chan struct{} { return f.resizeCh }

func TestSanitizeDisplay_Strips7Bit8BitC0C1AndBidi(t *testing.T) {
	defer goleak.VerifyNone(t)

	raw := "safe-\x1b[31mred\x1b[0m-\x1b]0;title\x07-\xc2\x9b2J-\u202eevil.exe-\x00\r\n-ok"
	got := lineedit.SanitizeDisplay(raw)
	if got != "safe-red---evil.exe--ok" {
		t.Fatalf("SanitizeDisplay = %q, want %q", got, "safe-red---evil.exe--ok")
	}
}

func TestDisplayWidth_ASCIIWideAndCombiningClusters(t *testing.T) {
	defer goleak.VerifyNone(t)

	if w := lineedit.StringWidth("abc"); w != 3 {
		t.Fatalf("ASCII 宽度 = %d, want 3", w)
	}
	if w := lineedit.StringWidth("中文"); w != 4 {
		t.Fatalf("CJK 宽度 = %d, want 4", w)
	}
	if w := lineedit.StringWidth("e\u0301"); w != 1 {
		t.Fatalf("组合附标宽度 = %d, want 1", w)
	}
	rs := []rune("e\u0301中")
	if next := lineedit.NextCluster(rs, 0); next != 2 {
		t.Fatalf("NextCluster(0) = %d, want 2", next)
	}
	if prev := lineedit.PrevCluster(rs, 2); prev != 0 {
		t.Fatalf("PrevCluster(2) = %d, want 0", prev)
	}
}

func TestReadLine_EditingCJKCursorMotionAndKills(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 输入 "hello 中文world"，左移 5 格至 'w' 前，退格删整个宽字素 '文'，Ctrl+A 插入 "ls "，Ctrl+E 末尾加 "!"，回车。
	input := "hello 中文world" +
		"\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D" +
		"\x7f" +
		"\x01ls " +
		"\x05!\r"
	term := newFakeTerm(input, 80, 24)
	res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt: "sftp:/home/\x1b[31mred> ",
	}, term)
	if err != nil {
		t.Fatalf("ReadLine 失败: %v", err)
	}
	if res.Line != "ls hello 中world!" || res.EOF || res.Interrupted {
		t.Fatalf("ReadLine = %+v, want %q", res, "ls hello 中world!")
	}
	// 验证输出已启用并关闭 Bracketed Paste，且动态提示符中的 ANSI 注入已被清洗。
	out := term.out.String()
	if !strings.Contains(out, "\x1b[?2004h") || !strings.Contains(out, "\x1b[?2004l") {
		t.Fatalf("缺少 Bracketed Paste 开关序列: %q", out)
	}
	if strings.Contains(out, "\x1b[31m") {
		t.Fatalf("提示符中的 ANSI 转义序列未被清洗: %q", out)
	}

	// 验证 Ctrl+W / Ctrl+U / Ctrl+K / Ctrl+L。
	term2 := newFakeTerm("one two three\x17\x0c\x01\x06\x06\x06\x06\x0b\r", 80, 24)
	res2, err := lineedit.ReadLine(context.Background(), lineedit.Config{Prompt: "sftp:/> "}, term2)
	if err != nil || res2.Line != "one " {
		t.Fatalf("Ctrl+W/L/K 结果 = (%+v, %v), want %q", res2, err, "one ")
	}
}

func TestReadLine_BracketedPasteSafetyAndBound(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1. 括号粘贴内嵌换行绝不自动执行，被折叠为空格，需用户按 Enter 才提交。
	term := newFakeTerm("\x1b[200~echo hello\n!rm -rf /\x1b[201~\r", 80, 24)
	res, err := lineedit.ReadLine(context.Background(), lineedit.Config{Prompt: "sftp:/> "}, term)
	if err != nil {
		t.Fatalf("ReadLine paste 失败: %v", err)
	}
	if res.Line != "echo hello !rm -rf /" {
		t.Fatalf("粘贴换行未折叠: got=%q", res.Line)
	}

	// 2. 超出 MaxPasteBytes 时严格失败关闭返回 KeySFTPPasteTooLarge。
	sentinel := i18n.Sentinel(i18n.KeySFTPSyntax)
	termBig := newFakeTerm("\x1b[200~"+strings.Repeat("x", 64)+"\x1b[201~", 80, 24)
	_, err = lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:        "sftp:/> ",
		MaxPasteBytes: 16,
		ErrSyntax:     sentinel,
	}, termBig)
	if !errors.Is(err, sentinel) {
		t.Fatalf("超长粘贴期望 ErrSyntax，实际=%v", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPPasteTooLarge {
		t.Fatalf("ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPPasteTooLarge)
	}
}

func TestReadLine_CtrlRSearchTabCompletionAndCtrlC(t *testing.T) {
	defer goleak.VerifyNone(t)

	hist := history.New(50, []string{"get alpha.log", "put beta.bin", "get gamma.log"})

	// 1. Ctrl+R 增量搜索 "log"，再按一次 Ctrl+R 切到更早匹配 "get alpha.log"，回车提交。
	term := newFakeTerm("\x12log\x12\r", 80, 24)
	res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:  "sftp:/> ",
		History: hist,
	}, term)
	if err != nil || res.Line != "get alpha.log" {
		t.Fatalf("Ctrl+R 搜索 = (%+v, %v), want %q", res, err, "get alpha.log")
	}

	// 2. Tab 补全唯一候选并追加空格。
	comp := complete.New(complete.Config{
		Commands: []string{"ls", "ll", "glob"},
	})
	termTab := newFakeTerm("gl\t*.txt\r", 80, 24)
	resTab, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:   "sftp:/> ",
		Complete: comp.Complete,
	}, termTab)
	if err != nil || resTab.Line != "glob *.txt" {
		t.Fatalf("Tab 补全 = (%+v, %v), want %q", resTab, err, "glob *.txt")
	}

	// 3. Ctrl+C 返回 Interrupted=true，不退出会话；空行 Ctrl+D 返回 EOF=true。
	termInt := newFakeTerm("partial\x03", 80, 24)
	resInt, err := lineedit.ReadLine(context.Background(), lineedit.Config{Prompt: "sftp:/> "}, termInt)
	if err != nil || !resInt.Interrupted || resInt.EOF {
		t.Fatalf("Ctrl+C = (%+v, %v)", resInt, err)
	}
	termEOF := newFakeTerm("\x04", 80, 24)
	resEOF, err := lineedit.ReadLine(context.Background(), lineedit.Config{Prompt: "sftp:/> "}, termEOF)
	if err != nil || !resEOF.EOF {
		t.Fatalf("空行 Ctrl+D = (%+v, %v)", resEOF, err)
	}
}
