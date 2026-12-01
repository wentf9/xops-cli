package lineedit_test

import (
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

// TestLineEdit_SanitizesHistoryRecallTabReplacementAndEnforcesMaxLineBytes 验证：
//  1. 历史注入/回放（Up/Ctrl+R）及 Tab 替换结果经 SanitizeDisplay 清洗，终端输出零原始 OSC/C1/Bidi；
//  2. Tab 补全替换超出 MaxLineBytes 时响铃拒载并保持原缓冲不变。
func TestLineEdit_SanitizesHistoryRecallTabReplacementAndEnforcesMaxLineBytes(t *testing.T) {
	defer goleak.VerifyNone(t)

	ring := history.New(10, []string{
		"ls \x1b]0;hijack\x07\xc2\x9b2J\u202eevil",
	})
	term := newFakeTerm("\x1b[A\r", 80, 24)
	res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:  "sftp:/> ",
		History: ring,
	}, term)
	if err != nil {
		t.Fatalf("历史回放 ReadLine 失败: %v", err)
	}
	if strings.Contains(res.Line, "\x1b]0;") || strings.Contains(res.Line, "\u202e") || strings.Contains(res.Line, "hijack") {
		t.Fatalf("历史回放未清洗恶意转义/Bidi: %q", res.Line)
	}
	if strings.Contains(term.out.String(), "\x1b]0;") || strings.Contains(term.out.String(), "\u202e") {
		t.Fatalf("终端输出包含未清洗历史转义序列: %q", term.out.String())
	}

	// Tab 补全含恶意转义与超长替换：先测恶意转义被清洗，再测超长被拒载。
	termTab := newFakeTerm("get \t\r", 80, 24)
	resTab, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:       "sftp:/> ",
		MaxLineBytes: 32,
		Complete: func(_ context.Context, _ []rune, cursor int) complete.Result {
			return complete.Result{
				ReplaceStart: cursor,
				ReplaceEnd:   cursor,
				Candidates:   []string{"a\x1b]0;bad\x07\u202eb"},
				Replacement:  "a\x1b]0;bad\x07\u202eb",
				SingleExact:  true,
			}
		},
	}, termTab)
	if err != nil {
		t.Fatalf("Tab 补全清洗测试失败: %v", err)
	}
	if resTab.Line != "get ab" {
		t.Fatalf("Tab 替换未清洗 ANSI/Bidi: got=%q, want %q", resTab.Line, "get ab")
	}

	termOver := newFakeTerm("get \t\r", 80, 24)
	resOver, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:       "sftp:/> ",
		MaxLineBytes: 10,
		Complete: func(_ context.Context, _ []rune, cursor int) complete.Result {
			return complete.Result{
				ReplaceStart: cursor,
				ReplaceEnd:   cursor,
				Candidates:   []string{"0123456789abcdef"},
				Replacement:  "0123456789abcdef",
				SingleExact:  true,
			}
		},
	}, termOver)
	if err != nil {
		t.Fatalf("Tab 超长拦截 ReadLine 失败: %v", err)
	}
	if resOver.Line != "get " || !strings.Contains(termOver.out.String(), "\a") {
		t.Fatalf("Tab 超出 MaxLineBytes 必须响铃并保持原缓冲: line=%q out=%q", resOver.Line, termOver.out.String())
	}
}

// TestLineEdit_PasteEOFFailClosedAndLarge64KiBPaste 验证：
//  1. 未闭合括号粘贴遇 EOF 一律失败关闭返回空 Line（绝不执行截断的粘贴内容）；
//  2. 超限未闭合括号粘贴遇 EOF 返回 KeySFTPPasteTooLarge；
//  3. 合法 64 KiB 括号粘贴借助增量 bufBytes 高效完成且字节精确匹配。
func TestLineEdit_PasteEOFFailClosedAndLarge64KiBPaste(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1) 未闭合粘贴 + EOF：必须 fail-closed 返回空 Line。
	termTrunc := newFakeTerm("\x1b[200~rm -rf /", 80, 24)
	resTrunc, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:    "sftp:/> ",
		ErrSyntax: errTestSyntax,
	}, termTrunc)
	if err != nil {
		t.Fatalf("未闭合粘贴 EOF 期望无错退出，实际=%v", err)
	}
	if !resTrunc.EOF || resTrunc.Line != "" {
		t.Fatalf("未闭合括号粘贴遇 EOF 必须返回空 Line 防止执行半截命令: %+v", resTrunc)
	}

	// 2) 超限未闭合粘贴 + EOF：必须返回 KeySFTPPasteTooLarge。
	termOver := newFakeTerm("\x1b[200~"+strings.Repeat("x", 80), 80, 24)
	_, err = lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:        "sftp:/> ",
		MaxPasteBytes: 32,
		ErrSyntax:     errTestSyntax,
	}, termOver)
	if !errors.Is(err, errTestSyntax) {
		t.Fatalf("超限粘贴遇 EOF 期望 errTestSyntax，实际=%v", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPPasteTooLarge {
		t.Fatalf("超限粘贴遇 EOF 错误键期望 KeySFTPPasteTooLarge，实际 ok=%v id=%q", ok, id)
	}

	// 3) 合法 64 KiB 完整括号粘贴：增量 bufBytes O(N) 无压力完成。
	payload := strings.Repeat("a", 64<<10)
	termBig := newFakeTerm("\x1b[200~"+payload+"\x1b[201~\r", 80, 24)
	resBig, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:        "sftp:/> ",
		MaxPasteBytes: 64 << 10,
		ErrSyntax:     errTestSyntax,
	}, termBig)
	if err != nil {
		t.Fatalf("合法 64 KiB 粘贴失败: %v", err)
	}
	if len(resBig.Line) != 64<<10 {
		t.Fatalf("64 KiB 粘贴长度失配: got=%d, want=%d", len(resBig.Line), 64<<10)
	}
}

var errTestSyntax = errors.New("syntax")
