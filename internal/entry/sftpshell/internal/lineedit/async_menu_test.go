package lineedit_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type asyncTerm struct {
	mu       sync.Mutex
	cols     int
	rows     int
	out      bytes.Buffer
	outCh    chan struct{}
	inCh     chan []byte
	resizeCh chan struct{}
}

func newAsyncTerm(cols, rows int) *asyncTerm {
	return &asyncTerm{
		cols:     cols,
		rows:     rows,
		outCh:    make(chan struct{}, 1),
		inCh:     make(chan []byte, 32),
		resizeCh: make(chan struct{}, 4),
	}
}

func (a *asyncTerm) feed(s string) {
	a.inCh <- []byte(s)
}

func (a *asyncTerm) setSize(cols, rows int) {
	a.mu.Lock()
	a.cols = cols
	a.rows = rows
	a.mu.Unlock()
	select {
	case a.resizeCh <- struct{}{}:
	default:
	}
}

func (a *asyncTerm) ReadContext(ctx context.Context, p []byte) (int, error) {
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case chunk, ok := <-a.inCh:
		if !ok {
			return 0, io.EOF
		}
		n := copy(p, chunk)
		return n, nil
	}
}

func (a *asyncTerm) Write(p []byte) (int, error) {
	a.mu.Lock()
	n, err := a.out.Write(p)
	a.mu.Unlock()
	select {
	case a.outCh <- struct{}{}:
	default:
	}
	return n, err
}

func (a *asyncTerm) Size() (int, int, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cols, a.rows, true
}

func (a *asyncTerm) ResizeEvents() <-chan struct{} {
	return a.resizeCh
}

func (a *asyncTerm) outputString() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.out.String()
}

func (a *asyncTerm) waitOutputContains(t *testing.T, sub string) {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		if strings.Contains(a.outputString(), sub) {
			return
		}
		select {
		case <-a.outCh:
		case <-timer.C:
			t.Fatalf("等待输出包含 %q 超时，实际输出=%q", sub, a.outputString())
		}
	}
}

func mustLocalizer(t *testing.T, loc domi18n.Locale) *i18n.Localizer {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	return cat.For(loc)
}

func TestReadLine_SessionStatePreservesTypeaheadConfirmAndSplitPaste(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := lineedit.NewSessionState()
	term := newFakeTerm("pwd\ry\r\x1b[200~hello", 80, 24)

	r1, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:  "sftp:/> ",
		Session: sess,
	}, term)
	if err != nil || r1.Line != "pwd" {
		t.Fatalf("ReadLine #1 = (%+v, %v), want pwd", r1, err)
	}
	cRes, err := lineedit.ReadConfirm(context.Background(), lineedit.ConfirmConfig{
		Prompt:  "Overwrite? [y/N]: ",
		Session: sess,
	}, term)
	if err != nil || cRes.Outcome != lineedit.ConfirmYes {
		t.Fatalf("ReadConfirm = (%+v, %v), want ConfirmYes", cRes, err)
	}

	term2 := newFakeTerm(" world\x1b[201~\r", 80, 24)
	r2, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:  "sftp:/> ",
		Session: sess,
	}, term2)
	if err != nil || r2.Line != "hello world" {
		t.Fatalf("分片括号粘贴 ReadLine #2 = (%+v, %v), want 'hello world'", r2, err)
	}
}

func TestReadLine_EscTimeoutDisambiguationAndSlowCSI(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertLoneEscClosesMenuAfterTimeout(t)
	assertSlowCSINotSplitByEscTimeout(t)
}

func assertLoneEscClosesMenuAfterTimeout(t *testing.T) {
	t.Helper()
	term := newAsyncTerm(80, 24)
	comp := complete.New(complete.Config{Commands: []string{"ls", "ll", "lls"}})
	doneCh := make(chan lineedit.Result, 1)

	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(gCtx context.Context) error {
			res, rErr := lineedit.ReadLine(gCtx, lineedit.Config{
				Prompt:     "sftp:/> ",
				Complete:   comp.Complete,
				EscTimeout: 25 * time.Millisecond,
				Localizer:  mustLocalizer(t, domi18n.LocaleEn),
			}, term)
			if rErr != nil {
				return rErr
			}
			doneCh <- res
			return nil
		}); err != nil {
			return err
		}

		term.feed("l\t")
		term.waitOutputContains(t, "Page 1/1 (3 items)")
		term.feed("\x1b")
		timer := time.NewTimer(80 * time.Millisecond)
		<-timer.C
		term.feed("s\r")

		if res := <-doneCh; res.Line != "ls" {
			t.Fatalf("孤立 ESC 关闭菜单后结果 = %q, want %q", res.Line, "ls")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("孤立 ESC RunScoped 失败: %v", err)
	}
}

func assertSlowCSINotSplitByEscTimeout(t *testing.T) {
	t.Helper()
	term := newAsyncTerm(80, 24)
	hist := history.New(10, []string{"pwd"})
	doneCh := make(chan lineedit.Result, 1)
	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(gCtx context.Context) error {
			res, rErr := lineedit.ReadLine(gCtx, lineedit.Config{
				Prompt:     "sftp:/> ",
				History:    hist,
				EscTimeout: 80 * time.Millisecond,
			}, term)
			if rErr != nil {
				return rErr
			}
			doneCh <- res
			return nil
		}); err != nil {
			return err
		}
		term.feed("\x1b")
		tWait := time.NewTimer(10 * time.Millisecond)
		<-tWait.C
		term.feed("[A\r")
		if res := <-doneCh; res.Line != "pwd" {
			t.Fatalf("慢速 CSI Up 被误拆: got=%q, want pwd", res.Line)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("慢速 CSI RunScoped 失败: %v", err)
	}
}

func TestReadLine_InlinePaginatedMenuNavigationConfirmAndNoColor(t *testing.T) {
	defer goleak.VerifyNone(t)

	var entries []complete.Entry
	for i := range 20 {
		entries = append(entries, complete.Entry{Name: fmt.Sprintf("file_%02d.txt", i)})
	}
	comp := complete.New(complete.Config{
		Commands: []string{"ls"},
		ListRemote: func(context.Context, string) ([]complete.Entry, error) {
			return entries, nil
		},
	})

	input := "ls f\t" +
		"\x1b[6~" +
		"\t" +
		"\x1b[Z" +
		"\r" +
		"extra\r"
	term := newFakeTerm(input, 36, 5)
	res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:    "sftp:/> ",
		Complete:  comp.Complete,
		Localizer: mustLocalizer(t, domi18n.LocaleZh),
		Style:     termstyle.NewStyler(termstyle.ProfileANSI16),
	}, term)
	if err != nil {
		t.Fatalf("翻页菜单 ReadLine 失败: %v", err)
	}
	if res.Line != "ls file_06.txt extra" {
		t.Fatalf("翻页菜单确认结果 = %q, want %q", res.Line, "ls file_06.txt extra")
	}
	out := term.out.String()
	if !strings.Contains(out, "\x1b[7m> ") {
		t.Fatalf("彩色模式应输出 ANSI 反色高亮选中项，实际=%q", out)
	}
	if !strings.Contains(out, "第 1/4 页，共 20 项") || !strings.Contains(out, "第 2/4 页，共 20 项") {
		t.Fatalf("缺少中文分页页脚输出: %q", out)
	}

	termNarrow := newFakeTerm("ls f\t\r\r", 14, 3)
	resN, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:    "> ",
		Complete:  comp.Complete,
		Localizer: mustLocalizer(t, domi18n.LocaleEn),
		Style:     termstyle.Disabled(),
	}, termNarrow)
	if err != nil {
		t.Fatalf("窄屏禁用色彩菜单失败: %v", err)
	}
	if resN.Line != "ls file_00.txt " {
		t.Fatalf("未移动 Enter 默认确认第 0 项 = %q, want %q", resN.Line, "ls file_00.txt ")
	}
	outN := termNarrow.out.String()
	if strings.Contains(outN, "\x1b[7m") {
		t.Fatalf("Disabled Styler 不得输出反色 ANSI 序列: %q", outN)
	}
	if !strings.Contains(outN, "1/20 · 20") {
		t.Fatalf("窄屏应自动退化紧凑页脚 '1/20 · 20'，实际=%q", outN)
	}
}

func TestReadLine_AsyncWorkerLoadingCancelEmptyAndError(t *testing.T) {
	defer goleak.VerifyNone(t)

	started := make(chan struct{})
	var canceled atomic.Bool
	worker := newMockAsyncCompleteWorker(started, &canceled)
	term := newAsyncTerm(80, 24)
	doneCh := make(chan lineedit.Result, 1)

	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(worker.Run); err != nil {
			return err
		}
		if err := n.Go(func(gCtx context.Context) error {
			res, rErr := lineedit.ReadLine(gCtx, lineedit.Config{
				Prompt:         "sftp:/> ",
				CompleteWorker: worker,
				Localizer:      mustLocalizer(t, domi18n.LocaleZh),
				EscTimeout:     15 * time.Millisecond,
			}, term)
			if rErr != nil {
				return rErr
			}
			doneCh <- res
			return nil
		}); err != nil {
			return err
		}

		driveAsyncWorkerDialog(t, term, started, doneCh, &canceled)
		return nil
	})
	if err != nil {
		t.Fatalf("异步 Worker RunScoped 失败: %v", err)
	}
}

func newMockAsyncCompleteWorker(started chan struct{}, canceled *atomic.Bool) *complete.Worker {
	var once sync.Once
	comp := complete.New(complete.Config{
		Commands: []string{"ls"},
		ListRemote: func(ctx context.Context, dir string) ([]complete.Entry, error) {
			switch dir {
			case "slow":
				once.Do(func() { close(started) })
				<-ctx.Done()
				canceled.Store(true)
				return nil, ctx.Err()
			case "err":
				return nil, errors.New("boom\x1b[31m")
			default:
				return nil, nil
			}
		},
	})
	return complete.NewWorker(comp, time.Second)
}

func driveAsyncWorkerDialog(
	t *testing.T,
	term *asyncTerm,
	started <-chan struct{},
	doneCh <-chan lineedit.Result,
	canceled *atomic.Bool,
) {
	t.Helper()
	term.feed("ls slow/a\t")
	<-started
	term.waitOutputContains(t, "补全中…")
	term.feed("x")
	term.feed("\x15ls err/a\t")
	term.waitOutputContains(t, "补全失败：boom")
	if strings.Contains(term.outputString(), "\x1b[31m") {
		t.Fatalf("补全错误状态行未清洗 ANSI 序列: %q", term.outputString())
	}
	term.feed("\x15ls empty/z\t")
	term.waitOutputContains(t, "无补全候选")
	term.feed("\r")
	if res := <-doneCh; res.Line != "ls empty/z" {
		t.Fatalf("最终结果 = %q, want %q", res.Line, "ls empty/z")
	}
	if !canceled.Load() {
		t.Fatal("新按键输入必须立即取消在途慢补全请求")
	}
}

func TestReadLine_CtrlRAcceptEscCancelAndPasteIntoSearchQuery(t *testing.T) {
	defer goleak.VerifyNone(t)

	hist := history.New(20, []string{"get alpha.log", "put beta.bin", "get gamma.log"})
	locEn := mustLocalizer(t, domi18n.LocaleEn)

	term := newFakeTerm("draft\x12\x1b[200~beta\n\x1b[201~\x1b\r", 80, 24)
	res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:     "sftp:/> ",
		History:    hist,
		Localizer:  locEn,
		EscTimeout: 10 * time.Millisecond,
	}, term)
	if err != nil {
		t.Fatalf("Ctrl+R 粘贴搜索失败: %v", err)
	}
	if res.Line != "put beta.bin" {
		t.Fatalf("Ctrl+R 粘贴搜索 + Esc 接受结果 = %q, want %q", res.Line, "put beta.bin")
	}
	if !strings.Contains(term.out.String(), "history search: beta") {
		t.Fatalf("缺少本地化搜索状态行: %q", term.out.String())
	}

	termCancel := newFakeTerm("orig\x12zzz\x07\r", 80, 24)
	resC, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:    "sftp:/> ",
		History:   hist,
		Localizer: locEn,
	}, termCancel)
	if err != nil || resC.Line != "orig" {
		t.Fatalf("Ctrl+G 还原草稿 = (%+v, %v), want orig", resC, err)
	}
	if !strings.Contains(termCancel.out.String(), "(no match)") {
		t.Fatalf("无匹配时缺少 '(no match)' 状态标签: %q", termCancel.out.String())
	}

	termEdit := newFakeTerm("\x12alpha\r --flag\r", 80, 24)
	resE, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:    "sftp:/> ",
		History:   hist,
		Localizer: locEn,
	}, termEdit)
	if err != nil || resE.Line != "get alpha.log --flag" {
		t.Fatalf("Ctrl+R Enter 回编辑态后继续编辑 = (%+v, %v)", resE, err)
	}
}

func TestReadLine_NarrowPromptFoldViewportTranscriptResizeAndDisconnect(t *testing.T) {
	defer goleak.VerifyNone(t)

	longPrompt := "sftp:/very/long/remote/workdir> "
	longCmd := "get 中文路径/0123456789/abcdefghijklmnopqrstuvwxyz.log"
	term := newFakeTerm(longCmd+"\r", 20, 10)
	res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt: longPrompt,
	}, term)
	if err != nil || res.Line != longCmd {
		t.Fatalf("窄屏水平视口 ReadLine = (%+v, %v)", res, err)
	}
	out := term.out.String()
	if !strings.Contains(out, "\r\n> ") {
		t.Fatalf("窄屏提示符未折叠为上方前缀 + '> ' 输入行: %q", out)
	}
	wantTranscript := longPrompt + longCmd + "\r\n"
	if !strings.Contains(out, wantTranscript) {
		t.Fatalf("提交后未输出完整 transcript %q，实际=%q", wantTranscript, out)
	}

	aTerm := newAsyncTerm(80, 24)
	discCh := make(chan struct{})
	doneCh := make(chan lineedit.Result, 1)
	err = conc.RunScoped(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(gCtx context.Context) error {
			r, rErr := lineedit.ReadLine(gCtx, lineedit.Config{
				Prompt:       "sftp:/very/long/remote/workdir> ",
				DisconnectCh: discCh,
			}, aTerm)
			if rErr != nil {
				return rErr
			}
			doneCh <- r
			return nil
		}); err != nil {
			return err
		}
		aTerm.waitOutputContains(t, "sftp:/very/long/remote/workdir> ")
		aTerm.setSize(20, 10)
		aTerm.waitOutputContains(t, "\r\n> ")
		close(discCh)
		r := <-doneCh
		if !r.Disconnected {
			t.Fatalf("关闭 DisconnectCh 期望 Disconnected=true，实际=%+v", r)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("缩放与断连测试失败: %v", err)
	}
}

func TestReadConfirm_AllOutcomesAndDisconnect(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertReadConfirmSyncOutcomes(t)
	assertReadConfirmDisconnectWake(t)
}

func assertReadConfirmSyncOutcomes(t *testing.T) {
	t.Helper()
	cases := []struct {
		name    string
		in      string
		want    lineedit.ConfirmOutcome
		wantEOF bool
	}{
		{name: "yes_ctrlj_ignores_up_tab", in: "\x1b[A\tyes\n", want: lineedit.ConfirmYes},
		{name: "no", in: "n\r", want: lineedit.ConfirmNo},
		{name: "ctrl_c_aborts", in: "y\x03", want: lineedit.ConfirmAborted},
		{name: "ctrl_d_eof", in: "\x04", want: lineedit.ConfirmAborted, wantEOF: true},
	}
	for _, tc := range cases {
		res, err := lineedit.ReadConfirm(context.Background(), lineedit.ConfirmConfig{
			Prompt: "Confirm? [y/N]: ",
		}, newFakeTerm(tc.in, 80, 24))
		if tc.wantEOF && !errors.Is(err, io.EOF) {
			t.Fatalf("%s: 期望 io.EOF，实际=(%+v, %v)", tc.name, res, err)
		}
		if !tc.wantEOF && err != nil {
			t.Fatalf("%s: 意外错误=%v", tc.name, err)
		}
		if res.Outcome != tc.want {
			t.Fatalf("%s: Outcome=%v, want %v", tc.name, res.Outcome, tc.want)
		}
	}
}

func assertReadConfirmDisconnectWake(t *testing.T) {
	t.Helper()
	aTerm := newAsyncTerm(80, 24)
	discCh := make(chan struct{})
	doneCh := make(chan lineedit.ConfirmResult, 1)
	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(gCtx context.Context) error {
			r, rErr := lineedit.ReadConfirm(gCtx, lineedit.ConfirmConfig{
				Prompt:       "Confirm? [y/N]: ",
				DisconnectCh: discCh,
			}, aTerm)
			if rErr != nil {
				return rErr
			}
			doneCh <- r
			return nil
		}); err != nil {
			return err
		}
		aTerm.waitOutputContains(t, "Confirm? [y/N]: ")
		close(discCh)
		if r := <-doneCh; !r.Disconnected || r.Outcome != lineedit.ConfirmAborted {
			t.Fatalf("ReadConfirm DisconnectCh = %+v", r)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ReadConfirm 断连测试失败: %v", err)
	}
}
