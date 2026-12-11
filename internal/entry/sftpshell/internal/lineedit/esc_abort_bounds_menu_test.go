package lineedit_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
)

func TestVTParser_ConsecutiveEscAndEscArrowNoInject(t *testing.T) {
	defer goleak.VerifyNone(t)

	var p lineedit.VTParser
	evs := p.Feed([]byte("\x1b\x1b[A"))
	want := []lineedit.Event{{Kind: lineedit.EventEscape}, {Kind: lineedit.EventUp}}
	if !slices.Equal(evs, want) {
		t.Fatalf("\\x1b\\x1b[A 解码 = %+v, want %+v", evs, want)
	}
	if p.PendingEsc() {
		t.Fatal("完整 \\x1b\\x1b[A 后 PendingEsc 应为 false")
	}

	var pSeq lineedit.VTParser
	_ = pSeq.Feed([]byte{0x1b})
	seq1 := pSeq.EscSeq()
	if !pSeq.PendingEsc() || seq1 == 0 {
		t.Fatalf("首个 0x1b 后期望 PendingEsc=true 且 EscSeq>0, got=(%v,%d)", pSeq.PendingEsc(), seq1)
	}
	evMid := pSeq.Feed([]byte{0x1b})
	seq2 := pSeq.EscSeq()
	if len(evMid) != 0 || !pSeq.PendingEsc() || seq2 <= seq1 {
		t.Fatalf("第二个 0x1b 须暂留 stateEscEsc、保持 PendingEsc 且递增 EscSeq: ev=%+v pending=%v seq1=%d seq2=%d", evMid, pSeq.PendingEsc(), seq1, seq2)
	}
	if evEnd := pSeq.Feed([]byte("[D")); !slices.Equal(evEnd, []lineedit.Event{{Kind: lineedit.EventWordLeft}}) {
		t.Fatalf("续接 [D 期望归并词跳 [EventWordLeft], got=%+v", evEnd)
	}

	assertAsyncConsecutiveEscTimerReset(t)
}

func assertAsyncConsecutiveEscTimerReset(t *testing.T) {
	t.Helper()
	term := newAsyncTerm(80, 24)
	hist := history.New(10, []string{"pwd"})
	doneCh := make(chan lineedit.Result, 1)

	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gCtx context.Context) error {
			res, rErr := lineedit.ReadLine(gCtx, lineedit.Config{
				Prompt:     "sftp:/> ",
				History:    hist,
				EscTimeout: 60 * time.Millisecond,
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
		term.feed("\x1b")
		t1 := time.NewTimer(25 * time.Millisecond)
		<-t1.C
		term.feed("\x1b")
		t2 := time.NewTimer(25 * time.Millisecond)
		<-t2.C
		term.feed("[A\r")
		if res := <-doneCh; res.Line != "pwd" {
			t.Fatalf("连续 0x1b 计时重置后期望召回 'pwd'，实际=%q", res.Line)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("异步连续 ESC 测试失败: %v", err)
	}
}

type abortRaceTerm struct {
	out         bytesBufferSafe
	readEntered chan struct{}
	unblockRead chan struct{}
	payload     []byte
}

type bytesBufferSafe struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *bytesBufferSafe) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (r *abortRaceTerm) ReadContext(ctx context.Context, p []byte) (int, error) {
	select {
	case <-r.readEntered:
	default:
		close(r.readEntered)
	}
	<-ctx.Done()
	<-r.unblockRead
	n := copy(p, r.payload)
	return n, ctx.Err()
}

func (r *abortRaceTerm) Write(p []byte) (int, error)   { return r.out.Write(p) }
func (r *abortRaceTerm) Size() (int, int, bool)        { return 80, 24, true }
func (r *abortRaceTerm) ResizeEvents() <-chan struct{} { return nil }

func TestReadLine_AbortPreservesPreReadBytesNonEventClearsLoadingAndSameChunkEsc(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertAbortPreservesPreReadBytes(t)
	assertNonEventBytesClearCompletingStatus(t)
	assertSameChunkEscCancelsSlowComplete(t)
	assertResizeChannelClosePreservesEditing(t)
}

func assertAbortPreservesPreReadBytes(t *testing.T) {
	t.Helper()
	sess := lineedit.NewSessionState()
	term := &abortRaceTerm{
		readEntered: make(chan struct{}),
		unblockRead: make(chan struct{}),
		payload:     []byte("pwd\r"),
	}
	confirmCtx, cancelConfirm := context.WithCancel(context.Background())
	defer cancelConfirm()

	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			<-term.readEntered
			cancelConfirm()
			close(term.unblockRead)
			return nil
		}); gErr != nil {
			return gErr
		}
		_, rErr := lineedit.ReadConfirm(confirmCtx, lineedit.ConfirmConfig{
			Prompt:  "Overwrite? [y/N]: ",
			Session: sess,
		}, term)
		if !errors.Is(rErr, context.Canceled) {
			t.Fatalf("ReadConfirm 取消期望 context.Canceled，实际=%v", rErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunScoped 失败: %v", err)
	}
	res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:  "sftp:/> ",
		Session: sess,
	}, newFakeTerm("", 80, 24))
	if err != nil || res.Line != "pwd" {
		t.Fatalf("clearOnAbort 丢弃了预读字节: res=%+v err=%v", res, err)
	}
}

func assertNonEventBytesClearCompletingStatus(t *testing.T) {
	t.Helper()
	started := make(chan struct{})
	canceledCh := make(chan struct{})
	var startOnce, cancelOnce sync.Once
	comp := complete.New(complete.Config{
		Commands: []string{"ls"},
		ListRemote: func(ctx context.Context, _ string) ([]complete.Entry, error) {
			startOnce.Do(func() { close(started) })
			<-ctx.Done()
			cancelOnce.Do(func() { close(canceledCh) })
			return nil, ctx.Err()
		},
	})
	worker := complete.NewWorker(comp, 5*time.Second)
	term := newAsyncTerm(80, 24)
	doneCh := make(chan lineedit.Result, 1)

	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(worker.Run); gErr != nil {
			return gErr
		}
		if gErr := n.Go(func(gCtx context.Context) error {
			res, rErr := lineedit.ReadLine(gCtx, lineedit.Config{
				Prompt:         "sftp:/> ",
				CompleteWorker: worker,
				Localizer:      mustLocalizer(t, domi18n.LocaleEn),
			}, term)
			if rErr != nil {
				return rErr
			}
			doneCh <- res
			return nil
		}); gErr != nil {
			return gErr
		}

		term.feed("ls slow/a\t")
		<-started
		term.waitOutputContains(t, "completing…")
		beforeLen := len(term.outputString())
		term.feed("\x1b[I")
		waitForOutputGrowth(t, term, beforeLen)
		tail := term.outputString()[beforeLen:]
		if strings.Contains(tail, "completing…") {
			t.Fatalf("非事件字节取消补全后重绘仍残留 completing…: tail=%q", tail)
		}
		cancelTimer := time.NewTimer(2 * time.Second)
		defer cancelTimer.Stop()
		select {
		case <-canceledCh:
		case <-cancelTimer.C:
			t.Fatal("非事件字节必须取消在途补全 Worker")
		}
		term.feed("\r")
		if res := <-doneCh; res.Line != "ls slow/a" {
			t.Fatalf("结果 = %q, want %q", res.Line, "ls slow/a")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("非事件字节清除 completing 测试失败: %v", err)
	}
}

func waitForOutputGrowth(t *testing.T, term *asyncTerm, prevLen int) {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		if len(term.outputString()) > prevLen {
			return
		}
		select {
		case <-term.outCh:
		case <-timer.C:
			t.Fatalf("等待非事件取消重绘超时，output=%q", term.outputString())
		}
	}
}

func assertSameChunkEscCancelsSlowComplete(t *testing.T) {
	t.Helper()
	comp := complete.New(complete.Config{
		Commands: []string{"ls"},
		ListRemote: func(ctx context.Context, _ string) ([]complete.Entry, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	worker := complete.NewWorker(comp, 5*time.Second)

	start := time.Now()
	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(worker.Run); gErr != nil {
			return gErr
		}
		term := newFakeTerm("ls slow/a\t\x1b\x1b\r", 80, 24)
		res, rErr := lineedit.ReadLine(context.Background(), lineedit.Config{
			Prompt:         "sftp:/> ",
			CompleteWorker: worker,
			EscTimeout:     15 * time.Millisecond,
		}, term)
		if rErr != nil {
			return rErr
		}
		if res.Line != "ls slow/a" {
			t.Fatalf("同块 Tab+Esc 结果 = %q, want %q", res.Line, "ls slow/a")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("同块 Tab+Esc 失败: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("同块 Tab+Esc 未立即取消慢补全，耗时过长: %v", elapsed)
	}
}

func assertResizeChannelClosePreservesEditing(t *testing.T) {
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
		close(term.resizeCh)
		term.feed("ok\r")
		if res := <-doneCh; res.Line != "ok" {
			t.Fatalf("resizeCh 关闭后输入结果 = %q, want ok", res.Line)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("resizeCh 关闭测试失败: %v", err)
	}
}

func TestReadLine_UltraNarrowCJKAndShortScreenFrameBounds(t *testing.T) {
	defer goleak.VerifyNone(t)

	var entries []complete.Entry
	for i := range 10 {
		entries = append(entries, complete.Entry{Name: fmt.Sprintf("中文文件_%02d.txt", i)})
	}
	comp := complete.New(complete.Config{
		Commands:   []string{"ls"},
		ListRemote: func(context.Context, string) ([]complete.Entry, error) { return entries, nil },
	})

	for _, sz := range [][2]int{{2, 2}, {3, 2}, {3, 3}, {4, 2}, {4, 3}, {5, 1}, {14, 2}, {14, 3}} {
		cols, rows := sz[0], sz[1]
		input := "中\x1b[D\x1b[C文\x15ls \t\t\r\r"
		term := newFakeTerm(input, cols, rows)
		res, err := lineedit.ReadLine(context.Background(), lineedit.Config{
			Prompt:    "sftp:/long/path> ",
			Complete:  comp.Complete,
			Localizer: mustLocalizer(t, domi18n.LocaleZh),
		}, term)
		if err != nil {
			t.Fatalf("cols=%d rows=%d ReadLine 失败: %v", cols, rows, err)
		}
		if !strings.HasPrefix(res.Line, "ls 中文文件_") {
			t.Fatalf("cols=%d rows=%d 结果异常: %q", cols, rows, res.Line)
		}
		assertAllFramesWithinBounds(t, term.out.String(), cols, rows)
	}

	termCJK := newFakeTerm("中\x1b[D\r", 3, 4)
	resCJK, err := lineedit.ReadLine(context.Background(), lineedit.Config{Prompt: "> "}, termCJK)
	if err != nil || resCJK.Line != "中" {
		t.Fatalf("cols=3 CJK ReadLine = (%+v, %v)", resCJK, err)
	}
	frames := extractInlineFrames(termCJK.out.String())
	if len(frames) < 3 {
		t.Fatalf("期望至少 3 帧（初始/输入中/左移），实际=%d", len(frames))
	}
	for _, f := range frames[1:] {
		if !slices.Contains(f, "中") {
			t.Fatalf("cols=3 窄屏宽字符 '中' 消失: frame=%#v", f)
		}
	}
	assertAllFramesWithinBounds(t, termCJK.out.String(), 3, 4)
}

func assertAllFramesWithinBounds(t *testing.T, rawOut string, cols, rows int) {
	t.Helper()
	maxLineW := max(cols-1, 1)
	frames := extractInlineFrames(rawOut)
	if len(frames) == 0 {
		t.Fatalf("cols=%d rows=%d 未提取到内联渲染帧: out=%q", cols, rows, rawOut)
	}
	for fi, lines := range frames {
		if len(lines) > rows {
			t.Fatalf("cols=%d rows=%d frame#%d 行数溢出: got=%d > rows=%d lines=%#v", cols, rows, fi, len(lines), rows, lines)
		}
		for li, line := range lines {
			if w := lineedit.StringWidth(line); w > maxLineW {
				t.Fatalf("cols=%d rows=%d frame#%d line#%d 宽度越界: w=%d > safeLineCols=%d line=%q", cols, rows, fi, li, w, maxLineW, line)
			}
		}
	}
}

func extractInlineFrames(rawOut string) [][]string {
	parts := strings.Split(rawOut, "\r\x1b[J")
	if len(parts) <= 2 {
		return nil
	}
	frames := make([][]string, 0, len(parts)-2)
	for _, seg := range parts[1 : len(parts)-1] {
		body := cutBeforeCursorHome(seg)
		rawLines := strings.Split(body, "\r\n")
		cleanLines := make([]string, len(rawLines))
		for i, l := range rawLines {
			cleanLines[i] = lineedit.SanitizeDisplay(l)
		}
		frames = append(frames, cleanLines)
	}
	return frames
}

func cutBeforeCursorHome(seg string) string {
	for i := len(seg) - 1; i >= 0; i-- {
		if seg[i] == '\r' && (i+1 >= len(seg) || seg[i+1] != '\n') {
			return seg[:i]
		}
	}
	return seg
}

func TestReadLine_MenuEscRestoreSingleSpaceAndCtrlREarliest(t *testing.T) {
	defer goleak.VerifyNone(t)

	var entries []complete.Entry
	for i := range 12 {
		entries = append(entries, complete.Entry{Name: fmt.Sprintf("file_%02d.txt", i)})
	}
	comp := complete.New(complete.Config{
		Commands:   []string{"ls"},
		ListRemote: func(context.Context, string) ([]complete.Entry, error) { return entries, nil },
	})
	termEsc := newFakeTerm("ls f\t\t\x1b[6~\x1b\r", 40, 6)
	resEsc, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:     "sftp:/> ",
		Complete:   comp.Complete,
		EscTimeout: 10 * time.Millisecond,
	}, termEsc)
	if err != nil || resEsc.Line != "ls file_" {
		t.Fatalf("菜单 Esc 应恢复预览前原始输入 'ls file_'，实际=(%+v, %v)", resEsc, err)
	}

	compSingle := complete.New(complete.Config{
		Commands: []string{"ls"},
		ListRemote: func(context.Context, string) ([]complete.Entry, error) {
			return []complete.Entry{{Name: "alpha.txt"}}, nil
		},
	})
	termSpace := newFakeTerm("ls al foo\x1b[D\x1b[D\x1b[D\x1b[D\t\r", 80, 24)
	resSpace, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:   "sftp:/> ",
		Complete: compSingle.Complete,
	}, termSpace)
	if err != nil || resSpace.Line != "ls alpha.txt foo" {
		t.Fatalf("SingleExact 光标后已有空格时重复追加了空格: got=%q err=%v", resSpace.Line, err)
	}

	hist := history.New(10, []string{"pwd", "get alpha.log", "put beta.bin", "get gamma.log"})
	termSearch := newFakeTerm("\x12log\x12\x12\r\r", 80, 24)
	resSearch, err := lineedit.ReadLine(context.Background(), lineedit.Config{
		Prompt:    "sftp:/> ",
		History:   hist,
		Localizer: mustLocalizer(t, domi18n.LocaleEn),
	}, termSearch)
	if err != nil || resSearch.Line != "get alpha.log" {
		t.Fatalf("Ctrl+R 到达最早匹配后丢失了匹配项: got=(%+v, %v)", resSearch, err)
	}
	if strings.Contains(termSearch.out.String(), "(no match)") || !strings.Contains(termSearch.out.String(), "\a") {
		t.Fatalf("Ctrl+R 到达最早匹配后不应出现 (no match) 且应响铃: out=%q", termSearch.out.String())
	}
}
