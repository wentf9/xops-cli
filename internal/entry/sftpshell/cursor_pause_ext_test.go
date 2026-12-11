package sftpshell_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
)

func TestShell_ExternalCommandsRestoreCursorOnTTYOnly(t *testing.T) {
	defer goleak.VerifyNone(t)

	const showCursor = "\x1b[?25h"

	out1, err1 := runExternalCmdCursorCase(t, true, true, false, "shell\rexec echo hi\rlshell\r!echo hi\rquit\r")
	if got := strings.Count(out1, showCursor); got != 4 {
		t.Fatalf("stdout TTY 场景期望 4 次 \\x1b[?25h，实际=%d stdout=%q", got, out1)
	}
	if strings.Contains(err1, showCursor) {
		t.Fatalf("stdout TTY 场景不应向 stderr 写 \\x1b[?25h: %q", err1)
	}

	out2, err2 := runExternalCmdCursorCase(t, true, false, true, "shell\rexec echo hi\rlshell\r!echo hi\rquit\r")
	if strings.Contains(out2, showCursor) {
		t.Fatalf("非 TTY stdout 禁止写入 \\x1b[?25h: %q", out2)
	}
	if got := strings.Count(err2, showCursor); got != 4 {
		t.Fatalf("stderr TTY 兜底场景期望 4 次 \\x1b[?25h，实际=%d stderr=%q", got, err2)
	}

	out3, err3 := runExternalCmdCursorCase(t, false, false, false, "shell\nexec echo hi\n!echo hi\nquit\n")
	if strings.Contains(out3, showCursor) || strings.Contains(err3, showCursor) {
		t.Fatalf("非 TTY 批处理场景不得写入 \\x1b[?25h: stdout=%q stderr=%q", out3, err3)
	}
}

func runExternalCmdCursorCase(t *testing.T, interactiveTTY, stdoutTTY, stderrTTY bool, script string) (string, string) {
	t.Helper()
	sess := newFakeSessionBackend()
	var stdout, stderr bytes.Buffer
	var rawTerm sftpshell.RawTerminal
	stdin := strings.NewReader(script)
	if interactiveTTY {
		rawTerm = &fakeRawTerminal{
			tty: true,
			in:  bytes.NewBufferString(script),
		}
		stdin = strings.NewReader("")
	}
	initLocal, _ := pathalg.ParseLocalDir("/work")
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		OpenSession:        staticOpener(sess),
		TargetSpec:         "alice@example.com",
		Stdin:              stdin,
		Stdout:             &stdout,
		Stderr:             &stderr,
		RawTerminal:        rawTerm,
		StdoutIsTTY:        stdoutTTY,
		StderrIsTTY:        stderrTTY,
		SuppressEditOutput: !stdoutTTY && !stderrTTY,
		InitialLocalDir:    algebraic.Some(initLocal),
		LocalFS:            &fakeLocalFS{dirs: map[string][]sftpshell.LocalDirEntry{"/work": {}}},
	})
	if err != nil {
		t.Fatalf("sftpshell.Run 失败: %v", err)
	}
	return stdout.String(), stderr.String()
}

func TestShell_TransferProgressBindsPromptPauseAndStderrCols(t *testing.T) {
	defer goleak.VerifyNone(t)

	const mib = 1024 * 1024
	term := &liveSizeRawTerminal{
		fakeRawTerminal: fakeRawTerminal{
			tty: true,
			in:  bytes.NewBufferString("put bundle\rquit\r"),
		},
	}
	term.liveCols.Store(110)

	var hookMu sync.Mutex
	var onStartFn, onEndFn func()
	var bindCalls, unbindCalls atomic.Int32
	bindPause := func(onStart, onEnd func()) func() {
		bindCalls.Add(1)
		hookMu.Lock()
		onStartFn = onStart
		onEndFn = onEnd
		hookMu.Unlock()
		return func() { unbindCalls.Add(1) }
	}

	recorder := newFrameRecorder()
	sess := newFakeSessionBackend()
	sess.onUpload = func(runCtx context.Context, req engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		if eErr := req.OperationStream.Emit(runCtx, mustShellDualProgressEvent(
			t, req.OperationStream, 1*mib, 3*mib, 512*1024, 1*mib, 1, 3, "uploading", "bundle/assets/release_archive.bin",
		)); eErr != nil {
			return engine.SCPUploadResult{}, eErr
		}
		recorder.waitCount(t, 1, 2*time.Second)

		hookMu.Lock()
		startHook, endHook := onStartFn, onEndFn
		hookMu.Unlock()
		if startHook == nil || endHook == nil {
			t.Fatal("传输进度条未注册 BindPromptPause 回调")
		}
		startHook()
		recorder.waitCount(t, 2, 2*time.Second)
		pausedFrames := len(recorder.snapshot())
		if eErr := req.OperationStream.Emit(runCtx, mustShellDualProgressEvent(
			t, req.OperationStream, 3*mib, 3*mib, 1*mib, 1*mib, 3, 3, "done", "bundle/assets/release_archive.bin",
		)); eErr != nil {
			return engine.SCPUploadResult{}, eErr
		}
		endHook()
		recorder.waitCount(t, pausedFrames+1, 2*time.Second)
		return engine.SCPUploadResult{RemotePath: req.RemoteDest, FilesUploaded: 3, BytesTransferred: 3 * mib}, nil
	}

	initLocal, _ := pathalg.ParseLocalDir("/work")
	var stdout bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		OpenSession:     staticOpener(sess),
		TargetSpec:      "alice@example.com",
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          recorder,
		RawTerminal:     term,
		StdoutIsTTY:     true,
		StderrIsTTY:     true,
		ShowProgress:    true,
		BindPromptPause: bindPause,
		StderrColsFunc:  func() int { return 42 },
		InitialLocalDir: algebraic.Some(initLocal),
		LocalFS: &fakeLocalFS{
			dirs: map[string][]sftpshell.LocalDirEntry{
				"/work":        {{Name: "bundle", IsDir: true}},
				"/work/bundle": {{Name: "a.bin", Size: mib}},
			},
		},
	})
	if err != nil {
		t.Fatalf("sftpshell.Run 失败: %v", err)
	}
	if bindCalls.Load() != 1 || unbindCalls.Load() != 1 {
		t.Fatalf("BindPromptPause 生命周期计数异常: bind=%d unbind=%d, want 1/1", bindCalls.Load(), unbindCalls.Load())
	}
	assertStderrColsWidthBound(t, recorder.snapshot(), 42)
}

func assertStderrColsWidthBound(t *testing.T, frames []string, wantCols int) {
	t.Helper()
	if len(frames) < 4 {
		t.Fatalf("期望至少 4 帧（首帧 + 暂停擦除 + 恢复重绘 + 退场擦除），实际=%d frames=%q", len(frames), frames)
	}
	firstLines := strings.Split(strings.TrimPrefix(frames[0], "\r\x1b[K"), "\r\n")
	for idx, line := range firstLines {
		if w := lineedit.StringWidth(line); w > wantCols-1 {
			t.Fatalf("StderrColsFunc=%d 生效时首帧第 %d 行宽 %d > %d: %q", wantCols, idx+1, w, wantCols-1, line)
		}
	}
	if frames[1] != "\x1b[1A\r\x1b[J" {
		t.Fatalf("PromptPause 暂停帧应精确擦除当前双行，实际=%q", frames[1])
	}
}
