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
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
)

type liveSizeRawTerminal struct {
	fakeRawTerminal
	liveCols atomic.Int64
}

func (t *liveSizeRawTerminal) Size() (int, int, bool) {
	if cols := int(t.liveCols.Load()); cols > 0 {
		return cols, 24, true
	}
	return 80, 24, true
}

type frameRecorder struct {
	mu     sync.Mutex
	frames []string
	notify chan struct{}
}

func newFrameRecorder() *frameRecorder {
	return &frameRecorder{notify: make(chan struct{}, 8)}
}

func (r *frameRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.frames = append(r.frames, string(p))
	r.mu.Unlock()
	select {
	case r.notify <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (r *frameRecorder) waitCount(t *testing.T, want int, timeout time.Duration) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		r.mu.Lock()
		n := len(r.frames)
		r.mu.Unlock()
		if n >= want {
			return
		}
		select {
		case <-r.notify:
		case <-timer.C:
			t.Fatalf("等待第 %d 帧进度输出超时，当前帧数=%d", want, n)
		}
	}
}

func (r *frameRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.frames))
	copy(out, r.frames)
	return out
}

func mustShellDualProgressEvent(
	t *testing.T,
	stream *events.OperationStream,
	done, total, fileDone, fileTotal uint64,
	filesDone, filesAll uint32,
	stage, filePath string,
) *events.TransferProgressEvent {
	t.Helper()
	tid := stream.TraceID()
	oid := stream.OperationID()
	meta, err := events.NewEventMeta(events.EventMetaSpec{
		TraceID: tid, OperationID: algebraic.Some(oid), OccurredAt: time.Unix(1700000000, 0).UTC(), Seq: 1,
	})
	if err != nil {
		t.Fatalf("NewEventMeta: %v", err)
	}
	ev, err := events.NewTransferProgressEvent(events.TransferProgressSpec{
		Meta:                 meta,
		TransferID:           oid,
		Direction:            fsm.TransferDirectionUpload,
		BytesTransferred:     done,
		TotalBytes:           total,
		RateBytesPerSec:      512 * 1024,
		Elapsed:              algebraic.FromStdDuration(time.Second),
		Stage:                stage,
		FilePath:             filePath,
		FileBytesTransferred: fileDone,
		FileTotalBytes:       fileTotal,
		FilesCompleted:       filesDone,
		FilesTotal:           filesAll,
	})
	if err != nil {
		t.Fatalf("NewTransferProgressEvent: %v", err)
	}
	return ev
}

func TestShell_PutProgressBarAdaptsLiveTermColsShrink(t *testing.T) {
	defer goleak.VerifyNone(t)

	const mib = 1024 * 1024
	term := &liveSizeRawTerminal{
		fakeRawTerminal: fakeRawTerminal{
			tty: true,
			in:  bytes.NewBufferString("put bundle\rquit\r"),
		},
	}
	term.liveCols.Store(110)

	recorder := newFrameRecorder()
	sess := newFakeSessionBackend()
	sess.onUpload = func(runCtx context.Context, req engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		if req.OperationStream == nil {
			t.Fatal("ShowProgress=true 时期望注入非 nil OperationStream")
		}
		if eErr := req.OperationStream.Emit(runCtx, mustShellDualProgressEvent(
			t, req.OperationStream, 1*mib, 3*mib, 512*1024, 1*mib, 1, 3, "uploading", "bundle/assets/release_archive.bin",
		)); eErr != nil {
			return engine.SCPUploadResult{}, eErr
		}
		recorder.waitCount(t, 1, 2*time.Second)

		term.liveCols.Store(36)
		if eErr := req.OperationStream.Emit(runCtx, mustShellDualProgressEvent(
			t, req.OperationStream, 3*mib, 3*mib, 1*mib, 1*mib, 3, 3, "done", "bundle/assets/release_archive.bin",
		)); eErr != nil {
			return engine.SCPUploadResult{}, eErr
		}
		recorder.waitCount(t, 2, 2*time.Second)
		return engine.SCPUploadResult{RemotePath: req.RemoteDest, FilesUploaded: 3, BytesTransferred: 3 * mib}, nil
	}

	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{
		dirs: map[string][]sftpshell.LocalDirEntry{
			"/work":        {{Name: "bundle", IsDir: true}},
			"/work/bundle": {{Name: "a.bin", Size: mib}},
		},
	}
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
		InitialLocalDir: algebraic.Some(initLocal),
		LocalFS:         localFS,
	})
	if err != nil {
		t.Fatalf("sftpshell.Run: %v", err)
	}
	assertDualProgressShrinkFrames(t, recorder.snapshot(), 110, 36)
}

func assertDualProgressShrinkFrames(t *testing.T, frames []string, wideCols, narrowCols int) {
	t.Helper()
	if len(frames) < 3 {
		t.Fatalf("期望至少 3 次进度写帧（宽帧 + 窄帧 + 清屏退场），实际=%d frames=%q", len(frames), frames)
	}
	wideLines := strings.Split(strings.TrimPrefix(frames[0], "\r\x1b[K"), "\r\n")
	if len(wideLines) != 2 {
		t.Fatalf("首帧应为双行目录进度条，实际=%q", frames[0])
	}
	if w := lineedit.StringWidth(wideLines[0]); w <= narrowCols-1 || w > wideCols-1 {
		t.Fatalf("宽屏首帧第 1 行宽度 = %d，期望位于 (%d, %d] line=%q", w, narrowCols-1, wideCols-1, wideLines[0])
	}
	if !strings.HasPrefix(frames[1], "\x1b[1A\r\x1b[J") {
		t.Fatalf("双行重绘次帧必须以 \\x1b[1A\\r\\x1b[J 擦除旧两行，实际=%q", frames[1])
	}
	narrowLines := strings.Split(strings.TrimPrefix(frames[1], "\x1b[1A\r\x1b[J"), "\r\n")
	if len(narrowLines) != 2 {
		t.Fatalf("缩宽次帧应仍为双行目录进度条，实际=%q", frames[1])
	}
	for idx, line := range narrowLines {
		if w := lineedit.StringWidth(line); w > narrowCols-1 {
			t.Fatalf("缩宽至 %d 列后第 %d 行显示宽度 %d > %d: %q", narrowCols, idx+1, w, narrowCols-1, line)
		}
	}
	if frames[len(frames)-1] != "\x1b[1A\r\x1b[J" {
		t.Fatalf("进度条退场应精确清除双行，实际=%q", frames[len(frames)-1])
	}
}
