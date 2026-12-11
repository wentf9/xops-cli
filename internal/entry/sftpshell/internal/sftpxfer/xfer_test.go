package sftpxfer_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpxfer"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func mustStatVFS(t *testing.T, availBytes uint64) engine.RemoteStatVFS {
	t.Helper()
	blocks := availBytes / 1024
	raw := `{"block_size":1024,"total_blocks":10000,"free_blocks":` + itoaU64(blocks) + `,"available_blocks":` + itoaU64(blocks) + `}`
	var v engine.RemoteStatVFS
	if err := jsonv2.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatalf("Unmarshal RemoteStatVFS: %v", err)
	}
	return v
}

func itoaU64(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func TestPrecheckRemoteSpace_UpwardProbeWarningAndUnsupportedSilent(t *testing.T) {
	defer goleak.VerifyNone(t)
	loc, err := i18n.DefaultLocalizer()
	if err != nil {
		t.Fatalf("DefaultLocalizer: %v", err)
	}
	cwd, _ := pathalg.ParseAbsRemotePath("/srv/app")
	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)

	prober := sftpxfer.LocalProber{
		Stat: func(_ context.Context, raw string) (sftpxfer.LocalEntry, bool, error) {
			if raw == "dir" {
				return sftpxfer.LocalEntry{Name: "dir", IsDir: true}, true, nil
			}
			return sftpxfer.LocalEntry{Name: "big.bin", Size: 4096}, true, nil
		},
		ReadDir: func(_ context.Context, dir string) ([]sftpxfer.LocalEntry, error) {
			if dir == "dir" {
				return []sftpxfer.LocalEntry{{Name: "a.bin", Size: 2048}, {Name: "b.bin", Size: 2048}}, nil
			}
			return nil, nil
		},
	}

	var probed []string
	var stderr bytes.Buffer
	var zeroVFS engine.RemoteStatVFS
	sftpxfer.PrecheckRemoteSpace(context.Background(), []string{"dir"}, cwd, "newdir/file.bin", prober,
		func(_ context.Context, p pathalg.RemotePath) (engine.RemoteStatVFS, error) {
			probed = append(probed, p.String())
			if p.String() == "/srv/app" {
				return mustStatVFS(t, 2048), nil
			}
			return zeroVFS, engine.ErrNotFound
		}, &stderr, loc, termstyle.Disabled(), errSyntax)
	if len(probed) < 2 || probed[len(probed)-1] != "/srv/app" {
		t.Fatalf("期望向上探测至 /srv/app，实际=%v", probed)
	}
	if !strings.Contains(stderr.String(), "warning: remote filesystem at /srv/app") {
		t.Fatalf("空间不足期望输出告警，实际=%q", stderr.String())
	}

	stderr.Reset()
	sftpxfer.PrecheckRemoteSpace(context.Background(), []string{"big.bin"}, cwd, "", prober,
		func(context.Context, pathalg.RemotePath) (engine.RemoteStatVFS, error) {
			return zeroVFS, engine.ErrUnsupported
		}, &stderr, loc, termstyle.Disabled(), errSyntax)
	if stderr.Len() != 0 {
		t.Fatalf("ErrUnsupported 应静默跳过，实际 stderr=%q", stderr.String())
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	statCalls := 0
	sftpxfer.PrecheckRemoteSpace(canceledCtx, []string{"dir", "big.bin"}, cwd, "", sftpxfer.LocalProber{
		Stat: func(context.Context, string) (sftpxfer.LocalEntry, bool, error) {
			statCalls++
			return sftpxfer.LocalEntry{Name: "big.bin", Size: 4096}, true, nil
		},
	}, func(context.Context, pathalg.RemotePath) (engine.RemoteStatVFS, error) {
		t.Fatal("已取消上下文不应调用 StatVFS")
		return zeroVFS, nil
	}, &stderr, loc, termstyle.Disabled(), errSyntax)
	if statCalls != 0 {
		t.Fatalf("已取消上下文期望 0 次 Stat 调用，实际=%d", statCalls)
	}
}

func TestWireDisconnectChannel(t *testing.T) {
	defer goleak.VerifyNone(t)
	sessCh := make(chan struct{})
	cfgCh := make(chan struct{})
	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		merged, wErr := sftpxfer.WireDisconnectChannel(n, sessCh, cfgCh)
		if wErr != nil {
			return wErr
		}
		if sftpxfer.IsChannelClosed(merged) {
			t.Fatal("初始合并通道不应已关闭")
		}
		close(sessCh)
		select {
		case <-merged:
		case <-time.After(time.Second):
			t.Fatal("sessCh 关闭后合并通道未及时关闭")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunScoped: %v", err)
	}
}

func TestRunCommandSupervised(t *testing.T) {
	defer goleak.VerifyNone(t)
	errCanceled := i18n.Sentinel(i18n.KeySFTPCommandCanceled)
	intCh := make(chan struct{}, 2)
	started := make(chan struct{})
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			<-started
			intCh <- struct{}{}
			return nil
		}); gErr != nil {
			return gErr
		}
		runErr := sftpxfer.RunCommandSupervised(context.Background(), intCh, algebraic.None[algebraic.Duration](), false, errCanceled, func(runCtx context.Context) error {
			close(started)
			<-runCtx.Done()
			return runCtx.Err()
		})
		if !errors.Is(runErr, errCanceled) {
			t.Fatalf("handoff=false 期望 errCanceled，实际=%v", runErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunWait: %v", err)
	}

	intCh2 := make(chan struct{}, 1)
	if err := sftpxfer.RunCommandSupervised(context.Background(), intCh2, algebraic.None[algebraic.Duration](), true, errCanceled, func(runCtx context.Context) error {
		intCh2 <- struct{}{}
		return runCtx.Err()
	}); err != nil {
		t.Fatalf("handoff=true 不应被 interruptCh 取消，实际=%v", err)
	}
	if len(intCh2) != 0 {
		t.Fatalf("RunCommandSupervised 退出时应排空残余中断信号，实际剩余=%d", len(intCh2))
	}
}

func TestPromptOverwriteAndDelete_Actions(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	errCanceled := i18n.Sentinel(i18n.KeySFTPCommandCanceled)

	var out bytes.Buffer
	env := sftpxfer.ConfirmEnv{
		IsInteractive: true,
		Stdout:        &out,
		Loc:           enLoc,
		ErrCanceled:   errCanceled,
		ReadConfirm: func(context.Context, string) (lineedit.ConfirmResult, error) {
			return lineedit.ConfirmResult{Outcome: lineedit.ConfirmNo}, nil
		},
	}
	promptFn := sftpxfer.BuildCoreOverwritePrompt(env, nil, true)
	dec, err := promptFn(context.Background(), "/a.txt", false)
	if err != nil || dec != engine.OverwriteDecisionSkip || !strings.Contains(out.String(), "skipped /a.txt") {
		t.Fatalf("multi ConfirmNo = (%v, %v, %q)", dec, err, out.String())
	}
	nonIntEnv := env
	nonIntEnv.IsInteractive = false
	act, err := sftpxfer.PromptDelete(context.Background(), nonIntEnv, "/a.txt", false, false)
	if act != sftpxfer.ConfirmAbort || err == nil {
		t.Fatalf("非交互删除期望中止报错: (%v, %v)", act, err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPRemoveNonInteractive {
		t.Fatalf("ErrorID = (%q, %v), want KeySFTPRemoveNonInteractive", id, ok)
	}
}

type syncFrameRecorder struct {
	mu     sync.Mutex
	frames []string
	notify chan struct{}
}

func (r *syncFrameRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.frames = append(r.frames, string(p))
	r.mu.Unlock()
	select {
	case r.notify <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (r *syncFrameRecorder) waitCount(t *testing.T, want int) {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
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
			t.Fatalf("等待第 %d 帧进度条写入超时，当前=%d", want, n)
		}
	}
}

func mustDualTransferEvent(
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
		RateBytesPerSec:      1024 * 1024,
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

func TestRunWithProgressStream_LiveWidthFuncShrinksDualLineBar(t *testing.T) {
	defer goleak.VerifyNone(t)
	loc, err := i18n.DefaultLocalizer()
	if err != nil {
		t.Fatalf("DefaultLocalizer: %v", err)
	}

	const mib = 1024 * 1024
	var liveCols atomic.Int64
	liveCols.Store(120)
	rec := &syncFrameRecorder{notify: make(chan struct{}, 8)}

	err = sftpxfer.RunWithProgressStream(context.Background(), sftpxfer.ProgressConfig{
		NewStream: func(_ context.Context, buf int) (*events.OperationStream, error) {
			tid, _ := security.ParseTraceID("0123456789abcdef0123456789abcdef")
			oid, _ := security.ParseOperationID("1122334455667788")
			return events.NewOperationStream(events.OperationStreamConfig{TraceID: tid, OperationID: oid, OperationBuffer: max(buf, 16)})
		},
		Buffer:       16,
		ShowProgress: true,
		UseBar:       true,
		TermCols:     120,
		WidthFunc:    func() int { return int(liveCols.Load()) },
		Label:        "release",
		Stderr:       rec,
		Loc:          loc,
	}, func(runCtx context.Context, stream *events.OperationStream) error {
		if eErr := stream.Emit(runCtx, mustDualTransferEvent(t, stream, 1*mib, 4*mib, 512*1024, 1*mib, 1, 4, "uploading", "release/assets/deep/pkg.tar.gz")); eErr != nil {
			return eErr
		}
		rec.waitCount(t, 1)

		liveCols.Store(38)
		if eErr := stream.Emit(runCtx, mustDualTransferEvent(t, stream, 4*mib, 4*mib, 1*mib, 1*mib, 4, 4, "done", "release/assets/deep/pkg.tar.gz")); eErr != nil {
			return eErr
		}
		rec.waitCount(t, 2)
		return nil
	})
	if err != nil {
		t.Fatalf("RunWithProgressStream: %v", err)
	}
	assertXferDualFramesShrank(t, rec.frames, 120, 38)
}

func assertXferDualFramesShrank(t *testing.T, frames []string, wideCols, narrowCols int) {
	t.Helper()
	if len(frames) < 3 {
		t.Fatalf("期望至少 3 次写帧（宽帧+窄帧+清屏），实际=%d frames=%q", len(frames), frames)
	}
	wideLines := strings.Split(strings.TrimPrefix(frames[0], "\r\x1b[K"), "\r\n")
	if len(wideLines) != 2 {
		t.Fatalf("宽屏首帧应为双行，实际=%q", frames[0])
	}
	if w := lineedit.StringWidth(wideLines[0]); w <= narrowCols-1 || w > wideCols-1 {
		t.Fatalf("宽屏首帧第 1 行宽度=%d，期望位于 (%d,%d] line=%q", w, narrowCols-1, wideCols-1, wideLines[0])
	}
	narrowLines := strings.Split(strings.TrimPrefix(frames[1], "\x1b[1A\r\x1b[J"), "\r\n")
	if len(narrowLines) != 2 {
		t.Fatalf("缩宽次帧应为双行，实际=%q", frames[1])
	}
	for i, line := range narrowLines {
		if w := lineedit.StringWidth(line); w > narrowCols-1 {
			t.Fatalf("缩宽次帧第 %d 行宽度 %d > %d: %q", i+1, w, narrowCols-1, line)
		}
	}
	if frames[len(frames)-1] != "\x1b[1A\r\x1b[J" {
		t.Fatalf("退场清理序列不匹配: %q", frames[len(frames)-1])
	}
}

func TestRunWithProgressStream_StyleAndTermDumb(t *testing.T) {
	defer goleak.VerifyNone(t)

	loc, err := i18n.DefaultLocalizer()
	if err != nil {
		t.Fatalf("DefaultLocalizer: %v", err)
	}
	const mib = uint64(1 << 20)

	newStream := func(_ context.Context, buf int) (*events.OperationStream, error) {
		tid, _ := security.ParseTraceID("0123456789abcdef0123456789abcdef")
		oid, _ := security.ParseOperationID("1122334455667788")
		return events.NewOperationStream(events.OperationStreamConfig{TraceID: tid, OperationID: oid, OperationBuffer: max(buf, 16)})
	}

	recColor := &syncFrameRecorder{notify: make(chan struct{}, 8)}
	err = sftpxfer.RunWithProgressStream(context.Background(), sftpxfer.ProgressConfig{
		NewStream:    newStream,
		Buffer:       16,
		ShowProgress: true,
		UseBar:       true,
		Style:        termstyle.NewStyler(termstyle.ProfileANSI16),
		TermCols:     80,
		Label:        "release",
		Stderr:       recColor,
		Loc:          loc,
	}, func(runCtx context.Context, stream *events.OperationStream) error {
		if eErr := stream.Emit(runCtx, mustDualTransferEvent(t, stream, 1*mib, 2*mib, 512*1024, 1*mib, 1, 1, "uploading", "a.bin")); eErr != nil {
			return eErr
		}
		recColor.waitCount(t, 1)
		return nil
	})
	if err != nil {
		t.Fatalf("colored RunWithProgressStream: %v", err)
	}
	if len(recColor.frames) == 0 || !strings.Contains(recColor.frames[0], "\x1b[36m") {
		t.Fatalf("彩色进度条缺少 Accent 着色: %q", recColor.frames)
	}

	var dumbErr bytes.Buffer
	err = sftpxfer.RunWithProgressStream(context.Background(), sftpxfer.ProgressConfig{
		NewStream:    newStream,
		Buffer:       16,
		ShowProgress: true,
		UseBar:       true,
		TermDumb:     true,
		Style:        termstyle.NewStyler(termstyle.ProfileANSI16),
		TermCols:     80,
		Label:        "release",
		Stderr:       &dumbErr,
		Loc:          loc,
	}, func(runCtx context.Context, stream *events.OperationStream) error {
		return stream.Emit(runCtx, mustDualTransferEvent(t, stream, 1*mib, 2*mib, 512*1024, 1*mib, 1, 1, "uploading", "a.bin"))
	})
	if err != nil {
		t.Fatalf("TermDumb RunWithProgressStream: %v", err)
	}
	if dumbErr.Len() != 0 {
		t.Fatalf("TermDumb=true 禁止向 stderr 输出覆写式进度条: %q", dumbErr.String())
	}
}
