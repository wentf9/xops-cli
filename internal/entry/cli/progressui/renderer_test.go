package progressui_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/internal/entry/cli/progressui"
	"go.uber.org/goleak"
)

func TestRenderer_NestedPauseResumeAndStateUpdate(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stderr bytes.Buffer
	now := time.Unix(1700000000, 0)
	r := progressui.New(progressui.Config{
		Out:     &stderr,
		IsTTY:   true,
		Enabled: true,
		Width:   80,
		Clock:   func() time.Time { return now },
	})

	r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "fedcba9876543210", done: 250, total: 1000, rate: 100, stage: "uploading",
		filePath: "a.bin", fileDone: 250, fileTotal: 500, filesDone: 0, filesAll: 2,
	}))
	if !strings.Contains(stderr.String(), "25%") {
		t.Fatalf("首帧应渲染 25%%: %q", stderr.String())
	}

	stderr.Reset()
	r.Pause()
	if stderr.String() != ansiClearTwoLines {
		t.Fatalf("双行态首次 Pause 应精确清两行: got=%q want=%q", stderr.String(), ansiClearTwoLines)
	}

	stderr.Reset()
	r.Pause()
	if stderr.Len() != 0 {
		t.Fatalf("嵌套二次 Pause 不应重复写终端: %q", stderr.String())
	}

	now = now.Add(200 * time.Millisecond)
	r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "fedcba9876543210", done: 750, total: 1000, rate: 250, stage: "uploading",
		filePath: "b.bin", fileDone: 250, fileTotal: 500, filesDone: 1, filesAll: 2,
	}))
	r.Flush()
	if stderr.Len() != 0 {
		t.Fatalf("暂停期间 HandleProgress/Flush 必须严格抑制终端写入: %q", stderr.String())
	}

	r.Resume()
	if stderr.Len() != 0 {
		t.Fatalf("嵌套暂停尚未归零，首次 Resume 不得重绘: %q", stderr.String())
	}

	r.Resume()
	resumed := stderr.String()
	if !strings.HasPrefix(resumed, ansiClearLine) {
		t.Fatalf("最终 Resume 重绘应从当前行开始，不得上移擦除提示行: %q", resumed)
	}
	if !strings.Contains(resumed, "75%") || !strings.Contains(resumed, "b.bin") {
		t.Fatalf("最终 Resume 应渲染暂停期间合并的最新进度 75%% / b.bin: %q", resumed)
	}

	stderr.Reset()
	r.Resume()
	if stderr.Len() != 0 {
		t.Fatalf("多余 Resume 不得触发输出: %q", stderr.String())
	}

	r.Pause()
	r.Finish()
	stderr.Reset()
	r.Resume()
	if stderr.Len() != 0 {
		t.Fatalf("Finish 后 Resume 不得写出: %q", stderr.String())
	}
}

func TestRenderer_BindPromptPauseLifecycle(t *testing.T) {
	defer goleak.VerifyNone(t)

	var inactiveBound atomic.Int32
	inactive := progressui.New(progressui.Config{
		Out:     &bytes.Buffer{},
		IsTTY:   false,
		Enabled: true,
		BindPromptPause: func(_, _ func()) func() {
			inactiveBound.Add(1)
			return func() {}
		},
	})
	inactive.Close()
	if inactiveBound.Load() != 0 {
		t.Fatalf("非激活渲染器不得调用 BindPromptPause, got=%d", inactiveBound.Load())
	}

	var stderr bytes.Buffer
	var boundOnStart, boundOnEnd func()
	var unregCalls atomic.Int32
	r := progressui.New(progressui.Config{
		Out:     &stderr,
		IsTTY:   true,
		Enabled: true,
		BindPromptPause: func(onStart, onEnd func()) func() {
			boundOnStart = onStart
			boundOnEnd = onEnd
			return func() { unregCalls.Add(1) }
		},
	})
	if boundOnStart == nil || boundOnEnd == nil {
		t.Fatal("BindPromptPause 未收到非 nil 的 onStart/onEnd 回调")
	}
	r.HandleProgress(mustProgressEvent(t, "1111111111111111", 300, 1000, 100, "transfer"))
	boundOnStart()
	stderr.Reset()
	r.HandleProgress(mustProgressEvent(t, "1111111111111111", 600, 1000, 100, "transfer"))
	if stderr.Len() != 0 {
		t.Fatalf("通过 BindPromptPause 暂停期间不得写入 stderr: %q", stderr.String())
	}
	boundOnEnd()
	if !strings.Contains(stderr.String(), "60%") {
		t.Fatalf("通过 BindPromptPause 恢复后应重绘 60%%: %q", stderr.String())
	}

	r.Close()
	r.Close()
	r.Finish()
	if unregCalls.Load() != 1 {
		t.Fatalf("Close/Finish 重复调用应幂等仅注销一次: got=%d", unregCalls.Load())
	}
}

func TestRenderer_RunWithStreamsEmptyUnbindsPromptPause(t *testing.T) {
	defer goleak.VerifyNone(t)

	var emptyUnbind atomic.Int32
	rEmpty := progressui.New(progressui.Config{
		Out:     &bytes.Buffer{},
		IsTTY:   true,
		Enabled: true,
		BindPromptPause: func(_, _ func()) func() {
			return func() { emptyUnbind.Add(1) }
		},
	})
	called := false
	if err := rEmpty.RunWithStreams(context.Background(), nil, func(context.Context) error {
		called = true
		return nil
	}); err != nil {
		t.Fatalf("RunWithStreams(nil) 失败: %v", err)
	}
	if !called || emptyUnbind.Load() != 1 {
		t.Fatalf("RunWithStreams(nil) 须执行 fn 并注销 BindPromptPause 一次: called=%v unbind=%d", called, emptyUnbind.Load())
	}

	var nilStreamUnbind atomic.Int32
	rNil := progressui.New(progressui.Config{
		Out:     &bytes.Buffer{},
		IsTTY:   true,
		Enabled: true,
		BindPromptPause: func(_, _ func()) func() {
			return func() { nilStreamUnbind.Add(1) }
		},
	})
	if err := rNil.RunWithStream(context.Background(), nil, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("RunWithStream(nil) 失败: %v", err)
	}
	if nilStreamUnbind.Load() != 1 {
		t.Fatalf("RunWithStream(nil) 须注销 BindPromptPause 一次: unbind=%d", nilStreamUnbind.Load())
	}
}

type pauseGuardedWriter struct {
	mu      sync.Mutex
	paused  bool
	buf     bytes.Buffer
	illegal atomic.Int64
}

func (w *pauseGuardedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.paused {
		w.illegal.Add(1)
	}
	return w.buf.Write(p)
}

func (w *pauseGuardedWriter) setPaused(v bool) {
	w.mu.Lock()
	w.paused = v
	w.mu.Unlock()
}

func TestRenderer_ConcurrentPauseResumeAndProgressRace(t *testing.T) {
	defer goleak.VerifyNone(t)
	synctest.Test(t, runRendererConcurrentPauseResumeAndProgressRace)
}

func runRendererConcurrentPauseResumeAndProgressRace(t *testing.T) {
	w := &pauseGuardedWriter{}
	r := progressui.New(progressui.Config{
		Out:         w,
		IsTTY:       true,
		Enabled:     true,
		MinInterval: time.Microsecond,
	})
	defer r.Close()

	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		for _, opHex := range []string{"aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"} {
			if gErr := spawnProgressStressWorker(n, t, r, opHex); gErr != nil {
				return gErr
			}
		}
		return n.Go(func(context.Context) error {
			runPauseResumeStressLoop(r, w)
			return nil
		})
	})
	if err != nil {
		t.Fatalf("并发 Pause/Resume 与进度推送失败: %v", err)
	}
	if got := w.illegal.Load(); got != 0 {
		t.Fatalf("暂停窗口内发生 %d 次非法终端写入", got)
	}
	r.Finish()
}

func spawnProgressStressWorker(n *conc.Nursery, t *testing.T, r *progressui.Renderer, opHex string) error {
	return n.Go(func(context.Context) error {
		for i := uint64(1); i <= 200; i++ {
			r.HandleProgress(mustProgressEvent(t, opHex, i*10, 2000, 1000, "transfer"))
			if i%5 == 0 {
				time.Sleep(time.Microsecond)
			}
		}
		return nil
	})
}

func runPauseResumeStressLoop(r *progressui.Renderer, w *pauseGuardedWriter) {
	for range 40 {
		r.Pause()
		w.setPaused(true)
		r.Pause()
		time.Sleep(time.Microsecond)
		r.Resume()
		w.setPaused(false)
		r.Resume()
		time.Sleep(time.Microsecond)
	}
}
