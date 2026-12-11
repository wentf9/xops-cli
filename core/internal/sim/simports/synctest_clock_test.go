package simports

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSynctestClock_FailClosedZeroAndNil(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	for _, clk := range []*SynctestClock{nil, {}} {
		assertUninitializedSynctestClock(t, ctx, clk)
	}
	assertSynctestClockEdgeSleeps(t, ctx)
}

func assertUninitializedSynctestClock(t *testing.T, ctx context.Context, clk *SynctestClock) {
	t.Helper()
	if !clk.Now().IsZero() || clk.Since(time.Now()) != 0 || clk.PendingTimers() != 0 {
		t.Fatalf("未初始化 SynctestClock 必须 fail-closed 返回零值")
	}
	tm := clk.NewTimer(10 * time.Millisecond)
	if tm.C() != nil || tm.Stop() || tm.Reset(10*time.Millisecond) {
		t.Fatalf("未初始化 SynctestClock.NewTimer 必须返回惰性空定时器")
	}
	if err := clk.Sleep(ctx, 10*time.Millisecond); !errors.Is(err, ErrSimNotInitialized) {
		t.Fatalf("未初始化 SynctestClock.Sleep 期望 ErrSimNotInitialized，实际=%v", err)
	}
}

func assertSynctestClockEdgeSleeps(t *testing.T, ctx context.Context) {
	t.Helper()
	clk := NewSynctestClock()
	var nilCtx context.Context
	if err := clk.Sleep(nilCtx, time.Millisecond); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx Sleep 期望 ports.ErrNilContext，实际=%v", err)
	}
	cCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := clk.Sleep(cCtx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx Sleep 期望 context.Canceled，实际=%v", err)
	}
	if err := clk.Sleep(ctx, 0); err != nil {
		t.Fatalf("d=0 Sleep 期望 nil，实际=%v", err)
	}
	if err := clk.Sleep(ctx, -5*time.Millisecond); err != nil {
		t.Fatalf("负时长 Sleep 期望 nil，实际=%v", err)
	}
	if clk.PendingTimers() != 0 {
		t.Fatalf("边界 Sleep 后 PendingTimers 应为 0，实际=%d", clk.PendingTimers())
	}
}

func TestSynctestClock_BubbleSleepAndCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	synctest.Test(t, runSynctestClockBubbleSleepAndCancel)
}

func runSynctestClockBubbleSleepAndCancel(t *testing.T) {
	clk := NewSynctestClock()
	ctx := context.Background()
	t0 := clk.Now()
	if err := clk.Sleep(ctx, 250*time.Millisecond); err != nil {
		t.Fatalf("气泡内 Sleep 失败: %v", err)
	}
	if got := clk.Since(t0); got != 250*time.Millisecond {
		t.Fatalf("气泡虚拟时间推进失配: got=%v want=250ms", got)
	}
	if clk.PendingTimers() != 0 {
		t.Fatalf("Sleep 返回后 PendingTimers 应为 0，实际=%d", clk.PendingTimers())
	}
	assertBubbleSleepCancel(t, ctx, clk)
}

func assertBubbleSleepCancel(t *testing.T, ctx context.Context, clk *SynctestClock) {
	t.Helper()
	cCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var sleepErr error
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			sleepErr = clk.Sleep(cCtx, time.Hour)
			return nil
		}); gErr != nil {
			return gErr
		}
		synctest.Wait()
		if clk.PendingTimers() != 1 {
			cancel()
			t.Fatalf("Sleep 挂起期间 PendingTimers 期望 1，实际=%d", clk.PendingTimers())
		}
		cancel()
		return nil
	})
	if err != nil {
		t.Fatalf("RunWait: %v", err)
	}
	if !errors.Is(sleepErr, context.Canceled) {
		t.Fatalf("取消 Sleep 期望 context.Canceled，实际=%v", sleepErr)
	}
	if clk.PendingTimers() != 0 {
		t.Fatalf("取消 Sleep 后 PendingTimers 必须归零，实际=%d", clk.PendingTimers())
	}
}

func TestSynctestClock_TimerStopResetAndLeakAccounting(t *testing.T) {
	defer goleak.VerifyNone(t)
	synctest.Test(t, runSynctestClockTimerLifecycle)
}

func runSynctestClockTimerLifecycle(t *testing.T) {
	clk := NewSynctestClock()
	tm := clk.NewTimer(100 * time.Millisecond)
	if clk.PendingTimers() != 1 {
		t.Fatalf("NewTimer 后 PendingTimers 期望 1，实际=%d", clk.PendingTimers())
	}
	if !tm.Stop() || clk.PendingTimers() != 0 {
		t.Fatalf("首次 Stop 须返回 true 且 PendingTimers 归零: pending=%d", clk.PendingTimers())
	}
	if tm.Stop() || clk.PendingTimers() != 0 {
		t.Fatalf("重复 Stop 须幂等返回 false 且 PendingTimers 保持 0: pending=%d", clk.PendingTimers())
	}
	if tm.Reset(50*time.Millisecond) || clk.PendingTimers() != 1 {
		t.Fatalf("Stop 后 Reset 须返回 false 且恢复 PendingTimers=1: pending=%d", clk.PendingTimers())
	}
	t0 := clk.Now()
	if !tm.Reset(80*time.Millisecond) || clk.PendingTimers() != 1 {
		t.Fatalf("活跃期 Reset 须返回 true 且不重复累加 PendingTimers: pending=%d", clk.PendingTimers())
	}
	assertTimerFiresAt80ms(t, clk, tm, t0)
}

func assertTimerFiresAt80ms(t *testing.T, clk *SynctestClock, tm ports.Timer, t0 time.Time) {
	t.Helper()
	time.Sleep(79 * time.Millisecond)
	synctest.Wait()
	select {
	case fired := <-tm.C():
		t.Fatalf("79ms (<80ms) 时定时器不得提前触发: fired=%v", fired)
	default:
	}

	time.Sleep(time.Millisecond)
	synctest.Wait()
	select {
	case fired := <-tm.C():
		if fired.Sub(t0) != 80*time.Millisecond {
			t.Fatalf("定时器到期时间失配: elapsed=%v want=80ms", fired.Sub(t0))
		}
	default:
		t.Fatal("80ms 到期后定时器必须确定性触发")
	}

	if tm.Stop() || clk.PendingTimers() != 0 {
		t.Fatalf("到期后 Stop 须返回 false 且 PendingTimers 归零: pending=%d", clk.PendingTimers())
	}
}
