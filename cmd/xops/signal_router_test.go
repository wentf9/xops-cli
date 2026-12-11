package main

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/host/sys"
)

func TestSigIntRouter_DefaultCancelTakeoverRestoreAndTermPenetration(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("DefaultInterruptCancelsRootCtx", testSigIntRouterDefaultCancel)
	t.Run("DefaultInterruptNonZeroMapsTo130", testSigIntRouterNonZeroExitMapsTo130)
	t.Run("TakeoverIsolatesAndReleaseRestores", testSigIntRouterTakeoverAndRestore)
	t.Run("StaleReleaseCannotClearNewLease", testSigIntRouterStaleReleaseSafety)
	t.Run("TermSignalPenetratesActiveLease", testSigIntRouterTermPenetration)
	t.Run("NilRouterFailSafe", testSigIntRouterNilSafe)
	t.Run("PlatformTerminationSignalsAndRealOSSignals", testSigIntRouterPlatformAndRealOS)
}

func testSigIntRouterDefaultCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	intCh := make(chan os.Signal, 2)
	code := runWithInterruptChannel(context.Background(), intCh, func(ctx context.Context, _ *sigIntRouter) int {
		intCh <- os.Interrupt
		if err := waitSignalWithTimeout(ctx.Done(), 2*time.Second); err != nil {
			t.Errorf("默认态收到 os.Interrupt 未取消 rootCtx: %v", err)
			return 1
		}
		return 0
	})
	if code != 0 {
		t.Fatalf("默认态退出码 = %d, 期望 0", code)
	}
}

func testSigIntRouterNonZeroExitMapsTo130(t *testing.T) {
	defer goleak.VerifyNone(t)
	intCh := make(chan os.Signal, 2)
	code := runWithInterruptChannel(context.Background(), intCh, func(ctx context.Context, router *sigIntRouter) int {
		intCh <- os.Interrupt
		if err := waitSignalWithTimeout(ctx.Done(), 2*time.Second); err != nil {
			t.Errorf("默认态收到 os.Interrupt 未取消 rootCtx: %v", err)
			return 1
		}
		if !router.WasInterrupted() {
			t.Errorf("触发默认取消后 WasInterrupted() 必须为 true")
		}
		return 255
	})
	if code != exitCodeSIGINT {
		t.Fatalf("被 SIGINT 中断且返回非零时退出码 = %d, 期望 %d", code, exitCodeSIGINT)
	}
}

func testSigIntRouterTakeoverAndRestore(t *testing.T) {
	defer goleak.VerifyNone(t)
	intCh := make(chan os.Signal, 4)
	code := runWithInterruptChannel(context.Background(), intCh, func(ctx context.Context, router *sigIntRouter) int {
		return verifyTakeoverAndRestoreFlow(t, ctx, router, intCh)
	})
	if code != 0 {
		t.Fatalf("接管/释放验证退出码 = %d, 期望 0", code)
	}
}

func verifyTakeoverAndRestoreFlow(t *testing.T, ctx context.Context, router *sigIntRouter, intCh chan<- os.Signal) int {
	t.Helper()
	ch, release := router.AcquireInterruptChannel()
	if err := verifyActiveLeaseIsolation(ctx, router, intCh, ch); err != nil {
		t.Error(err)
		release()
		return 1
	}
	release()
	release()
	if ctx.Err() != nil {
		t.Errorf("释放租约本身不得取消 rootCtx: %v", ctx.Err())
		return 1
	}
	intCh <- os.Interrupt
	if err := waitSignalWithTimeout(ctx.Done(), 2*time.Second); err != nil {
		t.Errorf("释放租约后 os.Interrupt 未恢复取消 rootCtx: %v", err)
		return 1
	}
	return 0
}

func verifyActiveLeaseIsolation(ctx context.Context, router *sigIntRouter, intCh chan<- os.Signal, ch <-chan struct{}) error {
	intCh <- os.Interrupt
	if err := waitSignalWithTimeout(ch, 2*time.Second); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	router.dispatchInterrupt()
	router.dispatchInterrupt()
	if err := waitSignalWithTimeout(ch, 2*time.Second); err != nil {
		return err
	}
	select {
	case <-ch:
		return errors.New("容量 1 通道合并后不应残留第二条重复事件")
	default:
	}
	return ctx.Err()
}

func testSigIntRouterStaleReleaseSafety(t *testing.T) {
	defer goleak.VerifyNone(t)
	intCh := make(chan os.Signal, 2)
	code := runWithInterruptChannel(context.Background(), intCh, func(ctx context.Context, router *sigIntRouter) int {
		_, releaseOld := router.AcquireInterruptChannel()
		chNew, releaseNew := router.AcquireInterruptChannel()
		releaseOld()
		intCh <- os.Interrupt
		if err := waitSignalWithTimeout(chNew, 2*time.Second); err != nil {
			t.Errorf("陈旧 release 误清了新租约: %v", err)
			releaseNew()
			return 1
		}
		if ctx.Err() != nil {
			t.Errorf("新租约有效期间 rootCtx 不得被取消: %v", ctx.Err())
			releaseNew()
			return 1
		}
		releaseNew()
		return 0
	})
	if code != 0 {
		t.Fatalf("陈旧租约安全验证退出码 = %d, 期望 0", code)
	}
}

func testSigIntRouterTermPenetration(t *testing.T) {
	defer goleak.VerifyNone(t)
	termCtx, triggerTerm := context.WithCancel(context.Background())
	defer triggerTerm()
	intCh := make(chan os.Signal, 2)

	code := runWithInterruptChannel(termCtx, intCh, func(ctx context.Context, router *sigIntRouter) int {
		ch, release := router.AcquireInterruptChannel()
		defer release()
		intCh <- os.Interrupt
		if err := waitSignalWithTimeout(ch, 2*time.Second); err != nil {
			t.Errorf("接管态未收到中断事件: %v", err)
			return 1
		}
		if ctx.Err() != nil {
			t.Errorf("接管态中断后 rootCtx 应保持存活: %v", ctx.Err())
			return 1
		}
		triggerTerm()
		if err := waitSignalWithTimeout(ctx.Done(), 2*time.Second); err != nil {
			t.Errorf("外层终止信号未能穿透接管态取消 rootCtx: %v", err)
			return 1
		}
		return 0
	})
	if code != 0 {
		t.Fatalf("SIGTERM 穿透验证退出码 = %d, 期望 0", code)
	}
}

func testSigIntRouterNilSafe(t *testing.T) {
	var nilRouter *sigIntRouter
	ch, release := nilRouter.AcquireInterruptChannel()
	if ch != nil || release == nil {
		t.Fatalf("nil sigIntRouter.AcquireInterruptChannel = (ch=%v, releaseNil=%v), 期望 (nil, false)", ch, release == nil)
	}
	release()
}

func testSigIntRouterPlatformAndRealOS(t *testing.T) {
	defer goleak.VerifyNone(t)
	termSigs := sys.TerminationSignals()
	if runtime.GOOS == "windows" {
		if len(termSigs) != 0 {
			t.Fatalf("Windows terminationSignals 须为 nil/空, 实际=%v", termSigs)
		}
		code := runWithProcessSignals(context.Background(), func(ctx context.Context, router *sigIntRouter) int {
			ch, release := router.AcquireInterruptChannel()
			defer release()
			if ch == nil || ctx.Err() != nil {
				return 1
			}
			return 0
		})
		if code != 0 {
			t.Fatalf("Windows runWithProcessSignals 退出码 = %d, 期望 0", code)
		}
		return
	}

	if len(termSigs) != 1 || termSigs[0] == os.Interrupt {
		t.Fatalf("Unix terminationSignals 须仅含 SIGTERM（不含 os.Interrupt）, 实际=%v", termSigs)
	}
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("os.FindProcess(self): %v", err)
	}
	code := runWithProcessSignals(context.Background(), func(ctx context.Context, router *sigIntRouter) int {
		return verifyUnixRealOSSignals(t, ctx, router, proc, termSigs[0])
	})
	if code != 0 {
		t.Fatalf("Unix 真实 OS 信号路由验证退出码 = %d, 期望 0", code)
	}
}

func verifyUnixRealOSSignals(t *testing.T, ctx context.Context, router *sigIntRouter, proc *os.Process, termSig os.Signal) int {
	t.Helper()
	ch, release := router.AcquireInterruptChannel()
	defer release()
	if sErr := proc.Signal(os.Interrupt); sErr != nil {
		t.Errorf("发送真实 SIGINT 失败: %v", sErr)
		return 1
	}
	if wErr := waitSignalWithTimeout(ch, 2*time.Second); wErr != nil {
		t.Errorf("真实 SIGINT 未投递至 interruptCh: %v", wErr)
		return 1
	}
	if ctx.Err() != nil {
		t.Errorf("真实 SIGINT 在接管态下不得取消 rootCtx: %v", ctx.Err())
		return 1
	}
	if sErr := proc.Signal(termSig); sErr != nil {
		t.Errorf("发送真实 SIGTERM 失败: %v", sErr)
		return 1
	}
	if wErr := waitSignalWithTimeout(ctx.Done(), 2*time.Second); wErr != nil {
		t.Errorf("真实 SIGTERM 未穿透接管态取消 rootCtx: %v", wErr)
		return 1
	}
	return 0
}
