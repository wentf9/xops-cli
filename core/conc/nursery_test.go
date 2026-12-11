package conc

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
)

type wrappedCleanupError struct {
	op  string
	err error
}

func (e *wrappedCleanupError) Error() string {
	return fmt.Sprintf("%s: %v", e.op, e.err)
}

func (e *wrappedCleanupError) Unwrap() error {
	return e.err
}

type emptyMultiError struct{}

func (emptyMultiError) Error() string   { return "empty multi error" }
func (emptyMultiError) Unwrap() []error { return nil }

func TestNurseryNilAndUninitializedFailClosed(t *testing.T) {
	var nilCtx context.Context
	if _, err := NewNursery(nilCtx); !errors.Is(err, ErrNilContext) {
		t.Fatalf("NewNursery(nil) error = %v, want ErrNilContext", err)
	}
	if err := RunWait(nilCtx, func(context.Context, *Nursery) error { return nil }); !errors.Is(err, ErrNilContext) {
		t.Fatalf("RunWait(nil) error = %v, want ErrNilContext", err)
	}
	if err := RunWait(nilCtx, nil); !errors.Is(err, ErrNilContext) {
		t.Fatalf("RunWait(nil, nil) error = %v, want ErrNilContext", err)
	}
	if err := RunWait(context.Background(), nil); !errors.Is(err, ErrNilTask) {
		t.Fatalf("RunWait(ctx, nil) error = %v, want ErrNilTask", err)
	}
	if err := RunScoped(nilCtx, func(context.Context, *Nursery) error { return nil }); !errors.Is(err, ErrNilContext) {
		t.Fatalf("RunScoped(nil) error = %v, want ErrNilContext", err)
	}
	if err := RunScoped(nilCtx, nil); !errors.Is(err, ErrNilContext) {
		t.Fatalf("RunScoped(nil, nil) error = %v, want ErrNilContext", err)
	}
	if err := RunScoped(context.Background(), nil); !errors.Is(err, ErrNilTask) {
		t.Fatalf("RunScoped(ctx, nil) error = %v, want ErrNilTask", err)
	}

	var zero Nursery
	var nilPtr *Nursery
	checkUninitializedNursery(t, &zero)
	checkUninitializedNursery(t, nilPtr)
}

func checkUninitializedNursery(t *testing.T, n *Nursery) {
	t.Helper()
	if err := n.Go(func(context.Context) error { return nil }); !errors.Is(err, ErrNurseryNotInitialized) {
		t.Fatalf("Go error = %v, want ErrNurseryNotInitialized", err)
	}
	if err := n.Wait(); !errors.Is(err, ErrNurseryNotInitialized) {
		t.Fatalf("Wait error = %v, want ErrNurseryNotInitialized", err)
	}
	if err := n.Close(); !errors.Is(err, ErrNurseryNotInitialized) {
		t.Fatalf("Close error = %v, want ErrNurseryNotInitialized", err)
	}
	n.Cancel(errors.New("ignored"))
	ctx := n.Context()
	if ctx.Err() == nil {
		t.Fatal("uninitialized Context() must be pre-cancelled")
	}
	if !errors.Is(context.Cause(ctx), ErrNurseryNotInitialized) {
		t.Fatalf("context.Cause = %v, want ErrNurseryNotInitialized", context.Cause(ctx))
	}
}

func TestNurseryRunWaitNormalAndWaitAllChildren(t *testing.T) {
	defer goleak.VerifyNone(t)
	const taskCount = 16
	var completed atomic.Int32
	var scopeCtx context.Context

	err := RunWait(context.Background(), func(ctx context.Context, n *Nursery) error {
		scopeCtx = ctx
		for range taskCount {
			if goErr := n.Go(func(childCtx context.Context) error {
				select {
				case <-childCtx.Done():
					return childCtx.Err()
				case <-time.After(2 * time.Millisecond):
					completed.Add(1)
					return nil
				}
			}); goErr != nil {
				return goErr
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunWait failed: %v", err)
	}
	if got := completed.Load(); got != taskCount {
		t.Fatalf("completed = %d, want %d", got, taskCount)
	}
	if scopeCtx.Err() == nil {
		t.Fatal("scopeCtx must be cancelled after RunWait returns")
	}
}

func TestNurseryFirstErrorCancelsSiblingsAndWaits(t *testing.T) {
	defer goleak.VerifyNone(t)
	sentinel := errors.New("boom")
	started := make(chan struct{})
	var siblingExited atomic.Bool

	err := RunWait(context.Background(), func(_ context.Context, n *Nursery) error {
		if goErr := n.Go(func(childCtx context.Context) error {
			close(started)
			<-childCtx.Done()
			siblingExited.Store(true)
			return nil
		}); goErr != nil {
			return goErr
		}
		if goErr := n.Go(func(context.Context) error {
			<-started
			return sentinel
		}); goErr != nil {
			return goErr
		}
		return nil
	})

	if !errors.Is(err, sentinel) {
		t.Fatalf("RunWait error = %v, want sentinel", err)
	}
	if !siblingExited.Load() {
		t.Fatal("RunWait returned before sibling exited")
	}
}

func TestNurseryChildPanicRecoveredAndCancels(t *testing.T) {
	defer goleak.VerifyNone(t)
	started := make(chan struct{})
	var siblingCancelled atomic.Bool

	err := RunWait(context.Background(), func(_ context.Context, n *Nursery) error {
		if goErr := n.Go(func(childCtx context.Context) error {
			close(started)
			<-childCtx.Done()
			siblingCancelled.Store(true)
			return nil
		}); goErr != nil {
			return goErr
		}
		if goErr := n.Go(func(context.Context) error {
			<-started
			panic("child kaboom")
		}); goErr != nil {
			return goErr
		}
		return nil
	})

	if !errors.Is(err, ErrTaskPanicked) {
		t.Fatalf("err = %v, want ErrTaskPanicked", err)
	}
	pErr, ok := errors.AsType[*PanicError](err)
	if !ok {
		t.Fatalf("err = %v, want *PanicError", err)
	}
	if pErr.Value() != "child kaboom" {
		t.Fatalf("PanicError.Value() = %v, want child kaboom", pErr.Value())
	}
	if len(pErr.Stack()) == 0 || !strings.Contains(pErr.Error(), "child kaboom") {
		t.Fatalf("unexpected PanicError formatting: %q", pErr.Error())
	}
	if !siblingCancelled.Load() {
		t.Fatal("sibling must be cancelled and waited on after child panic")
	}
}

func TestNurseryScopePanicRecoveredAndWaitsChildren(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(context.Context, func(context.Context, *Nursery) error) error
	}{
		{name: "RunWait", run: RunWait},
		{name: "RunScoped", run: RunScoped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer goleak.VerifyNone(t)
			started := make(chan struct{})
			var childDone atomic.Bool

			err := tc.run(context.Background(), func(_ context.Context, n *Nursery) error {
				if goErr := n.Go(func(childCtx context.Context) error {
					close(started)
					<-childCtx.Done()
					childDone.Store(true)
					return nil
				}); goErr != nil {
					return goErr
				}
				<-started
				panic("scope kaboom")
			})

			if !errors.Is(err, ErrTaskPanicked) {
				t.Fatalf("err = %v, want ErrTaskPanicked", err)
			}
			if !childDone.Load() {
				t.Fatalf("child goroutine did not finish before %s returned from scope panic", tc.name)
			}
		})
	}
}

func TestNurseryRunScopedCancelsBackgroundDaemonOnNormalReturn(t *testing.T) {
	defer goleak.VerifyNone(t)
	daemonStarted := make(chan struct{})
	var daemonExited atomic.Bool
	var scopeCtx context.Context

	err := RunScoped(context.Background(), func(ctx context.Context, n *Nursery) error {
		scopeCtx = ctx
		if goErr := n.Go(func(childCtx context.Context) error {
			close(daemonStarted)
			<-childCtx.Done()
			daemonExited.Store(true)
			return childCtx.Err()
		}); goErr != nil {
			return goErr
		}
		<-daemonStarted
		return nil
	})

	if err != nil {
		t.Fatalf("RunScoped normal return error = %v, want nil", err)
	}
	if !daemonExited.Load() {
		t.Fatal("background daemon did not exit before RunScoped returned")
	}
	if scopeCtx.Err() == nil {
		t.Fatal("scopeCtx must be cancelled after RunScoped returns")
	}
}

func TestNurseryRunScopedIgnoresContextCauseSentinel(t *testing.T) {
	started := make(chan struct{}, 2)

	err := RunScoped(context.Background(), func(_ context.Context, n *Nursery) error {
		if goErr := n.Go(func(childCtx context.Context) error {
			started <- struct{}{}
			<-childCtx.Done()
			return context.Cause(childCtx)
		}); goErr != nil {
			return goErr
		}
		if goErr := n.Go(func(childCtx context.Context) error {
			started <- struct{}{}
			<-childCtx.Done()
			return errors.Join(childCtx.Err(), context.Cause(childCtx))
		}); goErr != nil {
			return goErr
		}
		<-started
		<-started
		return nil
	})

	if err != nil {
		t.Fatalf("RunScoped error = %v, want nil (must filter bare context.Canceled on normal scope completion)", err)
	}
}

func TestNurseryRunScopedPreservesSingleWrappedCleanupError(t *testing.T) {
	cases := []struct {
		name      string
		makeError func(childCtx context.Context) error
		wantSub   string
	}{
		{
			name: "fmt_errorf_wraps_canceled",
			makeError: func(childCtx context.Context) error {
				return fmt.Errorf("flush wal: %w", childCtx.Err())
			},
			wantSub: "flush wal",
		},
		{
			name: "fmt_errorf_wraps_cause",
			makeError: func(childCtx context.Context) error {
				return fmt.Errorf("flush cause: %w", context.Cause(childCtx))
			},
			wantSub: "flush cause",
		},
		{
			name: "custom_single_unwrapper_error",
			makeError: func(childCtx context.Context) error {
				return &wrappedCleanupError{op: "close-audit", err: childCtx.Err()}
			},
			wantSub: "close-audit",
		},
		{
			name: "single_wrapper_around_joined_cancels",
			makeError: func(childCtx context.Context) error {
				return fmt.Errorf("teardown: %w", errors.Join(childCtx.Err(), context.Cause(childCtx)))
			},
			wantSub: "teardown",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{})
			err := RunScoped(context.Background(), func(_ context.Context, n *Nursery) error {
				if goErr := n.Go(func(childCtx context.Context) error {
					close(started)
					<-childCtx.Done()
					return tc.makeError(childCtx)
				}); goErr != nil {
					return goErr
				}
				<-started
				return nil
			})
			if err == nil {
				t.Fatalf("RunScoped swallowed single-wrapped cleanup error (%s)", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("RunScoped error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestNurseryRunScopedPreservesJoinedCleanupError(t *testing.T) {
	cleanupSentinel := errors.New("audit flush failed")

	t.Run("join_with_real_error", func(t *testing.T) {
		err := runScopedWithDaemonError(t, func(childCtx context.Context) error {
			return errors.Join(childCtx.Err(), cleanupSentinel)
		})
		if !errors.Is(err, cleanupSentinel) {
			t.Fatalf("RunScoped error = %v, want cleanupSentinel", err)
		}
	})

	t.Run("join_with_single_wrapped_cancel", func(t *testing.T) {
		err := runScopedWithDaemonError(t, func(childCtx context.Context) error {
			return errors.Join(childCtx.Err(), fmt.Errorf("drain socket: %w", childCtx.Err()))
		})
		if err == nil || !strings.Contains(err.Error(), "drain socket") {
			t.Fatalf("RunScoped error = %v, want preserved wrapped error inside Join", err)
		}
	})

	t.Run("empty_multi_unwrapper_not_swallowed", func(t *testing.T) {
		err := runScopedWithDaemonError(t, func(context.Context) error {
			return emptyMultiError{}
		})
		if err == nil || !strings.Contains(err.Error(), "empty multi error") {
			t.Fatalf("RunScoped error = %v, want emptyMultiError preserved", err)
		}
	})
}

func runScopedWithDaemonError(t *testing.T, makeErr func(childCtx context.Context) error) error {
	t.Helper()
	started := make(chan struct{})
	return RunScoped(context.Background(), func(_ context.Context, n *Nursery) error {
		if goErr := n.Go(func(childCtx context.Context) error {
			close(started)
			<-childCtx.Done()
			return makeErr(childCtx)
		}); goErr != nil {
			return goErr
		}
		<-started
		return nil
	})
}

func TestNurseryRunScopedPreservesParentCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	parentCtx, cancelParent := context.WithCancel(context.Background())
	daemonStarted := make(chan struct{})
	parentCancelled := make(chan struct{})

	err := RunScoped(parentCtx, func(_ context.Context, n *Nursery) error {
		if goErr := n.Go(func(childCtx context.Context) error {
			close(daemonStarted)
			<-childCtx.Done()
			return childCtx.Err()
		}); goErr != nil {
			return goErr
		}
		<-daemonStarted
		cancelParent()
		close(parentCancelled)
		return nil
	})
	<-parentCancelled

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunScoped error = %v, want context.Canceled when parent cancelled", err)
	}
}

func TestNurseryRunScopedReturnsFnErrorAndCancelsDaemon(t *testing.T) {
	defer goleak.VerifyNone(t)
	fnSentinel := errors.New("main scope failed")
	daemonStarted := make(chan struct{})
	var daemonExited atomic.Bool

	err := RunScoped(context.Background(), func(_ context.Context, n *Nursery) error {
		if goErr := n.Go(func(childCtx context.Context) error {
			close(daemonStarted)
			<-childCtx.Done()
			daemonExited.Store(true)
			return nil
		}); goErr != nil {
			return goErr
		}
		<-daemonStarted
		return fnSentinel
	})

	if !errors.Is(err, fnSentinel) {
		t.Fatalf("RunScoped error = %v, want fnSentinel", err)
	}
	if !daemonExited.Load() {
		t.Fatal("daemon did not exit before RunScoped returned error")
	}
}

func TestNurseryGoRejectedAfterWaitOrClose(t *testing.T) {
	n1, err := NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery failed: %v", err)
	}
	if err := n1.Go(func(context.Context) error { return ErrNilTask }); err != nil {
		t.Fatalf("Go failed: %v", err)
	}
	if waitErr := n1.Wait(); !errors.Is(waitErr, ErrNilTask) {
		t.Fatalf("Wait error = %v, want ErrNilTask", waitErr)
	}
	if goErr := n1.Go(func(context.Context) error { return nil }); !errors.Is(goErr, ErrNurseryClosed) {
		t.Fatalf("Go after Wait error = %v, want ErrNurseryClosed", goErr)
	}

	n2, err := NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery failed: %v", err)
	}
	if closeErr := n2.Close(); closeErr != nil {
		t.Fatalf("Close error = %v", closeErr)
	}
	if goErr := n2.Go(func(context.Context) error { return nil }); !errors.Is(goErr, ErrNurseryClosed) {
		t.Fatalf("Go after Close error = %v, want ErrNurseryClosed", goErr)
	}
	if goErr := n2.Go(nil); !errors.Is(goErr, ErrNilTask) {
		t.Fatalf("Go(nil) error = %v, want ErrNilTask", goErr)
	}
}

func TestNurseryConcurrentGoAndWaitStress(t *testing.T) {
	defer goleak.VerifyNone(t)
	n, err := NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery failed: %v", err)
	}

	var ran atomic.Int32
	var rejected atomic.Int32
	const spawners = 8
	const perSpawner = 25

	start := make(chan struct{})
	done := make(chan struct{}, spawners)
	for range spawners {
		go spawnIntoNursery(n, start, done, perSpawner, &ran, &rejected)
	}
	close(start)

	time.Sleep(time.Millisecond)
	if waitErr := n.Wait(); waitErr != nil {
		t.Fatalf("Wait failed: %v", waitErr)
	}
	for range spawners {
		<-done
	}
	if ran.Load()+rejected.Load() != spawners*perSpawner {
		t.Fatalf("ran=%d rejected=%d total=%d", ran.Load(), rejected.Load(), spawners*perSpawner)
	}
}

func spawnIntoNursery(
	n *Nursery,
	start <-chan struct{},
	done chan<- struct{},
	count int,
	ran *atomic.Int32,
	rejected *atomic.Int32,
) {
	<-start
	for range count {
		if err := n.Go(func(context.Context) error {
			ran.Add(1)
			return nil
		}); err != nil {
			rejected.Add(1)
		}
	}
	done <- struct{}{}
}

func TestPanicErrorNilSafe(t *testing.T) {
	var nilPErr *PanicError
	if nilPErr.Error() != ErrTaskPanicked.Error() {
		t.Fatalf("nil PanicError.Error = %q", nilPErr.Error())
	}
	if nilPErr.Value() != nil || nilPErr.Stack() != nil {
		t.Fatal("nil PanicError Value/Stack must be nil")
	}
	if noStack := newPanicError(42, nil); !errors.Is(noStack, ErrTaskPanicked) || !strings.Contains(noStack.Error(), "42") {
		t.Fatalf("noStack = %v", noStack)
	}
}

type reentrantCheckCtx struct {
	context.Context
	onErr func()
}

func (c *reentrantCheckCtx) Err() error {
	if c.onErr != nil {
		c.onErr()
	}
	return c.Context.Err()
}

func TestNurseryRunScopedNeverLeaksPrivateSentinelOnConcurrentParentCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	for range 64 {
		parentCtx, cancelParent := context.WithCancel(context.Background())
		started := make(chan struct{})
		cancelDone := make(chan struct{})
		err := RunScoped(parentCtx, func(_ context.Context, n *Nursery) error {
			if goErr := n.Go(func(childCtx context.Context) error {
				close(started)
				<-childCtx.Done()
				return context.Cause(childCtx)
			}); goErr != nil {
				return goErr
			}
			<-started
			go func() {
				defer close(cancelDone)
				cancelParent()
			}()
			return nil
		})
		<-cancelDone
		cancelParent()
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("RunScoped leaked non-context.Canceled error = %v", err)
		}
		if err != nil && strings.Contains(err.Error(), "scope completed") {
			t.Fatalf("RunScoped leaked private sentinel string: %v", err)
		}
	}
}

func TestNurseryRunScopedWrappedCauseIsStandardContextCanceled(t *testing.T) {
	err := runScopedWithDaemonError(t, func(childCtx context.Context) error {
		return fmt.Errorf("flush cause: %w", context.Cause(childCtx))
	})
	if err == nil {
		t.Fatal("expected preserved wrapped cause error, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("wrapped cause error = %v, want errors.Is(context.Canceled)", err)
	}
	if strings.Contains(err.Error(), "scope completed") {
		t.Fatalf("wrapped cause error leaked private sentinel: %v", err)
	}
}

func TestNurseryRunScopedAbsorbingStatePreventsSiblingCancelPollution(t *testing.T) {
	errFlush := errors.New("flush failed")
	s1 := make(chan struct{})
	s2 := make(chan struct{})
	c1Done := make(chan struct{})

	err := RunScoped(context.Background(), func(_ context.Context, n *Nursery) error {
		if goErr := n.Go(func(childCtx context.Context) error {
			close(s1)
			<-childCtx.Done()
			n.Cancel(nil)
			defer close(c1Done)
			return errFlush
		}); goErr != nil {
			return goErr
		}
		if goErr := n.Go(func(childCtx context.Context) error {
			close(s2)
			<-childCtx.Done()
			<-c1Done
			return childCtx.Err()
		}); goErr != nil {
			return goErr
		}
		<-s1
		<-s2
		return nil
	})

	if !errors.Is(err, errFlush) {
		t.Fatalf("RunScoped error = %v, want errFlush", err)
	}
	if errors.Is(err, context.Canceled) {
		t.Fatalf("RunScoped error = %v, must not be polluted by sibling context.Canceled", err)
	}
}

func TestNurseryCloseCompletedDoesNotHoldMutexAcrossParentErr(t *testing.T) {
	var target *Nursery
	var called atomic.Bool
	rCtx := &reentrantCheckCtx{
		Context: context.Background(),
		onErr: func() {
			if target != nil && called.CompareAndSwap(false, true) {
				target.Cancel(nil)
				_ = target.Go(func(context.Context) error { return nil })
			}
		},
	}

	err := RunScoped(rCtx, func(_ context.Context, n *Nursery) error {
		target = n
		return nil
	})
	if err != nil {
		t.Fatalf("RunScoped with reentrant parentCtx.Err failed: %v", err)
	}
	if !called.Load() {
		t.Fatal("reentrant parentCtx.Err hook was not invoked")
	}
}

func TestNurseryExplicitCloseInRunScopedPreservesChildCancelAndPreCancelNotSwallowed(t *testing.T) {
	started := make(chan struct{})
	err := RunScoped(context.Background(), func(_ context.Context, n *Nursery) error {
		if goErr := n.Go(func(childCtx context.Context) error {
			close(started)
			<-childCtx.Done()
			return childCtx.Err()
		}); goErr != nil {
			return goErr
		}
		<-started
		_ = n.Close()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("explicit Close inside RunScoped error = %v, want context.Canceled", err)
	}

	n, newErr := NewNursery(context.Background())
	if newErr != nil {
		t.Fatalf("NewNursery failed: %v", newErr)
	}
	defer func() { _ = n.Close() }()
	n.mu.Lock()
	n.state = nurseryScopedCompleting
	n.mu.Unlock()
	if got := n.filterExpectedScopeCancel(context.Canceled); !errors.Is(got, context.Canceled) {
		t.Fatalf("filterExpectedScopeCancel before n.ctx cancel = %v, want context.Canceled", got)
	}
}

type customIsCanceledError struct {
	msg string
}

func (e customIsCanceledError) Error() string      { return e.msg }
func (customIsCanceledError) Is(target error) bool { return target == context.Canceled }

func TestNurseryGoexitCleansUpChildren(t *testing.T) {
	runCase := func(t *testing.T, useScoped bool) {
		t.Helper()
		defer goleak.VerifyNone(t)
		started := make(chan struct{})
		childExited := make(chan struct{})
		callerDone := make(chan struct{})
		go func() {
			defer close(callerDone)
			body := func(_ context.Context, n *Nursery) error {
				if err := n.Go(func(childCtx context.Context) error {
					close(started)
					<-childCtx.Done()
					close(childExited)
					return childCtx.Err()
				}); err != nil {
					return err
				}
				<-started
				runtime.Goexit()
				return nil
			}
			if useScoped {
				_ = RunScoped(context.Background(), body)
			} else {
				_ = RunWait(context.Background(), body)
			}
		}()
		<-callerDone
		select {
		case <-childExited:
		default:
			t.Fatal("child goroutine leaked after caller exited via runtime.Goexit()")
		}
	}
	t.Run("RunWait", func(t *testing.T) { runCase(t, false) })
	t.Run("RunScoped", func(t *testing.T) { runCase(t, true) })
}

func TestNurseryRunScopedPreservesMultiWrapAndCustomIsCancel(t *testing.T) {
	cases := []struct {
		name      string
		makeError func(childCtx context.Context) error
		wantSub   string
	}{
		{
			name: "fmt_errorf_multi_percent_w",
			makeError: func(childCtx context.Context) error {
				return fmt.Errorf("flush failed: %w and %w", childCtx.Err(), context.Cause(childCtx))
			},
			wantSub: "flush failed",
		},
		{
			name: "custom_is_canceled_error",
			makeError: func(context.Context) error {
				return customIsCanceledError{msg: "custom rollback canceled"}
			},
			wantSub: "custom rollback canceled",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{})
			err := RunScoped(context.Background(), func(_ context.Context, n *Nursery) error {
				if goErr := n.Go(func(childCtx context.Context) error {
					close(started)
					<-childCtx.Done()
					return tc.makeError(childCtx)
				}); goErr != nil {
					return goErr
				}
				<-started
				return nil
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("RunScoped error = %v, want substring %q", err, tc.wantSub)
			}
		})
	}
}

func TestNurseryRunScopedRacingCancelCauseNotSwallowed(t *testing.T) {
	customCause := errors.New("racing cancel cause")
	wrappedCancelCause := fmt.Errorf("shutdown reason: %w", context.Canceled)

	cases := []struct {
		name      string
		cause     error
		childErr  func(ctx context.Context) error
		wantCause error
		wantErr   error
	}{
		{
			name:      "bare_canceled_not_swallowed_on_custom_cause",
			cause:     customCause,
			childErr:  func(ctx context.Context) error { return ctx.Err() },
			wantCause: customCause,
			wantErr:   context.Canceled,
		},
		{
			name:      "custom_cause_returned_verbatim",
			cause:     customCause,
			childErr:  context.Cause,
			wantCause: customCause,
			wantErr:   customCause,
		},
		{
			name:      "bare_canceled_not_swallowed_on_wrapped_cancel_cause",
			cause:     wrappedCancelCause,
			childErr:  func(ctx context.Context) error { return ctx.Err() },
			wantCause: wrappedCancelCause,
			wantErr:   context.Canceled,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer goleak.VerifyNone(t)
			got, gotCause := runScopedUnlockWindowCancelRace(t, tc.cause, tc.childErr)
			if !errors.Is(gotCause, tc.wantCause) {
				t.Fatalf("context.Cause(n.Context()) = %v, want %v", gotCause, tc.wantCause)
			}
			if !errors.Is(got, tc.wantErr) {
				t.Fatalf("joinedErrors = %v, want %v", got, tc.wantErr)
			}
		})
	}

	t.Run("normal_nil_cancel_still_filters_bare_canceled", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		got, gotCause := runScopedUnlockWindowCancelRace(t, nil, func(ctx context.Context) error {
			return ctx.Err()
		})
		if !errors.Is(gotCause, context.Canceled) {
			t.Fatalf("context.Cause(n.Context()) = %v, want context.Canceled", gotCause)
		}
		if got != nil {
			t.Fatalf("joinedErrors = %v, want nil", got)
		}
	})
}

func runScopedUnlockWindowCancelRace(t *testing.T, racingCause error, childErr func(context.Context) error) (error, error) {
	t.Helper()
	n, err := NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery failed: %v", err)
	}
	started := make(chan struct{})
	if goErr := n.Go(func(childCtx context.Context) error {
		close(started)
		<-childCtx.Done()
		return childErr(childCtx)
	}); goErr != nil {
		t.Fatalf("Go failed: %v", goErr)
	}
	<-started

	n.mu.Lock()
	n.closed = true
	n.state = nurseryScopedCompleting
	n.mu.Unlock()

	if racingCause != nil {
		n.Cancel(racingCause)
		if !n.isScopedCompleting() {
			t.Fatal("Cancel must not overwrite nurseryScopedCompleting")
		}
		if filtered := n.filterExpectedScopeCancel(context.Canceled); !errors.Is(filtered, context.Canceled) {
			t.Fatalf("filterExpectedScopeCancel(context.Canceled) = %v, want context.Canceled", filtered)
		}
	}

	n.cancel(nil)
	n.wg.Wait()
	return n.joinedErrors(), context.Cause(n.Context())
}

func TestNurseryCancelAndPanicStressNoLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	for i := range 32 {
		runConcStressRound(t, i)
	}
}

func runConcStressRound(t *testing.T, round int) {
	t.Helper()
	parentCtx, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()

	switch round % 3 {
	case 0:
		err := RunScoped(parentCtx, func(_ context.Context, n *Nursery) error {
			return spawnCancelPanicChildren(n, false)
		})
		if !errors.Is(err, ErrTaskPanicked) {
			t.Fatalf("round %d RunScoped panic error = %v, want ErrTaskPanicked", round, err)
		}
	case 1:
		err := RunWait(parentCtx, func(_ context.Context, n *Nursery) error {
			return spawnCancelPanicChildren(n, true)
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("round %d RunWait cancel error = %v, want context.Canceled", round, err)
		}
	default:
		err := RunScoped(parentCtx, func(_ context.Context, n *Nursery) error {
			if gErr := n.Go(func(childCtx context.Context) error {
				<-childCtx.Done()
				return childCtx.Err()
			}); gErr != nil {
				return gErr
			}
			return nil
		})
		if err != nil {
			t.Fatalf("round %d RunScoped clean exit error = %v, want nil", round, err)
		}
	}
}

func spawnCancelPanicChildren(n *Nursery, cancelInsteadOfPanic bool) error {
	ready := make(chan struct{})
	if err := n.Go(func(childCtx context.Context) error {
		close(ready)
		<-childCtx.Done()
		return childCtx.Err()
	}); err != nil {
		return err
	}
	return n.Go(func(context.Context) error {
		<-ready
		if cancelInsteadOfPanic {
			n.Cancel(context.Canceled)
			return nil
		}
		panic("stress panic")
	})
}
