package chanconn

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
type PausableDeadline struct {
	hasTimeout bool
	clock      ports.Clock
	cancel     context.CancelCauseFunc
	stateCh    chan struct{}

	mu        sync.Mutex
	remaining time.Duration
	startedAt time.Time
	paused    int
}

func NewPausableDeadline(parent context.Context, timeout time.Duration, clk ports.Clock) (*PausableDeadline, context.Context, func()) {
	hsCtx, cancel := context.WithCancelCause(parent)
	pd := &PausableDeadline{
		hasTimeout: timeout > 0,
		clock:      clk,
		cancel:     cancel,
		stateCh:    make(chan struct{}, 1),
		remaining:  timeout,
	}
	if pd.hasTimeout {
		pd.startedAt = pd.now()
	}
	release := func() { cancel(nil) }
	return pd, hsCtx, release
}

func (d *PausableDeadline) HasTimeout() bool {
	return d != nil && d.hasTimeout
}

func (d *PausableDeadline) Remaining() (time.Duration, bool) {
	if d == nil || !d.hasTimeout {
		return 0, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.paused > 0 {
		return d.remaining, true
	}
	return d.currentRemainingLocked(), true
}

func (d *PausableDeadline) Pause() func() {
	if d == nil || !d.hasTimeout {
		return func() {}
	}
	d.mu.Lock()
	if d.paused == 0 {
		d.remaining = d.currentRemainingLocked()
	}
	d.paused++
	d.mu.Unlock()
	d.notifyState()

	var once sync.Once
	return func() {
		once.Do(func() {
			d.mu.Lock()
			if d.paused > 0 {
				d.paused--
				if d.paused == 0 {
					d.startedAt = d.now()
				}
			}
			d.mu.Unlock()
			d.notifyState()
		})
	}
}

//xops:syncclosure
func (d *PausableDeadline) RunWithWatchdog(ctx context.Context, onAbort func(), op func() error) error {
	if d == nil || !d.hasTimeout {
		return RunWithAbortWatchdog(ctx, onAbort, op)
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	if op == nil {
		return ports.ErrNilCallback
	}
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	var completed atomic.Bool
	doneCh := make(chan struct{})
	var opErr error
	scopeErr := conc.RunScoped(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(wCtx context.Context) error {
			d.watchLoop(wCtx, doneCh, &completed, onAbort)
			return nil
		}); gErr != nil {
			return gErr
		}
		opErr = op()
		completed.Store(true)
		close(doneCh)
		return nil
	})
	if opErr != nil {
		return opErr
	}
	return scopeErr
}

func (d *PausableDeadline) watchLoop(wCtx context.Context, doneCh <-chan struct{}, completed *atomic.Bool, onAbort func()) {
	for {
		paused, rem := d.snapshotState()
		if paused {
			if d.waitWhilePaused(wCtx, doneCh, completed, onAbort) {
				return
			}
			continue
		}
		if rem <= 0 {
			d.expireAndAbort(completed, onAbort)
			return
		}
		if d.waitUnpausedTimer(wCtx, doneCh, rem, completed, onAbort) {
			return
		}
	}
}

func (d *PausableDeadline) waitWhilePaused(wCtx context.Context, doneCh <-chan struct{}, completed *atomic.Bool, onAbort func()) bool {
	select {
	case <-doneCh:
		return true
	case <-wCtx.Done():
		if !completed.Load() && onAbort != nil {
			onAbort()
		}
		return true
	case <-d.stateCh:
		return false
	}
}

func (d *PausableDeadline) waitUnpausedTimer(wCtx context.Context, doneCh <-chan struct{}, rem time.Duration, completed *atomic.Bool, onAbort func()) bool {
	var (
		timerC <-chan time.Time
		stop   func()
	)
	if d.clock != nil {
		tm := d.clock.NewTimer(rem)
		timerC = tm.C()
		stop = func() { _ = tm.Stop() }
	} else {
		tm := time.NewTimer(rem)
		timerC = tm.C
		stop = func() { _ = tm.Stop() }
	}
	defer stop()
	select {
	case <-doneCh:
		return true
	case <-wCtx.Done():
		if !completed.Load() && onAbort != nil {
			onAbort()
		}
		return true
	case <-d.stateCh:
		return false
	case <-timerC:
		if paused, left := d.snapshotState(); paused || left > 0 {
			return false
		}
		d.expireAndAbort(completed, onAbort)
		return true
	}
}

func (d *PausableDeadline) expireAndAbort(completed *atomic.Bool, onAbort func()) {
	if completed.Load() {
		return
	}
	if d.cancel != nil {
		d.cancel(context.DeadlineExceeded)
	}
	if !completed.Load() && onAbort != nil {
		onAbort()
	}
}

func (d *PausableDeadline) snapshotState() (paused bool, rem time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.paused > 0 {
		return true, d.remaining
	}
	return false, d.currentRemainingLocked()
}

func (d *PausableDeadline) currentRemainingLocked() time.Duration {
	elapsed := d.now().Sub(d.startedAt)
	if elapsed < 0 {
		elapsed = 0
	}
	rem := d.remaining - elapsed
	if rem < 0 {
		return 0
	}
	return rem
}

func (d *PausableDeadline) now() time.Time {
	if d.clock != nil {
		return d.clock.Now()
	}
	return time.Now()
}

func (d *PausableDeadline) notifyState() {
	select {
	case d.stateCh <- struct{}{}:
	default:
	}
}
