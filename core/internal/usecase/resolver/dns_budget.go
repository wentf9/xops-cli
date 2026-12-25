package resolver

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	DefaultDNSResolveBudget = 5 * time.Second
	MaxCNAMEHops            = 8
)

type DNSBudget struct {
	mu       sync.Mutex
	clock    ports.Clock
	total    time.Duration
	started  bool
	start    time.Time
	deadline time.Time
	closed   bool
	nextID   uint64
	active   map[uint64]context.CancelFunc
}

func NewDNSBudget(clk ports.Clock, budget time.Duration) *DNSBudget {
	if budget <= 0 {
		budget = DefaultDNSResolveBudget
	}
	return &DNSBudget{clock: clk, total: budget}
}

func (b *DNSBudget) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.closed = true
	cancels := make([]context.CancelFunc, 0, len(b.active))
	for _, cancel := range b.active {
		cancels = append(cancels, cancel)
	}
	clear(b.active)
	b.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (b *DNSBudget) LookupIP(ctx context.Context, adapter DNSAdapter, host string, family option.AddressFamily) (z ports.DNSIPResult, err error) {
	err = b.run(ctx, func(callCtx context.Context) error {
		var lErr error
		z, lErr = adapter.LookupIP(callCtx, host, family)
		return lErr
	})
	return z, err
}

func (b *DNSBudget) LookupCNAME(ctx context.Context, adapter DNSAdapter, host string) (z ports.DNSCNAMEResult, err error) {
	err = b.run(ctx, func(callCtx context.Context) error {
		var lErr error
		z, lErr = adapter.LookupCNAME(callCtx, host)
		return lErr
	})
	return z, err
}

func (b *DNSBudget) ProbeAddress(ctx context.Context, fn func(callCtx context.Context)) {
	if fn == nil {
		return
	}
	_ = b.run(ctx, func(callCtx context.Context) error {
		fn(callCtx)
		return nil
	})
}

func (b *DNSBudget) run(ctx context.Context, fn func(context.Context) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if b == nil || fn == nil {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	rem, err := b.remainingBudget()
	if err != nil {
		return err
	}
	if b.clock == nil {
		return b.runWithWallClock(ctx, rem, fn)
	}
	return b.runWithClock(ctx, rem, fn)
}

func (b *DNSBudget) effectiveTotalLocked() time.Duration {
	if b.total <= 0 {
		return DefaultDNSResolveBudget
	}
	return b.total
}

func (b *DNSBudget) remainingBudget() (time.Duration, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, context.Canceled
	}
	total := b.effectiveTotalLocked()
	if b.clock == nil {
		if !b.started {
			b.deadline = time.Now().Add(total)
			b.started = true
		}
		rem := time.Until(b.deadline)
		if rem <= 0 {
			return 0, context.DeadlineExceeded
		}
		if rem > total {
			rem = total
		}
		return rem, nil
	}
	if !b.started {
		b.start = b.clock.Now()
		b.started = true
	}
	elapsed := b.clock.Since(b.start)
	if elapsed < 0 {
		elapsed = 0
	}
	rem := total - elapsed
	if rem <= 0 {
		return 0, context.DeadlineExceeded
	}
	return rem, nil
}

func (b *DNSBudget) registerCancel(cancel context.CancelFunc) (uint64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, false
	}
	b.nextID++
	id := b.nextID
	if b.active == nil {
		b.active = make(map[uint64]context.CancelFunc, 2)
	}
	b.active[id] = cancel
	return id, true
}

func (b *DNSBudget) unregisterCancel(id uint64) {
	b.mu.Lock()
	delete(b.active, id)
	b.mu.Unlock()
}

func (b *DNSBudget) runWithWallClock(ctx context.Context, rem time.Duration, fn func(context.Context) error) error {
	callCtx, cancel := context.WithTimeout(ctx, rem)
	defer cancel()
	id, ok := b.registerCancel(cancel)
	if !ok {
		return context.Canceled
	}
	defer b.unregisterCancel(id)
	return fn(callCtx)
}

func (b *DNSBudget) runWithClock(ctx context.Context, rem time.Duration, fn func(context.Context) error) error {
	callCtx, cancelCall := context.WithCancelCause(ctx)
	defer cancelCall(nil)
	id, ok := b.registerCancel(func() { cancelCall(context.Canceled) })
	if !ok {
		return context.Canceled
	}
	defer b.unregisterCancel(id)

	var finished, timedOut atomic.Bool
	done := make(chan struct{})
	var closeOnce sync.Once
	markDone := func() { closeOnce.Do(func() { close(done) }) }

	var callErr error
	runErr := conc.RunScoped(ctx, func(_ context.Context, n *conc.Nursery) error {
		tm := b.clock.NewTimer(rem)
		if gErr := n.Go(func(tCtx context.Context) error {
			return watchDNSTimer(tCtx, tm, done, &finished, &timedOut, cancelCall)
		}); gErr != nil {
			tm.Stop()
			return gErr
		}
		defer markDone()
		callErr = fn(callCtx)
		finished.Store(true)
		return nil
	})
	return classifyDNSBudgetErr(callErr, runErr, ctx.Err(), timedOut.Load())
}

func isContextErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func classifyDNSBudgetErr(callErr, runErr, parentErr error, timedOut bool) error {
	if callErr != nil && !isContextErr(callErr) {
		return callErr
	}
	if parentErr != nil {
		return parentErr
	}
	if callErr != nil && timedOut {
		return context.DeadlineExceeded
	}
	if callErr != nil {
		return callErr
	}
	return runErr
}

func watchDNSTimer(
	tCtx context.Context,
	tm ports.Timer,
	done <-chan struct{},
	finished, timedOut *atomic.Bool,
	cancelCall context.CancelCauseFunc,
) error {
	defer tm.Stop()
	select {
	case <-tm.C():
		if !finished.Load() {
			timedOut.Store(true)
			cancelCall(context.DeadlineExceeded)
		}
	case <-done:
	case <-tCtx.Done():
	}
	return nil
}
