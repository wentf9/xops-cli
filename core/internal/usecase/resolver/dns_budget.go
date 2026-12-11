package resolver

import (
	"context"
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
	clock      ports.Clock
	total      time.Duration
	started    bool
	start      time.Time
	wallCtx    context.Context
	wallCancel context.CancelFunc
}

func NewDNSBudget(clk ports.Clock, budget time.Duration) *DNSBudget {
	if budget <= 0 {
		budget = DefaultDNSResolveBudget
	}
	return &DNSBudget{clock: clk, total: budget}
}

func (b *DNSBudget) Close() {
	if b != nil && b.wallCancel != nil {
		b.wallCancel()
		b.wallCancel = nil
		b.wallCtx = nil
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
	_ = b.run(ctx, func(callCtx context.Context) error {
		fn(callCtx)
		return nil
	})
}

func (b *DNSBudget) run(ctx context.Context, fn func(context.Context) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.clock == nil {
		callCtx, err := b.ensureWallCtx(ctx)
		if err != nil {
			return err
		}
		return fn(callCtx)
	}
	if !b.started {
		b.start = b.clock.Now()
		b.started = true
	}
	rem := b.total - b.clock.Since(b.start)
	if rem <= 0 {
		return context.DeadlineExceeded
	}
	return b.runWithClock(ctx, rem, fn)
}

func (b *DNSBudget) ensureWallCtx(ctx context.Context) (context.Context, error) {
	if b.wallCtx == nil {
		b.wallCtx, b.wallCancel = context.WithTimeout(ctx, b.total)
	}
	if err := b.wallCtx.Err(); err != nil {
		return nil, err
	}
	return b.wallCtx, nil
}

func (b *DNSBudget) runWithClock(ctx context.Context, rem time.Duration, fn func(context.Context) error) error {
	callCtx, cancelCall := context.WithCancelCause(ctx)
	defer cancelCall(nil)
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
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if callErr != nil && timedOut.Load() {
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
