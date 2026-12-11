package simports

import (
	"context"
	"time"

	"github.com/wentf9/xops-cli/core/internal/sim/simstate"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type Clock struct {
	simBase
	core *simstate.ClockCore
}

func NewClock(start time.Time) *Clock {
	return &Clock{simBase: newSimBase(), core: simstate.NewClockCore(start)}
}
func (c *Clock) clockCore() *simstate.ClockCore {
	if c.ok() {
		return c.core
	}
	return nil
}

func (c *Clock) Now() time.Time                       { return c.clockCore().Now() }
func (c *Clock) Since(t time.Time) time.Duration      { return c.clockCore().Since(t) }
func (c *Clock) PendingTimers() int                   { return c.clockCore().PendingTimers() }
func (c *Clock) Advance(d time.Duration)              { c.clockCore().Advance(d) }
func (c *Clock) AdvanceToNext() (time.Duration, bool) { return c.clockCore().AdvanceToNext() }
func (c *Clock) NewTimer(d time.Duration) ports.Timer { return c.clockCore().NewTimer(d) }
func (c *Clock) Sleep(ctx context.Context, d time.Duration) error {
	if err := c.check(ctx, ""); err != nil {
		return err
	}
	return c.core.Sleep(ctx, d)
}
func (c *Clock) WaitPending(ctx context.Context, n int) error {
	if err := c.check(ctx, ""); err != nil {
		return err
	}
	return c.core.WaitPending(ctx, n)
}
