package simports

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type SynctestClock struct {
	simBase
	active atomic.Int64
}

func NewSynctestClock() *SynctestClock {
	return &SynctestClock{simBase: newSimBase()}
}

func (c *SynctestClock) ready() bool {
	return c != nil && c.ok()
}

func (c *SynctestClock) Now() time.Time {
	if !c.ready() {
		return time.Time{}
	}
	return time.Now()
}

func (c *SynctestClock) Since(t time.Time) time.Duration {
	if !c.ready() {
		return 0
	}
	return time.Since(t)
}

func (c *SynctestClock) PendingTimers() int {
	if !c.ready() {
		return 0
	}
	return int(c.active.Load())
}

func (c *SynctestClock) NewTimer(d time.Duration) ports.Timer {
	if !c.ready() {
		return &synctestTimer{}
	}
	tm := time.NewTimer(max(d, 0))
	c.active.Add(1)
	return &synctestTimer{clk: c, timer: tm, active: true}
}

func (c *SynctestClock) Sleep(ctx context.Context, d time.Duration) error {
	if !c.ready() {
		return ErrSimNotInitialized
	}
	if err := c.check(ctx, ""); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	tm := c.NewTimer(d)
	defer tm.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-tm.C():
		return nil
	}
}

type synctestTimer struct {
	clk    *SynctestClock
	timer  *time.Timer
	mu     sync.Mutex
	active bool
}

func (t *synctestTimer) C() <-chan time.Time {
	if t == nil || t.timer == nil {
		return nil
	}
	return t.timer.C
}

func (t *synctestTimer) Stop() bool {
	if t == nil || t.timer == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	stopped := t.timer.Stop()
	if t.active {
		t.active = false
		t.clk.active.Add(-1)
	}
	return stopped
}

func (t *synctestTimer) Reset(d time.Duration) bool {
	if t == nil || t.timer == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	was := t.timer.Reset(max(d, 0))
	if !t.active {
		t.active = true
		t.clk.active.Add(1)
	}
	return was
}
