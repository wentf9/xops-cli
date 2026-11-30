package simstate

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/ports"
)

// ClockCore 封装 100% 确定性并发安全虚拟时钟与定时器队列内核，供 core/internal/sim.SimClock 复用。
type ClockCore struct {
	mu      sync.Mutex
	now     time.Time
	nextSeq uint64
	timers  []*ClockTimer
	notify  chan struct{}
}

// NewClockCore 构造从 start 起步的确定性虚拟时钟内核。
func NewClockCore(start time.Time) *ClockCore {
	return &ClockCore{now: start.UTC().Round(0), notify: make(chan struct{})}
}

// Now / Since / PendingTimers / Advance / AdvanceToNext / NewTimer / Sleep / WaitPending 驱动虚拟时钟（nil 接收者安全失败关闭）。
func (c *ClockCore) Now() time.Time {
	if c == nil {
		return time.Time{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *ClockCore) Since(t time.Time) time.Duration {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now.Sub(t)
}
func (c *ClockCore) PendingTimers() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.timers)
}
func (c *ClockCore) Advance(d time.Duration) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.now = c.now.Add(max(d, 0))
	c.fireDueLocked()
	c.mu.Unlock()
}
func (c *ClockCore) AdvanceToNext() (delta time.Duration, ok bool) {
	if c == nil {
		return 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, tm := range c.timers {
		if tm.active && (!ok || tm.fireAt.Before(c.now.Add(delta))) {
			delta, ok = max(tm.fireAt.Sub(c.now), 0), true
		}
	}
	if ok {
		c.now = c.now.Add(delta)
		c.fireDueLocked()
	}
	return delta, ok
}
func (c *ClockCore) NewTimer(d time.Duration) ports.Timer {
	if c == nil {
		return &ClockTimer{}
	}
	tm := &ClockTimer{clk: c, ch: make(chan time.Time, 1)}
	c.mu.Lock()
	c.armTimerLocked(tm, d)
	c.mu.Unlock()
	return tm
}
func (c *ClockCore) Sleep(ctx context.Context, d time.Duration) error {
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
func (c *ClockCore) WaitPending(ctx context.Context, n int) error {
	for {
		c.mu.Lock()
		done, ch := len(c.timers) >= n, c.notify
		c.mu.Unlock()
		if done {
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
func (c *ClockCore) armTimerLocked(tm *ClockTimer, d time.Duration) {
	c.nextSeq++
	tm.seq, tm.fireAt = c.nextSeq, c.now.Add(d)
	if d <= 0 {
		tm.active = false
		c.removeTimerLocked(tm)
		tm.ch <- c.now
	} else if tm.active = true; !slices.Contains(c.timers, tm) {
		c.timers = append(c.timers, tm)
	}
	close(c.notify)
	c.notify = make(chan struct{})
}
func (c *ClockCore) fireDueLocked() {
	var due []*ClockTimer
	kept := c.timers[:0]
	for _, tm := range c.timers {
		if tm.active && !c.now.Before(tm.fireAt) {
			tm.active, due = false, append(due, tm)
		} else if tm.active {
			kept = append(kept, tm)
		}
	}
	clear(c.timers[len(kept):])
	c.timers = kept
	slices.SortFunc(due, func(a, b *ClockTimer) int {
		return cmp.Or(cmp.Compare(a.fireAt.UnixNano(), b.fireAt.UnixNano()), cmp.Compare(a.seq, b.seq))
	})
	for _, tm := range due {
		select {
		case tm.ch <- c.now:
		default:
		}
	}
}
func (c *ClockCore) removeTimerLocked(t *ClockTimer) {
	if i := slices.Index(c.timers, t); i >= 0 {
		c.timers = slices.Delete(c.timers, i, i+1)
	}
}

// ClockTimer 实现 ports.Timer，由 ClockCore 调度触发。
type ClockTimer struct {
	clk    *ClockCore
	seq    uint64
	ch     chan time.Time
	fireAt time.Time
	active bool
}

func (t *ClockTimer) C() <-chan time.Time        { return t.ch }
func (t *ClockTimer) Stop() bool                 { return t.mutate(false, 0) }
func (t *ClockTimer) Reset(d time.Duration) bool { return t.mutate(true, d) }
func (t *ClockTimer) mutate(reset bool, d time.Duration) bool {
	if t == nil || t.clk == nil {
		return false
	}
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	was := t.active
	if !reset {
		t.active = false
		t.clk.removeTimerLocked(t)
		return was
	}
	select {
	case <-t.ch:
	default:
	}
	t.clk.armTimerLocked(t, d)
	return was
}
