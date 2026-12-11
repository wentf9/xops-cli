package sys

import (
	"context"
	"time"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

//xops:opaque
//xops:failclosed
type SystemClock struct {
	valid bool
}

func NewSystemClock() *SystemClock { return &SystemClock{valid: true} }

func (c *SystemClock) Now() time.Time {
	if c == nil || !c.valid {
		return time.Time{}
	}
	return time.Now()
}

func (c *SystemClock) Since(t time.Time) time.Duration {
	if c == nil || !c.valid {
		return 0
	}
	return time.Since(t)
}

func (c *SystemClock) NewTimer(d time.Duration) ports.Timer {
	if c == nil || !c.valid {
		return &systemTimer{}
	}
	return &systemTimer{timer: time.NewTimer(max(d, 0))}
}

func (c *SystemClock) Sleep(ctx context.Context, d time.Duration) error {
	if c == nil || !c.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "SystemClock"))
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-tm.C:
		return nil
	}
}

type systemTimer struct {
	timer *time.Timer
}

func (t *systemTimer) C() <-chan time.Time {
	if t == nil || t.timer == nil {
		return nil
	}
	return t.timer.C
}

func (t *systemTimer) Stop() bool {
	if t == nil || t.timer == nil {
		return false
	}
	return t.timer.Stop()
}

func (t *systemTimer) Reset(d time.Duration) bool {
	if t == nil || t.timer == nil {
		return false
	}
	return t.timer.Reset(max(d, 0))
}
