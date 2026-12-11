// Package sim 提供全部出站端口的确定性内存仿真与故障注入引擎。
package sim

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	ErrSimNotInitialized = simports.ErrSimNotInitialized
	ErrFaultInjected     = errors.New("sim: 命中确定性故障注入规则")
	ErrSimulatedENOSPC   = simports.ErrSimulatedENOSPC
	ErrSimulatedCrash    = errors.New("sim: 模拟进程 SIGKILL 突发崩溃")
)

func DefaultBaseTime() time.Time { return time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC) }
func checkCtx(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	return ctx.Err()
}

type FaultInjector = memtree.FaultInjector

func NewFaultInjector(rng *SeededRand) *FaultInjector {
	var chance func(int, int) bool
	if rng != nil {
		chance = rng.Chance
	}
	return memtree.NewFaultInjector(chance)
}

type simBase struct {
	mu          sync.Mutex
	initialized bool
	faults      *FaultInjector
}

func newSimBase(rng *SeededRand) simBase {
	return simBase{initialized: true, faults: NewFaultInjector(rng)}
}
func (b *simBase) ok() bool { return b != nil && b.initialized }
func (b *simBase) Faults() *FaultInjector {
	if b.ok() {
		return b.faults
	}
	return nil
}
func (b *simBase) withLock(fn func()) {
	if b.ok() {
		b.mu.Lock()
		fn()
		b.mu.Unlock()
	}
}
func withLockRet[T any](b *simBase, fallback T, fn func() T) T {
	if !b.ok() {
		return fallback
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return fn()
}
func (b *simBase) check(ctx context.Context, op string, valid ...bool) error {
	return b.checkFn(ctx, true, op, valid...)
}
func (b *simBase) checkFn(ctx context.Context, hasFn bool, op string, valid ...bool) error {
	if !b.ok() {
		return ErrSimNotInitialized
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if !hasFn {
		return ports.ErrNilCallback
	}
	if slices.Contains(valid, false) {
		return ports.ErrInvalidArgument
	}
	if op != "" {
		return b.faults.Check(op)
	}
	return nil
}

type SimClock = simports.Clock

func NewSimClock(start time.Time) *SimClock {
	if start.IsZero() {
		start = DefaultBaseTime()
	}
	return simports.NewClock(start)
}

type SynctestClock = simports.SynctestClock

func NewSynctestClock() *SynctestClock {
	return simports.NewSynctestClock()
}
