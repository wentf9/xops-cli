// Package simports 提供无环纯内存非明文出站端口仿真组件。
package simports

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

var ErrSimNotInitialized = errors.New("sim: 仿真适配器未初始化")

var ErrSimulatedENOSPC = errors.New("sim: 模拟磁盘空间不足 (ENOSPC)")

type simBase struct {
	mu          sync.Mutex
	initialized bool
	faults      *memtree.FaultInjector
}

func newSimBase() simBase {
	return simBase{initialized: true, faults: memtree.NewFaultInjector(nil)}
}

func (b *simBase) ok() bool { return b != nil && b.initialized }

func (b *simBase) Faults() *memtree.FaultInjector {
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
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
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
