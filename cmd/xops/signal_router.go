package main

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

const (
	posixSignalExitBase = 128
	posixSIGINTNumber   = 2
	exitCodeSIGINT      = posixSignalExitBase + posixSIGINTNumber
)

//xops:opaque
type sigIntRouter struct {
	cancelRoot  context.CancelFunc
	interrupted atomic.Bool
	mu          sync.Mutex
	leaseGen    uint64
	activeCh    chan struct{}
}

func newSigIntRouter(cancelRoot context.CancelFunc) *sigIntRouter {
	return &sigIntRouter{cancelRoot: cancelRoot}
}

func (r *sigIntRouter) AcquireInterruptChannel() (ch <-chan struct{}, release func()) {
	if r == nil {
		return nil, func() {}
	}
	r.mu.Lock()
	r.leaseGen++
	gen := r.leaseGen
	ownedCh := make(chan struct{}, 1)
	r.activeCh = ownedCh
	r.mu.Unlock()

	var once sync.Once
	return ownedCh, func() {
		once.Do(func() {
			r.mu.Lock()
			if r.leaseGen == gen {
				r.activeCh = nil
			}
			r.mu.Unlock()
		})
	}
}

func (r *sigIntRouter) dispatchInterrupt() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.activeCh != nil {
		select {
		case r.activeCh <- struct{}{}:
		default:
		}
		r.mu.Unlock()
		return
	}
	cancel := r.cancelRoot
	r.mu.Unlock()
	r.interrupted.Store(true)
	if cancel != nil {
		cancel()
	}
}

func (r *sigIntRouter) WasInterrupted() bool {
	return r != nil && r.interrupted.Load()
}

func (r *sigIntRouter) watchInterrupts(watchCtx, rootCtx context.Context, intCh <-chan os.Signal) {
	for {
		select {
		case <-watchCtx.Done():
			return
		case <-rootCtx.Done():
			return
		case _, ok := <-intCh:
			if !ok {
				return
			}
			r.dispatchInterrupt()
		}
	}
}

func runWithProcessSignals(parent context.Context, fn func(ctx context.Context, router *sigIntRouter) int) int {
	if parent == nil {
		parent = context.Background()
	}
	termCtx := parent
	// os/signal 在空信号列表下会订阅全部信号，因此必须仅在非空时注册 NotifyContext。
	if termSigs := sys.TerminationSignals(); len(termSigs) > 0 {
		var stopTerm context.CancelFunc
		termCtx, stopTerm = signal.NotifyContext(parent, termSigs...)
		defer stopTerm()
	}
	intCh := make(chan os.Signal, 2)
	signal.Notify(intCh, os.Interrupt)
	defer signal.Stop(intCh)
	return runWithInterruptChannel(termCtx, intCh, fn)
}

func runWithInterruptChannel(
	parent context.Context,
	intCh <-chan os.Signal,
	fn func(ctx context.Context, router *sigIntRouter) int,
) int {
	if parent == nil {
		parent = context.Background()
	}
	rootCtx, cancelRoot := context.WithCancel(parent)
	defer cancelRoot()

	router := newSigIntRouter(cancelRoot)
	exitCode := 1
	if err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(watchCtx context.Context) error {
			router.watchInterrupts(watchCtx, rootCtx, intCh)
			return nil
		}); gErr != nil {
			return gErr
		}
		exitCode = fn(rootCtx, router)
		return nil
	}); err != nil && exitCode == 0 {
		exitCode = 1
	}
	if exitCode != 0 && router.WasInterrupted() {
		return exitCodeSIGINT
	}
	return exitCode
}
