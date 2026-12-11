package assembly

import (
	"context"
	"sync"

	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
)

//xops:opaque
//xops:failclosed
type OpLifecycle struct {
	opCtx    context.Context
	opCancel context.CancelCauseFunc
	mu       sync.Mutex
	closing  bool
	inflight int
	drainCh  chan struct{}
	valid    bool
}

func NewOpLifecycle() *OpLifecycle {
	ctx, cancel := context.WithCancelCause(context.Background())
	return &OpLifecycle{opCtx: ctx, opCancel: cancel, valid: true}
}

func (l *OpLifecycle) IsClosed() bool {
	if l == nil || !l.valid {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closing
}

func (l *OpLifecycle) Cancel(cause error) {
	if l != nil && l.opCancel != nil {
		l.opCancel(cause)
	}
}

//xops:syncclosure
func (l *OpLifecycle) WithLock(fn func(closing bool) error) error {
	if l == nil || !l.valid {
		return engineutil.ErrEngineNotInitialized
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return fn(l.closing)
}

//xops:syncclosure
func (l *OpLifecycle) BeginShutdown(onClose func()) <-chan struct{} {
	if l == nil || !l.valid {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closing = true
	if onClose != nil {
		onClose()
	}
	if l.inflight > 0 {
		if l.drainCh == nil {
			l.drainCh = make(chan struct{})
		}
		return l.drainCh
	}
	return nil
}

func (l *OpLifecycle) WaitDrain(ctx context.Context, waitCh <-chan struct{}) error {
	if waitCh == nil {
		return nil
	}
	select {
	case <-waitCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *OpLifecycle) BeginOp(ctx context.Context) (context.Context, func(), error) {
	switch {
	case l == nil || !l.valid:
		return nil, nil, engineutil.ErrEngineNotInitialized
	case ctx == nil:
		return nil, nil, engineutil.ErrNilContext
	case ctx.Err() != nil:
		return nil, nil, ctx.Err()
	}
	l.mu.Lock()
	if l.closing {
		l.mu.Unlock()
		return nil, nil, engineutil.ErrEngineClosed
	}
	l.inflight++
	l.mu.Unlock()
	runCtx, cancelRun := context.WithCancelCause(ctx)
	bridgeDone := make(chan struct{})
	stopBridge := context.AfterFunc(l.opCtx, func() { defer close(bridgeDone); cancelRun(context.Cause(l.opCtx)) })
	var once sync.Once
	return runCtx, func() {
		once.Do(func() {
			if !stopBridge() {
				<-bridgeDone
			}
			cancelRun(nil)
			l.mu.Lock()
			l.inflight--
			if l.closing && l.inflight == 0 && l.drainCh != nil {
				close(l.drainCh)
				l.drainCh = nil
			}
			l.mu.Unlock()
		})
	}, nil
}
