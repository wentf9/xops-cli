package assembly

import (
	"context"
	"sync"

	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
)

// OpLifecycle 管理 Engine 在途操作的取消桥接、并发排空计数与停机状态锁；零值恒失败关闭。
//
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

// NewOpLifecycle 构造并初始化活跃的 Engine 操作生命周期控制器。
func NewOpLifecycle() *OpLifecycle {
	ctx, cancel := context.WithCancelCause(context.Background())
	return &OpLifecycle{opCtx: ctx, opCancel: cancel, valid: true}
}

// IsClosed 报告生命周期是否未初始化或已进入关闭态。
func (l *OpLifecycle) IsClosed() bool {
	if l == nil || !l.valid {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closing
}

// Cancel 触发生命周期根上下文取消，用于 Engine 停机或构造失败回滚。
func (l *OpLifecycle) Cancel(cause error) {
	if l != nil && l.opCancel != nil {
		l.opCancel(cause)
	}
}

// WithLock 在持锁态同步执行回调并传入当前 closing 标记，保证派生子对象登记与停机标记原子互斥。
//
//xops:syncclosure
func (l *OpLifecycle) WithLock(fn func(closing bool) error) error {
	if l == nil || !l.valid {
		return engineutil.ErrEngineNotInitialized
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return fn(l.closing)
}

// BeginShutdown 原子置 closing=true、持锁执行 onClose 收集派生资源，并返回可选的在途排空通道。
//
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

// WaitDrain 等待在途操作全部退出或停机上下文超时/取消。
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

// BeginOp 登记一次在途操作并桥接 opCtx 取消语义，返回派生上下文与幂等释放闭包。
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
	return runCtx, func() {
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
	}, nil
}
