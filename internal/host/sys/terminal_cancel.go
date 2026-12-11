package sys

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/ports"
)

// watchAfterCancel 在 stop()==false 时阻塞等待已启动的 context.AfterFunc 回调执行完毕，杜绝返回后的回调竞态与协程泄漏。
func watchAfterCancel(ctx context.Context, fn func()) func() {
	if ctx == nil || ctx.Done() == nil {
		return func() {}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		fn()
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

// sameReaderIdentity 捕获 Go 不可比较动态类型（函数/含切片结构体）触发的接口 == panic，零 reflect/unsafe 失败关闭返回 false。
func sameReaderIdentity(a, b io.Reader) (same bool) {
	if a == nil || b == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			same = false
		}
	}()
	return a == b
}

type cancelableReadSlot struct {
	sem    chan struct{}
	stopCh chan struct{}
	onWait func()
}

func newCancelableReadSlot() cancelableReadSlot {
	return cancelableReadSlot{
		sem:    make(chan struct{}, 1),
		stopCh: make(chan struct{}),
	}
}

func (s *cancelableReadSlot) markStopped() {
	close(s.stopCh)
}

func (s *cancelableReadSlot) checkStop(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if isClosedChan(s.stopCh) {
		return errInputCanceled
	}
	return nil
}

func (s *cancelableReadSlot) acquire(ctx context.Context) error {
	if err := s.checkStop(ctx); err != nil {
		return err
	}
	select {
	case s.sem <- struct{}{}:
		return s.verifyAcquired(ctx)
	default:
	}
	if s.onWait != nil {
		s.onWait()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.stopCh:
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return errInputCanceled
	case s.sem <- struct{}{}:
		return s.verifyAcquired(ctx)
	}
}

func (s *cancelableReadSlot) verifyAcquired(ctx context.Context) error {
	if err := s.checkStop(ctx); err != nil {
		<-s.sem
		return err
	}
	return nil
}

func (s *cancelableReadSlot) release() {
	<-s.sem
}

type streamCancelableReader struct {
	src         io.Reader
	unblock     func()
	stateMu     sync.Mutex
	unblocked   bool
	closed      bool
	activeReads sync.WaitGroup
	stopOnce    sync.Once
	closeOnce   sync.Once
}

var _ ports.ContextReader = (*streamCancelableReader)(nil)

func (r *streamCancelableReader) stop() {
	r.stopOnce.Do(func() {
		r.stateMu.Lock()
		r.unblocked = true
		r.stateMu.Unlock()
		r.unblock()
	})
}

func (r *streamCancelableReader) close() {
	r.stop()
	r.closeOnce.Do(func() {
		r.stateMu.Lock()
		r.closed = true
		r.stateMu.Unlock()
		r.activeReads.Wait()
	})
}

func (r *streamCancelableReader) enterRead() bool {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	if r.closed || r.unblocked {
		return false
	}
	r.activeReads.Add(1)
	return true
}

func (r *streamCancelableReader) checkStopped() error {
	r.stateMu.Lock()
	stopped := r.closed || r.unblocked
	r.stateMu.Unlock()
	if stopped {
		return errInputCanceled
	}
	return nil
}

func (r *streamCancelableReader) Read(p []byte) (int, error) {
	return r.ReadContext(context.Background(), p)
}

func (r *streamCancelableReader) ReadContext(ctx context.Context, p []byte) (int, error) {
	if ctx == nil {
		return 0, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !r.enterRead() {
		return 0, errInputCanceled
	}
	defer r.activeReads.Done()
	if len(p) == 0 {
		return 0, r.checkStopped()
	}
	var done atomic.Bool
	stopWatch := watchAfterCancel(ctx, func() {
		if !done.Load() {
			r.unblock()
		}
	})
	n, err := r.src.Read(p)
	done.Store(true)
	stopWatch()
	return r.mapReadContextResult(ctx, n, err)
}

func (r *streamCancelableReader) mapReadContextResult(ctx context.Context, n int, err error) (int, error) {
	if n > 0 {
		return n, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return 0, ctxErr
	}
	if stopErr := r.checkStopped(); stopErr != nil {
		return 0, stopErr
	}
	return 0, err
}
