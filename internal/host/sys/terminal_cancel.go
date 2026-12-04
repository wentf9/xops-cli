package sys

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/ports"
)

// watchAfterCancel 注册 ctx 取消后回调并返回确定性收口函数：
// 当 ctx 不可取消（ctx.Done() == nil）时零分配短路；否则若回调尚未触发则立即注销，若已启动则阻塞等待其执行完毕，
// 杜绝返回后的 goroutine 泄漏与回调竞态。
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

// sameReaderIdentity 安全判断两个 io.Reader 是否指向同一可比较实例：
// 当动态类型不可比较（例如函数类型或含切片/映射的值结构体）时 Go 接口相等运算会触发运行时 panic，
// 此处零 reflect/unsafe 捕获并失败关闭返回 false，确保不可比较输入流原样透传且绝不崩溃。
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

// cancelableReadSlot 提供响应单次 ctx 取消与永久停止信号的单槽串行化门闩，
// 确保 Unix 与 Windows 平台可取消文件读取器同一时刻至多一个协程进入底层阻塞等待与系统读取，
// 从而消除并发读导致的阻塞死锁、兄弟读取误杀及忙等活锁。
type cancelableReadSlot struct {
	sem    chan struct{}
	stopCh chan struct{}
	onWait func() // 仅白盒测试注入，用于确定性观测排队进入等待，生产恒为 nil
}

func newCancelableReadSlot() cancelableReadSlot {
	return cancelableReadSlot{
		sem:    make(chan struct{}, 1),
		stopCh: make(chan struct{}),
	}
}

// markStopped 关闭永久停止通道以立即唤醒全部排队等待者；调用方须在幂等单次屏障内调用。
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

// streamCancelableReader 为携带 UnblockInput 回调的交互式流终端实现 io.Reader 与 ports.ContextReader：
//   - 每次 ReadContext 取消均独立调用 unblock 唤醒底层阻塞流（不共享单次 sync.Once），支持同作用域多次取消复用；
//   - 底层读取已返回 n > 0 字节时优先保留已读数据，与 Unix/Windows 行为一致；
//   - 通过 activeReads 追踪全部在途读取，保证 wrapCancelableStream 退出前等待所有在途调用收敛。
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

// 编译期接口契约断言。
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
		// 置位 closed 后禁止新的在途读取入队，阻塞等待全部已入队读取彻底返回。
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
