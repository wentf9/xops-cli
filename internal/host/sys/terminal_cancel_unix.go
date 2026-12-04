//go:build unix

package sys

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"sync"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/sys/unix"
)

// unixCancelableFileReader 基于非阻塞 self-pipe + unix.Poll + 单槽串行化实现可立即唤醒的流式输入读取与 ports.ContextReader：
//   - 通过 cancelableReadSlot 严格串行化底层 poll+read，保证同一时刻至多一个协程读取阻塞模式 r.in（绝不对 os.Stdin 设 O_NONBLOCK），
//     消除并发多读导致的 unix.Read 永久阻塞死锁与忙等活锁；
//   - 通过 activeReads 收敛消除 close-vs-poll 竞态与 FD 复用隐患。
type unixCancelableFileReader struct {
	in          *os.File
	wakeR       *os.File
	wakeW       *os.File
	wakeRFD     int
	wakeWFD     int
	slot        cancelableReadSlot
	onEnterPoll func() // 仅白盒测试注入，用于确定性同步至 unix.Poll 进入前，生产恒为 nil
	stateMu     sync.Mutex
	unblocked   bool
	closed      bool
	activeReads sync.WaitGroup
	unblockDo   sync.Once
	closeDo     sync.Once
}

// 编译期接口契约断言。
var _ ports.ContextReader = (*unixCancelableFileReader)(nil)

func newCancelableFileReaderOS(in *os.File) (ports.ContextReader, func(), func(), error) {
	wakeR, wakeW, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, i18n.Wrap(err, i18n.KeyHostSysCancelHandleFailed)
	}
	wakeRFD := int(wakeR.Fd())
	wakeWFD := int(wakeW.Fd())
	if err := setUnixPipeNonblock(wakeRFD, wakeWFD); err != nil {
		_ = wakeR.Close()
		_ = wakeW.Close()
		return nil, nil, nil, i18n.Wrap(err, i18n.KeyHostSysCancelHandleFailed)
	}
	r := &unixCancelableFileReader{
		in:      in,
		wakeR:   wakeR,
		wakeW:   wakeW,
		wakeRFD: wakeRFD,
		wakeWFD: wakeWFD,
		slot:    newCancelableReadSlot(),
	}
	return r, r.unblock, r.close, nil
}

func setUnixPipeNonblock(rfd, wfd int) error {
	if err := unix.SetNonblock(rfd, true); err != nil {
		return err
	}
	return unix.SetNonblock(wfd, true)
}

func (r *unixCancelableFileReader) unblock() {
	r.unblockDo.Do(func() {
		r.stateMu.Lock()
		r.unblocked = true
		r.slot.markStopped()
		_ = r.wakeW.Close()
		r.stateMu.Unlock()
	})
}

func (r *unixCancelableFileReader) close() {
	r.unblock()
	r.closeDo.Do(func() {
		r.stateMu.Lock()
		r.closed = true
		r.stateMu.Unlock()
		// 置位 closed 后不再允许新的在途读取入队；等待全部活跃等待/poll/Read 彻底退出再关闭 wakeR，避免 FD 复用竞态。
		r.activeReads.Wait()
		_ = r.wakeR.Close()
	})
}

func (r *unixCancelableFileReader) enterRead() bool {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	if r.closed {
		return false
	}
	r.activeReads.Add(1)
	return true
}

func (r *unixCancelableFileReader) checkStopState(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.stateMu.Lock()
	stopped := r.unblocked
	r.stateMu.Unlock()
	if stopped {
		return errInputCanceled
	}
	return nil
}

func (r *unixCancelableFileReader) drainWakePipeLocked() {
	var scratch [64]byte
	for {
		n, err := unix.Read(r.wakeRFD, scratch[:])
		runtime.KeepAlive(r.wakeR)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if n <= 0 || err != nil {
			return
		}
	}
}

func (r *unixCancelableFileReader) writeWakeByteLocked() error {
	if r.unblocked {
		return errInputCanceled
	}
	var b [1]byte
	for {
		_, err := unix.Write(r.wakeWFD, b[:])
		runtime.KeepAlive(r.wakeW)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err == nil || errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			return nil
		}
		return err
	}
}

// Read 阻塞等待流式输入或永久取消信号（供 TerminalHandle.Relay 消费）。
func (r *unixCancelableFileReader) Read(p []byte) (int, error) {
	return r.ReadContext(context.Background(), p)
}

// ReadContext 实现 ports.ContextReader：通过单槽门闩串行化底层 poll+read，
// 在排队阶段与阻塞 poll 阶段均响应 ctx 取消并确定性唤醒，退出前于持槽期间排空单次唤醒字节，
// 支持同一作用域内后续与并发 ReadContext 安全复用；ctx 已取消时映射返回 ctx.Err()。
func (r *unixCancelableFileReader) ReadContext(ctx context.Context, p []byte) (int, error) {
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
		return 0, r.checkStopState(ctx)
	}
	if err := r.slot.acquire(ctx); err != nil {
		return 0, err
	}
	defer r.slot.release()

	cleanup := r.watchCallCancel(ctx)
	defer cleanup()

	n, err := r.pollAndRead(ctx, p)
	if errors.Is(err, errInputCanceled) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, ctxErr
		}
	}
	return n, err
}

// watchCallCancel 为持槽中的单次 ReadContext 注册非破坏性唤醒钩子：ctx 取消时向非阻塞 wakeW 写入单字节，
// 并在释放单槽前回收 AfterFunc 协程与唤醒字节，保证交棒给下一个等待者时 wakeR 处于干净空管道状态。
func (r *unixCancelableFileReader) watchCallCancel(ctx context.Context) func() {
	if ctx.Done() == nil {
		return func() {}
	}
	afDone := make(chan struct{})
	var callDone, wroteWake bool
	stop := context.AfterFunc(ctx, func() {
		defer close(afDone)
		r.stateMu.Lock()
		if !callDone {
			wroteWake = r.writeWakeByteLocked() == nil
		}
		r.stateMu.Unlock()
	})
	return func() {
		if stop() {
			return
		}
		r.stateMu.Lock()
		callDone = true
		r.stateMu.Unlock()
		<-afDone
		r.stateMu.Lock()
		if wroteWake && !r.unblocked {
			r.drainWakePipeLocked()
		}
		r.stateMu.Unlock()
	}
}

func (r *unixCancelableFileReader) pollAndRead(ctx context.Context, p []byte) (int, error) {
	fds := []unix.PollFd{
		{Events: unix.POLLIN},
		{Fd: int32(r.wakeRFD), Events: unix.POLLIN},
	}
	for {
		if err := r.checkStopState(ctx); err != nil {
			return 0, err
		}
		if err := r.pollOnce(fds); err != nil {
			return 0, err
		}
		// 优先响应取消唤醒管道，确保远端退出或上下文取消后即使本地输入有缓冲字节也能确定性立即收敛。
		if stopErr := r.checkWakeRevents(ctx, fds[1].Revents); stopErr != nil {
			return 0, stopErr
		}
		// 显式包含 unix.POLLNVAL，避免 inFD 失效/关闭时 unix.Poll 立即返回却无人消费引发 100% CPU 空转。
		if fds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			n, rErr := readFDUnix(r.in, p)
			if errors.Is(rErr, unix.EAGAIN) || errors.Is(rErr, unix.EWOULDBLOCK) {
				continue
			}
			return n, rErr
		}
	}
}

func (r *unixCancelableFileReader) pollOnce(fds []unix.PollFd) error {
	fd, err := openFileFDUnix(r.in)
	if err != nil {
		return err
	}
	fds[0].Fd = int32(fd)
	if r.onEnterPoll != nil {
		r.onEnterPoll()
	}
	for {
		fds[0].Revents, fds[1].Revents = 0, 0
		_, err := unix.Poll(fds, -1)
		runtime.KeepAlive(r.in)
		runtime.KeepAlive(r.wakeR)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func (r *unixCancelableFileReader) checkWakeRevents(ctx context.Context, revents int16) error {
	if revents&(unix.POLLIN|unix.POLLHUP|unix.POLLNVAL) == 0 {
		return nil
	}
	if err := r.checkStopState(ctx); err != nil {
		return err
	}
	if revents&(unix.POLLHUP|unix.POLLNVAL) != 0 {
		return errInputCanceled
	}
	// 单槽串行下仅当前持槽读者可执行至此，直接排空残留唤醒字节，杜绝忙等空转。
	r.stateMu.Lock()
	if !r.unblocked {
		r.drainWakePipeLocked()
	}
	r.stateMu.Unlock()
	return nil
}

// openFileFDUnix 提取未关闭 *os.File 的 POSIX 描述符；已关闭或 nil 句柄（Fd()==^uintptr(0)）返回 os.ErrClosed，
// 防止负值 -1 传入 unix.Poll 被 POSIX 静默忽略并挂起至取消。
func openFileFDUnix(f *os.File) (int, error) {
	rawFD := f.Fd()
	if rawFD == ^uintptr(0) {
		return -1, os.ErrClosed
	}
	return int(rawFD), nil
}

func readFDUnix(f *os.File, p []byte) (int, error) {
	for {
		fd, err := openFileFDUnix(f)
		if err != nil {
			return 0, err
		}
		n, err := unix.Read(fd, p)
		runtime.KeepAlive(f)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, io.EOF
		}
		return n, nil
	}
}
