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

// unixCancelableFileReader 以 self-pipe + unix.Poll + 单槽串行实现可取消读，绝不对共享的 os.Stdin 设置 O_NONBLOCK。
type unixCancelableFileReader struct {
	in          *os.File
	wakeR       *os.File
	wakeW       *os.File
	wakeRFD     int
	wakeWFD     int
	slot        cancelableReadSlot
	onEnterPoll func()
	stateMu     sync.Mutex
	unblocked   bool
	closed      bool
	activeReads sync.WaitGroup
	unblockDo   sync.Once
	closeDo     sync.Once
}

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

func (r *unixCancelableFileReader) Read(p []byte) (int, error) {
	return r.ReadContext(context.Background(), p)
}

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
		if stopErr := r.checkWakeRevents(ctx, fds[1].Revents); stopErr != nil {
			return 0, stopErr
		}
		// 必须包含 unix.POLLNVAL，否则 inFD 失效后 unix.Poll 立即返回却无人消费导致 100% CPU 空转。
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
	r.stateMu.Lock()
	if !r.unblocked {
		r.drainWakePipeLocked()
	}
	r.stateMu.Unlock()
	return nil
}

// openFileFDUnix 拦截已关闭句柄的 Fd()==^uintptr(0)（即 -1），防止 POSIX poll(2) 静默忽略负 FD 导致永久挂起。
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
