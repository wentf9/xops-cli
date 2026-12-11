//go:build windows

package sys

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	windowsResizePollInterval = 100 * time.Millisecond
	showCursorSeq             = "\x1b[?25h"
)

func probeCancelableInputFileOS(f *os.File) cancelableInputProbe {
	if f == nil {
		return cancelableInputProbe{}
	}
	ft, err := windows.GetFileType(windows.Handle(f.Fd()))
	runtime.KeepAlive(f)
	if err != nil {
		return cancelableInputProbe{}
	}
	return cancelableInputProbe{cancelable: ft == windows.FILE_TYPE_CHAR || ft == windows.FILE_TYPE_PIPE}
}

func resolveNativeTTYFilesOS(_, _, _ *os.File) (*ports.NativeTTYFile, *ports.NativeTTYFile, *ports.NativeTTYFile, error) {
	return nil, nil, nil, ports.ErrUnsupported
}

func queryConsoleBufferSize(f *os.File) (ports.TerminalSize, error) {
	if f == nil {
		return algebraic.Zero[ports.TerminalSize](), ports.ErrUnsupported
	}
	var info windows.ConsoleScreenBufferInfo
	err := windows.GetConsoleScreenBufferInfo(windows.Handle(f.Fd()), &info)
	runtime.KeepAlive(f)
	if err != nil {
		return algebraic.Zero[ports.TerminalSize](), i18n.Wrap(err, i18n.KeyHostSysTerminalSizeFailed)
	}
	cols := int(info.Window.Right - info.Window.Left + 1)
	rows := int(info.Window.Bottom - info.Window.Top + 1)
	if cols <= 0 || rows <= 0 {
		return algebraic.Zero[ports.TerminalSize](), i18n.EF(ports.ErrInvalidTTYSize, i18n.KeyHostSysTerminalNonPosSize, i18n.Int("cols", cols), i18n.Int("rows", rows))
	}
	return ports.NewTerminalSize(uint16(cols), uint16(rows))
}

func queryFileSize(in, out *os.File) (ports.TerminalSize, error) {
	sz, err := queryConsoleBufferSize(out)
	if err == nil {
		return sz, nil
	}
	if in != nil && in != out {
		if inSz, inErr := queryConsoleBufferSize(in); inErr == nil {
			return inSz, nil
		}
	}
	return algebraic.Zero[ports.TerminalSize](), err
}

type windowsRawModeController struct {
	mu         sync.Mutex
	in         *os.File
	out        *os.File
	origIn     uint32
	origOut    uint32
	outChanged bool
	inputOnly  bool
	closed     bool
}

func (c *windowsRawModeController) suspend() error {
	return ports.ErrUnsupported
}

func (c *windowsRawModeController) restore() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	inErr := windows.SetConsoleMode(windows.Handle(c.in.Fd()), c.origIn)
	var outErr error
	if c.outChanged {
		outErr = c.restoreOutAndShowCursor()
	} else if !c.inputOnly && c.out != nil && c.origOut&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		_, _ = io.WriteString(c.out, showCursorSeq)
	}
	runtime.KeepAlive(c.in)
	runtime.KeepAlive(c.out)
	return errors.Join(inErr, outErr)
}

func (c *windowsRawModeController) restoreOutAndShowCursor() error {
	// 若 origOut 未启 VT，须在 SetConsoleMode 还原前趁 VT 仍开启先发 \x1b[?25h，避免旧版控制台打印字面转义串。
	if c.origOut&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		err := windows.SetConsoleMode(windows.Handle(c.out.Fd()), c.origOut)
		_, _ = io.WriteString(c.out, showCursorSeq)
		return err
	}
	_, _ = io.WriteString(c.out, showCursorSeq)
	return windows.SetConsoleMode(windows.Handle(c.out.Fd()), c.origOut)
}

func buildRawWindowsInputMode(origIn uint32) uint32 {
	// 必须屏蔽 WINDOW/MOUSE 输入位，防止非字符事件虚假唤醒 WaitForMultipleObjects 导致后续读阻塞。
	return (origIn &^ (windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_WINDOW_INPUT | windows.ENABLE_MOUSE_INPUT)) |
		windows.ENABLE_VIRTUAL_TERMINAL_INPUT
}

func enterRawFileOS(in, out *os.File, _ chan ports.TerminalSize) (rawModeController, error) {
	inH, outH := windows.Handle(in.Fd()), windows.Handle(out.Fd())
	var origIn, origOut uint32
	if err := windows.GetConsoleMode(inH, &origIn); err != nil {
		runtime.KeepAlive(in)
		return nil, i18n.Wrap(err, i18n.KeyHostSysTerminalRawModeFailed)
	}
	if err := windows.GetConsoleMode(outH, &origOut); err != nil {
		runtime.KeepAlive(out)
		return nil, i18n.Wrap(err, i18n.KeyHostSysTerminalRawModeFailed)
	}

	rawIn := buildRawWindowsInputMode(origIn)
	if err := windows.SetConsoleMode(inH, rawIn); err != nil {
		runtime.KeepAlive(in)
		return nil, i18n.Wrap(err, i18n.KeyHostSysTerminalRawModeFailed)
	}
	// 旧版 ConHost 不支持 VT 输出处理，SetConsoleMode 失败时刻意降级保留原输出模式。
	rawOut := origOut | windows.ENABLE_PROCESSED_OUTPUT | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	outChanged := windows.SetConsoleMode(outH, rawOut) == nil
	runtime.KeepAlive(in)
	runtime.KeepAlive(out)

	return &windowsRawModeController{
		in:         in,
		out:        out,
		origIn:     origIn,
		origOut:    origOut,
		outChanged: outChanged,
	}, nil
}

func enterInputRawFileOS(in, out *os.File, _ chan ports.TerminalSize) (rawModeController, error) {
	inH := windows.Handle(in.Fd())
	var origIn uint32
	if err := windows.GetConsoleMode(inH, &origIn); err != nil {
		runtime.KeepAlive(in)
		return nil, i18n.Wrap(err, i18n.KeyHostSysTerminalRawModeFailed)
	}
	rawIn := buildRawWindowsInputMode(origIn)
	if err := windows.SetConsoleMode(inH, rawIn); err != nil {
		runtime.KeepAlive(in)
		return nil, i18n.Wrap(err, i18n.KeyHostSysTerminalRawModeFailed)
	}
	runtime.KeepAlive(in)
	return &windowsRawModeController{
		in:         in,
		out:        out,
		origIn:     origIn,
		outChanged: false,
		inputOnly:  true,
	}, nil
}

func watchResizeOS(ctx context.Context, in, out *os.File, dst chan ports.TerminalSize) error {
	last, _ := queryFileSize(in, out)
	ticker := time.NewTicker(windowsResizePollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			sz, err := queryFileSize(in, out)
			if err == nil && sz.IsValid() && !sz.Equal(last) {
				last = sz
				pushLatestResize(dst, sz)
			}
		}
	}
}

type windowsCancelableFileReader struct {
	in          *os.File
	stopEv      windows.Handle
	isConsole   bool
	slot        cancelableReadSlot
	stateMu     sync.Mutex
	unblocked   bool
	closed      bool
	activeReads sync.WaitGroup
	canceled    atomic.Bool
	reading     atomic.Int32
	unblockDo   sync.Once
	closeDo     sync.Once
	pendingUTF8 []byte
	pendingHigh uint16
	hasHigh     bool
}

var _ ports.ContextReader = (*windowsCancelableFileReader)(nil)

func newCancelableFileReaderOS(in *os.File) (ports.ContextReader, func(), func(), error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, nil, nil, i18n.Wrap(err, i18n.KeyHostSysCancelHandleFailed)
	}
	isConsole := probeStreamFileTTYOS(in).isTTY
	r := &windowsCancelableFileReader{
		in:        in,
		stopEv:    ev,
		isConsole: isConsole,
		slot:      newCancelableReadSlot(),
	}
	return r, r.unblock, r.close, nil
}

func (r *windowsCancelableFileReader) unblock() {
	r.unblockDo.Do(func() {
		r.stateMu.Lock()
		r.unblocked = true
		r.canceled.Store(true)
		r.slot.markStopped()
		_ = windows.SetEvent(r.stopEv)
		r.stateMu.Unlock()
		r.cancelPendingWhile(func() bool { return r.reading.Load() > 0 })
	})
}

// cancelPendingWhile 以 Dekker 原子屏障循环重发 CancelIoEx，闭合取消与进入内核同步读取间的 TOCTOU 窗口。
func (r *windowsCancelableFileReader) cancelPendingWhile(stillReading func() bool) {
	inH := windows.Handle(r.in.Fd())
	defer runtime.KeepAlive(r.in)
	for {
		err := windows.CancelIoEx(inH, nil)
		if !stillReading() || errors.Is(err, windows.ERROR_INVALID_HANDLE) {
			return
		}
		if err == nil {
			runtime.Gosched()
			continue
		}
		timer := time.NewTimer(time.Millisecond)
		<-timer.C
	}
}

func (r *windowsCancelableFileReader) close() {
	r.unblock()
	r.closeDo.Do(func() {
		r.stateMu.Lock()
		r.closed = true
		r.stateMu.Unlock()
		r.activeReads.Wait()
		clear(r.pendingUTF8)
		r.pendingUTF8 = nil
		r.pendingHigh = 0
		r.hasHigh = false
		_ = windows.CloseHandle(r.stopEv)
	})
}

func (r *windowsCancelableFileReader) enterRead() bool {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	if r.closed {
		return false
	}
	r.activeReads.Add(1)
	return true
}

func (r *windowsCancelableFileReader) leaveRead() {
	r.activeReads.Done()
}

func (r *windowsCancelableFileReader) Read(p []byte) (int, error) {
	return r.ReadContext(context.Background(), p)
}

func (r *windowsCancelableFileReader) ReadContext(ctx context.Context, p []byte) (int, error) {
	if ctx == nil {
		return 0, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !r.enterRead() {
		return 0, errInputCanceled
	}
	defer r.leaveRead()
	if len(p) == 0 {
		return 0, r.checkStopState(ctx)
	}
	if err := r.slot.acquire(ctx); err != nil {
		return 0, err
	}
	defer r.slot.release()

	var localReading atomic.Bool
	var localPtr *atomic.Bool
	if ctx.Done() != nil {
		localPtr = &localReading
		cleanup := r.watchCallCancel(ctx, localPtr)
		defer cleanup()
	}

	n, err := r.readOnce(ctx, p, localPtr)
	if errors.Is(err, errInputCanceled) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, ctxErr
		}
	}
	return n, err
}

func (r *windowsCancelableFileReader) watchCallCancel(ctx context.Context, localReading *atomic.Bool) func() {
	afDone := make(chan struct{})
	var callDone, eventSet bool
	stop := context.AfterFunc(ctx, func() {
		defer close(afDone)
		r.stateMu.Lock()
		shouldCancel := !callDone
		if shouldCancel && !r.unblocked {
			eventSet = true
			_ = windows.SetEvent(r.stopEv)
		}
		r.stateMu.Unlock()
		if shouldCancel && localReading.Load() {
			r.cancelPendingWhile(localReading.Load)
		}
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
		if eventSet && !r.unblocked {
			_ = windows.ResetEvent(r.stopEv)
		}
		r.stateMu.Unlock()
	}
}

func (r *windowsCancelableFileReader) readOnce(ctx context.Context, p []byte, localReading *atomic.Bool) (int, error) {
	if n := r.drainPendingUTF8(p); n > 0 {
		return n, nil
	}
	r.reading.Add(1)
	defer r.reading.Add(-1)
	if localReading != nil {
		localReading.Store(true)
		defer localReading.Store(false)
	}
	inH := windows.Handle(r.in.Fd())
	for {
		if err := r.checkStopState(ctx); err != nil {
			return 0, err
		}
		ready, err := r.waitConsoleReady(ctx, inH)
		if err != nil {
			return 0, err
		}
		if !ready {
			continue
		}
		if err := r.checkStopState(ctx); err != nil {
			return 0, err
		}
		n, retry, mappedErr := r.readHandleOnce(ctx, inH, p)
		if retry {
			continue
		}
		return n, mappedErr
	}
}

func (r *windowsCancelableFileReader) checkStopState(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.canceled.Load() {
		return errInputCanceled
	}
	return nil
}

func (r *windowsCancelableFileReader) waitConsoleReady(ctx context.Context, inH windows.Handle) (bool, error) {
	if !r.isConsole {
		return true, nil
	}
	// 将 stopEv 置于索引 0，保证在取消与输入同时就绪时优先确定性退出。
	ev, err := windows.WaitForMultipleObjects([]windows.Handle{r.stopEv, inH}, false, windows.INFINITE)
	runtime.KeepAlive(r.in)
	if err != nil {
		return false, err
	}
	if stopErr := r.checkStopState(ctx); stopErr != nil {
		return false, stopErr
	}
	if ev == windows.WAIT_OBJECT_0 {
		r.stateMu.Lock()
		stopped := r.unblocked
		if !stopped {
			_ = windows.ResetEvent(r.stopEv)
		}
		r.stateMu.Unlock()
		if stopped {
			return false, errInputCanceled
		}
		return false, nil
	}
	return true, nil
}

func (r *windowsCancelableFileReader) mapReadResult(ctx context.Context, done uint32, err error) (int, bool, error) {
	if err != nil {
		if errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
			if stopErr := r.checkStopState(ctx); stopErr != nil {
				return 0, false, stopErr
			}
			// 外部瞬态 CancelIoEx 触发的 ERROR_OPERATION_ABORTED（非本调用/读取器取消）须重试，避免误杀活跃读取。
			return 0, true, nil
		}
		if stopErr := r.checkStopState(ctx); stopErr != nil {
			return 0, false, stopErr
		}
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_HANDLE_EOF) {
			return 0, false, io.EOF
		}
		return 0, false, err
	}
	if done == 0 {
		if stopErr := r.checkStopState(ctx); stopErr != nil {
			return 0, false, stopErr
		}
		return 0, false, io.EOF
	}
	return int(done), false, nil
}
