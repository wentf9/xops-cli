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

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/sys/windows"
)

const windowsResizePollInterval = 100 * time.Millisecond

// probeCancelableInputFileOS 探测 Windows 输入句柄是否为可阻塞流式句柄（控制台/字符设备或匿名/命名管道），
// 排除磁盘文件（FILE_TYPE_DISK）与未知/无效句柄（fail-closed）。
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

// resolveNativeTTYFilesOS 在 Windows 平台不支持 Unix SCM_RIGHTS 原生控制终端 FD 传递，严格失败关闭返回 ports.ErrUnsupported。
func resolveNativeTTYFilesOS(_, _, _ *os.File) (*ports.NativeTTYFile, *ports.NativeTTYFile, *ports.NativeTTYFile, error) {
	return nil, nil, nil, ports.ErrUnsupported
}

func queryFileSize(_, out *os.File) (ports.TerminalSize, error) {
	var info windows.ConsoleScreenBufferInfo
	err := windows.GetConsoleScreenBufferInfo(windows.Handle(out.Fd()), &info)
	runtime.KeepAlive(out)
	if err != nil {
		return zeroVal[ports.TerminalSize](), i18n.Wrap(err, i18n.KeyHostSysTerminalSizeFailed)
	}
	cols := int(info.Window.Right - info.Window.Left + 1)
	rows := int(info.Window.Bottom - info.Window.Top + 1)
	if cols <= 0 || rows <= 0 {
		return zeroVal[ports.TerminalSize](), i18n.EF(ports.ErrInvalidTTYSize, i18n.KeyHostSysTerminalNonPosSize, i18n.Int("cols", cols), i18n.Int("rows", rows))
	}
	return ports.NewTerminalSize(uint16(cols), uint16(rows))
}

type windowsRawModeController struct {
	mu         sync.Mutex
	in         *os.File
	out        *os.File
	origIn     uint32
	origOut    uint32
	outChanged bool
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
		outErr = windows.SetConsoleMode(windows.Handle(c.out.Fd()), c.origOut)
	}
	runtime.KeepAlive(c.in)
	runtime.KeepAlive(c.out)
	return errors.Join(inErr, outErr)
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

	// 窗口缩放由 watchResizeOS 经 GetConsoleScreenBufferInfo 独立监测，显式屏蔽 WINDOW/MOUSE 事件，
	// 防止非字符事件虚假唤醒 WaitForMultipleObjects 导致随后的 ReadFile 意外阻塞。
	rawIn := (origIn &^ (windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_WINDOW_INPUT | windows.ENABLE_MOUSE_INPUT)) |
		windows.ENABLE_VIRTUAL_TERMINAL_INPUT
	if err := windows.SetConsoleMode(inH, rawIn); err != nil {
		runtime.KeepAlive(in)
		return nil, i18n.Wrap(err, i18n.KeyHostSysTerminalRawModeFailed)
	}
	// 启用 VT 输出处理以兼容 ConPTY ANSI 序列；旧版控制台不支持时回退保留原输出模式。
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

// windowsCancelableFileReader 基于手动重置事件（stopEv）+ WaitForMultipleObjects + CancelIoEx + 单槽串行化实现
// Windows 控制台与管道可立即唤醒读取与 ports.ContextReader：
//   - 通过 cancelableReadSlot 串行化底层等待与 ReadFile，杜绝 CancelIoEx(inH, nil) 误杀并发兄弟读与 WAIT_OBJECT_0 忙等空转；
//   - 通过 activeReads 消除 CloseHandle 句柄复用竞态。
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
}

// 编译期接口契约断言。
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

// cancelPendingWhile 通过 Dekker 原子屏障闭合取消信号与 ReadFile 之间的 TOCTOU 竞态，
// 当目标读取已越过检查正进入内核同步读取时重发 CancelIoEx 直至其退出，避免遗漏取消导致永久阻塞。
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
		// 置位 closed 后不再允许新的在途读取入队；等待全部活跃等待/读取退出后再关闭 stopEv，消除句柄复用竞态。
		r.activeReads.Wait()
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

// Read 阻塞等待控制台/管道输入或永久取消信号（供 TerminalHandle.Relay 消费）。
func (r *windowsCancelableFileReader) Read(p []byte) (int, error) {
	return r.ReadContext(context.Background(), p)
}

// ReadContext 实现 ports.ContextReader：通过单槽门闩串行化底层等待与 ReadFile，
// 在排队与阻塞读取阶段均响应 ctx 取消并确定性唤醒，退出前于持槽期间重置 stopEv，
// 支持同一作用域内后续与并发 ReadContext 安全复用；ctx 已取消时映射返回 ctx.Err()。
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

// watchCallCancel 为持槽中的单次 ReadContext 注册非破坏性取消唤醒钩子：ctx 取消时置位 stopEv 并按需发送 CancelIoEx，
// 在释放单槽前等待 AfterFunc 协程结束并重置 stopEv，避免泄漏与跨调用干扰。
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
		var done uint32
		err = windows.ReadFile(inH, p, &done, nil)
		runtime.KeepAlive(r.in)
		n, retry, mappedErr := r.mapReadResult(ctx, done, err)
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
		// 单槽串行下仅永久停止或本调用取消会置位 stopEv；若出现残留信号则重置事件后重等，零忙等自旋。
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
			// 既非本调用取消也非读取器永久停止时的瞬态中断（如外部 CancelIoEx），重试等待避免误杀活跃读取。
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
		return 0, false, io.EOF
	}
	return int(done), false, nil
}
