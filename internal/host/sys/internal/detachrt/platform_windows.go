//go:build windows

package detachrt

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/sys/windows"
)

// detachPlatformState 持有 Windows 后台脱离所需的 kernel32 FreeConsole 过程句柄与空设备句柄（零包级可变 var）。
type detachPlatformState struct {
	kernel32    *windows.LazyDLL
	freeConsole *windows.LazyProc
	stdHandles  []windows.Handle
}

func initDetachPlatformState() detachPlatformState {
	k32 := windows.NewLazySystemDLL("kernel32.dll")
	return detachPlatformState{
		kernel32:    k32,
		freeConsole: k32.NewProc("FreeConsole"),
	}
}

func prepareInteractiveDetachOS() error { return nil }

func completeDetachOS(state *detachPlatformState) error {
	nullDev, err := osfs.OpenNullDevice()
	if err != nil {
		return err
	}
	defer func() { _ = nullDev.Close() }()

	h := windows.Handle(nullDev.Fd())
	proc := windows.CurrentProcess()
	stdIDs := []uint32{
		windows.STD_INPUT_HANDLE,
		windows.STD_OUTPUT_HANDLE,
		windows.STD_ERROR_HANDLE,
	}

	for _, stdID := range stdIDs {
		var dup windows.Handle
		if err := windows.DuplicateHandle(proc, h, proc, &dup, 0, true, windows.DUPLICATE_SAME_ACCESS); err != nil {
			return i18n.Wrap(err, i18n.KeyHostSysSyscallFailed, i18n.Str("call", "DuplicateHandle"))
		}
		if sErr := windows.SetStdHandle(stdID, dup); sErr != nil {
			_ = windows.CloseHandle(dup)
			return i18n.Wrap(sErr, i18n.KeyHostSysSyscallFailed, i18n.Str("call", "SetStdHandle"))
		}
		state.stdHandles = append(state.stdHandles, dup)
	}

	if state.freeConsole != nil {
		if fErr := state.freeConsole.Find(); fErr == nil {
			// 若进程在非交互模式已无控制台，FreeConsole 返回 FALSE 属良性幂等态。
			_, _, _ = state.freeConsole.Call()
		}
	}
	return nil
}

func startDetachedCmdOS(execPath string, args []string, req SpawnRequest) (*exec.Cmd, error) {
	primaryFlags := uint32(windows.CREATE_BREAKAWAY_FROM_JOB)
	fallbackFlags := uint32(0)
	if !req.Interactive {
		primaryFlags = windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS | windows.CREATE_BREAKAWAY_FROM_JOB
		fallbackFlags = windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS
	}
	cmd, err := tryStartWindowsDetached(execPath, args, req, primaryFlags)
	if err != nil && errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// 受限 Job Object 未授予 JOB_OBJECT_LIMIT_BREAKAWAY_OK 时，去掉 CREATE_BREAKAWAY_FROM_JOB 重试一次。
		cmd, err = tryStartWindowsDetached(execPath, args, req, fallbackFlags)
	}
	if err != nil {
		return nil, err
	}
	return cmd, nil
}

func tryStartWindowsDetached(execPath string, args []string, req SpawnRequest, flags uint32) (*exec.Cmd, error) {
	cmd := exec.Command(execPath, args...)
	if wd, ok := req.WorkDir.Get(); ok {
		cmd.Dir = wd.String()
	}
	if len(req.Env) > 0 {
		cmd.Env = mergeProcessEnv(os.Environ(), req.Env)
	}
	cmd.SysProcAttr = &windows.SysProcAttr{
		CreationFlags: flags,
	}

	var nullDev *os.File
	defer func() {
		if nullDev != nil {
			_ = nullDev.Close()
		}
	}()
	getNullDev := func() (*os.File, error) {
		if nullDev == nil {
			dev, err := osfs.OpenNullDevice()
			if err != nil {
				return nil, err
			}
			nullDev = dev
		}
		return nullDev, nil
	}

	if !req.Interactive {
		dev, err := getNullDev()
		if err != nil {
			return nil, err
		}
		cmd.Stdin = dev
		cmd.Stdout = dev
		cmd.Stderr = dev
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return cmd, nil
	}

	cmd.Stdin = normalizeDetachedStdioReader(req.Stdin, os.Stdin, getNullDev)
	cmd.Stdout = normalizeDetachedStdioWriter(req.Stdout, os.Stdout, getNullDev)
	cmd.Stderr = normalizeDetachedStdioWriter(req.Stderr, os.Stderr, getNullDev)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

func normalizeDetachedStdioReader(in io.Reader, fallback *os.File, getNull func() (*os.File, error)) io.Reader {
	if in == nil {
		return fallback
	}
	if f, ok := in.(*os.File); ok {
		if f == nil {
			return fallback
		}
		return f
	}
	if dev, err := getNull(); err == nil && dev != nil {
		return dev
	}
	return fallback
}

func normalizeDetachedStdioWriter(out io.Writer, fallback *os.File, getNull func() (*os.File, error)) io.Writer {
	if out == nil {
		return fallback
	}
	if f, ok := out.(*os.File); ok {
		if f == nil {
			return fallback
		}
		return f
	}
	if dev, err := getNull(); err == nil && dev != nil {
		return dev
	}
	return fallback
}

type trackedDetachedChild struct {
	pid        int
	proc       *os.Process
	exitedCh   chan struct{}
	watchDone  chan struct{}
	stopEv     windows.Handle
	receipt    []byte
	exitOnce   sync.Once
	stopOnce   sync.Once
	releaseOne sync.Once
}

func (c *trackedDetachedChild) markExited() {
	c.exitOnce.Do(func() { close(c.exitedCh) })
}

func (c *trackedDetachedChild) stopWatch() {
	c.stopOnce.Do(func() {
		if c.stopEv != 0 {
			_ = windows.SetEvent(c.stopEv)
		}
	})
}

func (c *trackedDetachedChild) releaseProc() {
	c.releaseOne.Do(func() {
		if c.proc != nil {
			_ = c.proc.Release()
		}
	})
}

// detachedChildReaper 在 Windows 上在握手窗口内经 conc.Nursery + WaitForMultipleObjects 监测子进程早退；
// 握手成功后立即停止监测并释放进程句柄（Windows 无 Unix 僵尸进程语义，零后台常驻协程）。
type detachedChildReaper struct {
	mu      sync.Mutex
	nursery *conc.Nursery
	closed  bool
}

func (r *detachedChildReaper) ensureStarted() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ports.ErrClosed
	}
	if r.nursery != nil {
		return nil
	}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		return err
	}
	r.nursery = n
	return nil
}

func (r *detachedChildReaper) track(proc *os.Process) (*trackedDetachedChild, error) {
	if proc == nil || proc.Pid <= 0 {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "process"))
	}
	r.mu.Lock()
	n := r.nursery
	closed := r.closed
	r.mu.Unlock()
	if closed || n == nil {
		return nil, ports.ErrClosed
	}

	procH, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(proc.Pid))
	if err != nil {
		return nil, err
	}
	stopEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(procH)
		return nil, err
	}

	entry := &trackedDetachedChild{
		pid:       proc.Pid,
		proc:      proc,
		exitedCh:  make(chan struct{}),
		watchDone: make(chan struct{}),
		stopEv:    stopEv,
	}
	if err := n.Go(func(ctx context.Context) error {
		defer close(entry.watchDone)
		defer func() {
			_ = windows.CloseHandle(procH)
			_ = windows.CloseHandle(stopEv)
		}()
		stopCancel := context.AfterFunc(ctx, entry.stopWatch)
		defer stopCancel()

		ev, wErr := windows.WaitForMultipleObjects([]windows.Handle{stopEv, procH}, false, windows.INFINITE)
		if wErr == nil && ev == windows.WAIT_OBJECT_0+1 {
			entry.markExited()
		}
		return nil
	}); err != nil {
		_ = windows.CloseHandle(procH)
		_ = windows.CloseHandle(stopEv)
		return nil, err
	}
	return entry, nil
}

func (r *detachedChildReaper) markDetached(entry *trackedDetachedChild) {
	if entry == nil {
		return
	}
	entry.stopWatch()
	<-entry.watchDone
	entry.releaseProc()
}

func (r *detachedChildReaper) abortAndReap(entry *trackedDetachedChild) {
	if entry == nil {
		return
	}
	if entry.proc != nil {
		_ = entry.proc.Kill()
	}
	entry.stopWatch()
	<-entry.watchDone
	entry.releaseProc()
	entry.markExited()
}

func (r *detachedChildReaper) close() error {
	r.mu.Lock()
	r.closed = true
	n := r.nursery
	r.mu.Unlock()
	if n == nil {
		return nil
	}
	return n.Close()
}
