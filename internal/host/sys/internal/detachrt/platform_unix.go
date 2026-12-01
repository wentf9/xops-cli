//go:build unix

package detachrt

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sync"
	"syscall"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/sys/unix"
)

type detachPlatformState struct{}

func initDetachPlatformState() detachPlatformState { return detachPlatformState{} }

func prepareInteractiveDetachOS() error {
	signal.Ignore(unix.SIGHUP)
	return nil
}

func completeDetachOS(*detachPlatformState) error {
	nullDev, err := osfs.OpenNullDevice()
	if err != nil {
		return err
	}
	nullFD := int(nullDev.Fd())
	safeFD := nullFD
	if nullFD <= 2 {
		dupFD, fErr := unix.FcntlInt(uintptr(nullFD), unix.F_DUPFD_CLOEXEC, 3)
		_ = nullDev.Close()
		if fErr != nil {
			return i18n.Wrap(fErr, i18n.KeyHostSysSyscallFailed, i18n.Str("call", "fcntl_dupfd_cloexec"))
		}
		safeFD = dupFD
		defer func() { _ = unix.Close(safeFD) }()
	} else {
		defer func() { _ = nullDev.Close() }()
	}

	for _, stdFD := range []int{0, 1, 2} {
		if err := dup2UnixFD(safeFD, stdFD); err != nil {
			runtime.KeepAlive(nullDev)
			return i18n.Wrap(err, i18n.KeyHostSysSyscallFailed, i18n.Str("call", "dup2"))
		}
	}
	runtime.KeepAlive(nullDev)

	// 若父进程已通过 SysProcAttr{Setsid:true} 使当前进程成为会话首进程，则跳过二次 Setsid 避免 EPERM。
	if sid, sidErr := unix.Getsid(0); sidErr == nil && sid == os.Getpid() {
		return nil
	}
	if _, err := unix.Setsid(); err != nil {
		if sid, sidErr := unix.Getsid(0); sidErr == nil && sid == os.Getpid() {
			return nil
		}
		return i18n.Wrap(err, i18n.KeyHostSysSyscallFailed, i18n.Str("call", "setsid"))
	}
	return nil
}

func dup2UnixFD(oldFD, newFD int) error {
	if oldFD == newFD {
		// 目标描述符一致时，清除 FD_CLOEXEC 标志确保对派生子进程可见。
		_, err := unix.FcntlInt(uintptr(newFD), unix.F_SETFD, 0)
		return err
	}
	for {
		err := unix.Dup2(oldFD, newFD)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err
	}
}

func startDetachedCmdOS(execPath string, args []string, req SpawnRequest) (*exec.Cmd, error) {
	cmd := exec.Command(execPath, args...)
	if wd, ok := req.WorkDir.Get(); ok {
		cmd.Dir = wd.String()
	}
	if len(req.Env) > 0 {
		cmd.Env = mergeProcessEnv(os.Environ(), req.Env)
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
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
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
	pid      int
	procMu   sync.Mutex
	proc     *os.Process
	released bool
	exitedCh chan struct{}
	receipt  []byte
	once     sync.Once
}

func (c *trackedDetachedChild) markExited() {
	c.once.Do(func() { close(c.exitedCh) })
}

// killIfAlive 在进程句柄尚未释放时发送 SIGKILL，避免与并发 Release 产生 os.Process 数据竞争。
func (c *trackedDetachedChild) killIfAlive() {
	c.procMu.Lock()
	defer c.procMu.Unlock()
	if !c.released && c.proc != nil {
		_ = c.proc.Kill()
	}
}

// releaseProc 保证至多调用一次 os.Process.Release，并与 killIfAlive 严格串行化。
func (c *trackedDetachedChild) releaseProc() {
	c.procMu.Lock()
	defer c.procMu.Unlock()
	if c.released || c.proc == nil {
		return
	}
	c.released = true
	_ = c.proc.Release()
}

// detachedChildReaper 在 Unix 上通过单一受 core/conc.Nursery 监督的 SIGCHLD + unix.Wait4(pid, WNOHANG) 循环
// 仅按精确 PID 回收派生子进程，消除父进程长驻期间的僵尸进程，且 Close 时毫秒级退出不阻塞于存活守护进程。
type detachedChildReaper struct {
	mu      sync.Mutex
	nursery *conc.Nursery
	wakeCh  chan struct{}
	doneCh  chan struct{}
	tracked map[int]*trackedDetachedChild
	closed  bool
}

func (r *detachedChildReaper) ensureStarted() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return ports.ErrClosed
	}
	if r.nursery != nil {
		r.mu.Unlock()
		return nil
	}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		r.mu.Unlock()
		return err
	}
	wakeCh := make(chan struct{}, 1)
	doneCh := make(chan struct{})
	readyCh := make(chan struct{})
	r.nursery = n
	r.wakeCh = wakeCh
	r.doneCh = doneCh
	r.tracked = make(map[int]*trackedDetachedChild)
	r.mu.Unlock()

	if err := n.Go(func(ctx context.Context) error {
		defer close(doneCh)
		return r.reapLoop(ctx, readyCh, wakeCh)
	}); err != nil {
		_ = n.Close()
		return err
	}
	<-readyCh
	return nil
}

func (r *detachedChildReaper) reapLoop(ctx context.Context, readyCh chan<- struct{}, wakeCh <-chan struct{}) error {
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, unix.SIGCHLD)
	defer signal.Stop(sigCh)
	close(readyCh)

	for {
		r.reapAllReady()
		select {
		case <-ctx.Done():
			r.releaseRemaining()
			return nil
		case <-sigCh:
		case <-wakeCh:
		}
	}
}

func (r *detachedChildReaper) track(proc *os.Process) (*trackedDetachedChild, error) {
	if proc == nil || proc.Pid <= 0 {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "process"))
	}
	entry := &trackedDetachedChild{
		pid:      proc.Pid,
		proc:     proc,
		exitedCh: make(chan struct{}),
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, ports.ErrClosed
	}
	if r.tracked == nil {
		r.tracked = make(map[int]*trackedDetachedChild)
	}
	r.tracked[entry.pid] = entry
	wakeCh := r.wakeCh
	r.mu.Unlock()

	r.reapAllReady()
	if wakeCh != nil {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	}
	return entry, nil
}

func (r *detachedChildReaper) markDetached(*trackedDetachedChild) {
	// Unix 保持已脱离进程在 tracked 集合中，以便父进程存活期间自动回收退出状态（零僵尸）。
}

func (r *detachedChildReaper) abortAndReap(entry *trackedDetachedChild) {
	if entry == nil {
		return
	}
	if !isClosedChan(entry.exitedCh) {
		entry.killIfAlive()
	}
	r.mu.Lock()
	doneCh := r.doneCh
	wakeCh := r.wakeCh
	r.mu.Unlock()
	if wakeCh != nil {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	}
	select {
	case <-entry.exitedCh:
	case <-doneCh:
	}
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

func (r *detachedChildReaper) reapAllReady() {
	r.mu.Lock()
	entries := make([]*trackedDetachedChild, 0, len(r.tracked))
	for _, entry := range r.tracked {
		entries = append(entries, entry)
	}
	r.mu.Unlock()

	for _, entry := range entries {
		if tryReapUnixPID(entry.pid) == unixReapDone {
			r.finishTracked(entry)
		}
	}
}

func (r *detachedChildReaper) finishTracked(entry *trackedDetachedChild) {
	r.mu.Lock()
	if cur, ok := r.tracked[entry.pid]; !ok || cur != entry {
		r.mu.Unlock()
		return
	}
	delete(r.tracked, entry.pid)
	r.mu.Unlock()
	entry.releaseProc()
	entry.markExited()
}

func (r *detachedChildReaper) releaseRemaining() {
	r.mu.Lock()
	entries := make([]*trackedDetachedChild, 0, len(r.tracked))
	for pid, entry := range r.tracked {
		entries = append(entries, entry)
		delete(r.tracked, pid)
	}
	r.mu.Unlock()

	for _, entry := range entries {
		entry.releaseProc()
		entry.markExited()
	}
}

type unixReapState uint8

const (
	unixReapRunning unixReapState = iota
	unixReapDone
)

func tryReapUnixPID(pid int) unixReapState {
	var ws unix.WaitStatus
	for {
		wpid, err := unix.Wait4(pid, &ws, unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if wpid == pid || errors.Is(err, unix.ECHILD) {
			return unixReapDone
		}
		return unixReapRunning
	}
}
