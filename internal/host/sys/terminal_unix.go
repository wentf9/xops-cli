//go:build unix

package sys

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"runtime"
	"sync"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/sys/unix"
)

func probeSingleFileTTYUnix(f *os.File) (bool, error) {
	if f == nil {
		return false, nil
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), ioctlReadTermios)
	runtime.KeepAlive(f)
	return err == nil, nil
}

func probeFileInteractive(in, out *os.File) (bool, error) {
	inOK, err := probeSingleFileTTYUnix(in)
	if err != nil || !inOK {
		return false, err
	}
	return probeSingleFileTTYUnix(out)
}

// resolveNativeTTYFilesOS 在 Unix 实时核验控制终端文件句柄：stdin/stdout 须为真实 TTY，
// stderr 仅当非 nil 且为真实 TTY 时透传，否则返回 nil；全程零锁保证 WithRawTerminal 内可安全重入（ADR-019 D3）。
func resolveNativeTTYFilesOS(in, out, errFile *os.File) (*ports.NativeTTYFile, *ports.NativeTTYFile, *ports.NativeTTYFile, error) {
	inter, err := probeFileInteractive(in, out)
	if err != nil || !inter {
		return nil, nil, nil, ports.ErrUnsupported
	}
	var ttyErr *ports.NativeTTYFile
	if errOK, _ := probeSingleFileTTYUnix(errFile); errOK {
		ttyErr = errFile
	}
	return in, out, ttyErr, nil
}

func queryFileSize(in, out *os.File) (ports.TerminalSize, error) {
	ws, err := unix.IoctlGetWinsize(int(out.Fd()), unix.TIOCGWINSZ)
	runtime.KeepAlive(out)
	if err != nil {
		ws, err = unix.IoctlGetWinsize(int(in.Fd()), unix.TIOCGWINSZ)
		runtime.KeepAlive(in)
		if err != nil {
			return zeroVal[ports.TerminalSize](), i18n.Wrap(err, i18n.KeyHostSysTerminalSizeFailed)
		}
	}
	return ports.NewTerminalSize(ws.Col, ws.Row)
}

type unixRawModeOps struct {
	setTermios func(in *os.File, t *unix.Termios) error
	sendTSTP   func() error
	waitCONT   func(contCh <-chan os.Signal)
	querySize  func(in, out *os.File) (ports.TerminalSize, error)
}

func defaultUnixRawModeOps() unixRawModeOps {
	return unixRawModeOps{
		setTermios: setUnixTermios,
		sendTSTP:   func() error { return unix.Kill(os.Getpid(), unix.SIGTSTP) },
		waitCONT:   func(contCh <-chan os.Signal) { <-contCh },
		querySize:  queryFileSize,
	}
}

func setUnixTermios(in *os.File, t *unix.Termios) error {
	err := unix.IoctlSetTermios(int(in.Fd()), ioctlWriteTermios, t)
	runtime.KeepAlive(in)
	return err
}

// unixRawModeController 实现互斥锁保护的可重入 raw/cooked 终端模式切换器（ADR-019 C1）：
// modeMu 仅包裹瞬态 tcsetattr 系统调用，严禁在等待 SIGCONT 或执行用户回调期间持有。
type unixRawModeController struct {
	modeMu    sync.Mutex
	suspendMu sync.Mutex
	in        *os.File
	out       *os.File
	resizeDst chan ports.TerminalSize
	saved     unix.Termios
	raw       unix.Termios
	inRaw     bool
	closed    bool
	ops       unixRawModeOps
}

func enterRawFileOS(in, out *os.File, resizeDst chan ports.TerminalSize) (rawModeController, error) {
	return newUnixRawModeController(in, out, resizeDst, defaultUnixRawModeOps())
}

func newUnixRawModeController(in, out *os.File, resizeDst chan ports.TerminalSize, ops unixRawModeOps) (*unixRawModeController, error) {
	orig, err := unix.IoctlGetTermios(int(in.Fd()), ioctlReadTermios)
	runtime.KeepAlive(in)
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyHostSysTerminalRawModeFailed)
	}
	saved := *orig
	raw := buildRawUnixTermios(saved)
	if err := ops.setTermios(in, &raw); err != nil {
		return nil, i18n.Wrap(err, i18n.KeyHostSysTerminalRawModeFailed)
	}
	return &unixRawModeController{
		in:        in,
		out:       out,
		resizeDst: resizeDst,
		saved:     saved,
		raw:       raw,
		inRaw:     true,
		ops:       ops,
	}, nil
}

func buildRawUnixTermios(orig unix.Termios) unix.Termios {
	raw := orig
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	return raw
}

func (c *unixRawModeController) switchToCooked() error {
	c.modeMu.Lock()
	defer c.modeMu.Unlock()
	if c.closed {
		return ports.ErrHandleExpired
	}
	if !c.inRaw {
		return nil
	}
	if err := c.ops.setTermios(c.in, &c.saved); err != nil {
		return i18n.Wrap(err, i18n.KeyHostSysTerminalRawModeFailed)
	}
	c.inRaw = false
	return nil
}

func (c *unixRawModeController) switchToRawIfOpen() error {
	c.modeMu.Lock()
	defer c.modeMu.Unlock()
	if c.closed || c.inRaw {
		return nil
	}
	if err := c.ops.setTermios(c.in, &c.raw); err != nil {
		return i18n.Wrap(err, i18n.KeyHostSysTerminalRawModeFailed)
	}
	c.inRaw = true
	return nil
}

func (c *unixRawModeController) suspend() error {
	c.suspendMu.Lock()
	defer c.suspendMu.Unlock()
	contCh := make(chan os.Signal, 1)
	signal.Notify(contCh, unix.SIGCONT)
	defer signal.Stop(contCh)

	if err := c.switchToCooked(); err != nil {
		return err
	}
	if err := c.ops.sendTSTP(); err != nil {
		reErr := c.switchToRawIfOpen()
		return errors.Join(i18n.Wrap(err, i18n.KeyHostSysSyscallFailed, i18n.Str("call", "kill(SIGTSTP)")), reErr)
	}
	c.ops.waitCONT(contCh)
	if err := c.switchToRawIfOpen(); err != nil {
		return err
	}
	if c.resizeDst != nil {
		if sz, err := c.ops.querySize(c.in, c.out); err == nil && sz.IsValid() {
			pushLatestResize(c.resizeDst, sz)
		}
	}
	return nil
}

func (c *unixRawModeController) restore() error {
	c.modeMu.Lock()
	defer c.modeMu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	if !c.inRaw {
		return nil
	}
	err := c.ops.setTermios(c.in, &c.saved)
	c.inRaw = false
	return err
}

func watchResizeOS(ctx context.Context, in, out *os.File, dst chan ports.TerminalSize) error {
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, unix.SIGWINCH)
	defer signal.Stop(sigCh)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-sigCh:
			if sz, err := queryFileSize(in, out); err == nil {
				pushLatestResize(dst, sz)
			}
		}
	}
}

// unixCancelableFileReader 基于 self-pipe + unix.Poll 实现可立即唤醒的终端输入读取，
// 消除传统阻塞 os.Stdin.Read 导致远端退出后孤儿读协程泄漏问题。
type unixCancelableFileReader struct {
	in        *os.File
	wakeR     *os.File
	wakeW     *os.File
	unblockDo sync.Once
	closeDo   sync.Once
}

func newCancelableFileReaderOS(in *os.File) (io.Reader, func(), func(), error) {
	wakeR, wakeW, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, i18n.Wrap(err, i18n.KeyHostSysCancelHandleFailed)
	}
	r := &unixCancelableFileReader{in: in, wakeR: wakeR, wakeW: wakeW}
	return r, r.unblock, r.close, nil
}

func (r *unixCancelableFileReader) unblock() {
	r.unblockDo.Do(func() { _ = r.wakeW.Close() })
}

func (r *unixCancelableFileReader) close() {
	r.unblock()
	r.closeDo.Do(func() { _ = r.wakeR.Close() })
}

func (r *unixCancelableFileReader) Read(p []byte) (int, error) {
	inFD, wakeFD := int32(r.in.Fd()), int32(r.wakeR.Fd())
	fds := []unix.PollFd{
		{Fd: inFD, Events: unix.POLLIN},
		{Fd: wakeFD, Events: unix.POLLIN},
	}
	for {
		_, err := unix.Poll(fds, -1)
		runtime.KeepAlive(r.in)
		runtime.KeepAlive(r.wakeR)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		// 优先响应取消唤醒管道，确保远端退出或上下文取消后即使本地输入有缓冲字节也能确定性立即收敛。
		if fds[1].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return 0, errInputCanceled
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

func readFDUnix(f *os.File, p []byte) (int, error) {
	for {
		n, err := unix.Read(int(f.Fd()), p)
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
