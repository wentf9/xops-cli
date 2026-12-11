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

	"golang.org/x/sys/unix"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// probeCancelableInputFileOS 结合 TTY 探测与 POSIX lseek 返回 ESPIPE 识别管道/FIFO/套接字，排除普通磁盘文件。
func probeCancelableInputFileOS(f *os.File) cancelableInputProbe {
	if f == nil {
		return cancelableInputProbe{}
	}
	if probeStreamFileTTYOS(f).isTTY {
		return cancelableInputProbe{cancelable: true}
	}
	_, err := f.Seek(0, io.SeekCurrent)
	return cancelableInputProbe{cancelable: errors.Is(err, unix.ESPIPE)}
}

func probeFileInteractive(in, out *os.File) bool {
	return probeStreamFileTTYOS(in).isTTY && probeStreamFileTTYOS(out).isTTY
}

func resolveNativeTTYFilesOS(in, out, errFile *os.File) (*ports.NativeTTYFile, *ports.NativeTTYFile, *ports.NativeTTYFile, error) {
	if !probeFileInteractive(in, out) {
		return nil, nil, nil, ports.ErrUnsupported
	}
	var ttyErr *ports.NativeTTYFile
	if probeStreamFileTTYOS(errFile).isTTY {
		ttyErr = errFile
	}
	return in, out, ttyErr, nil
}

func queryFileSize(in, out *os.File) (ports.TerminalSize, error) {
	var err error
	if out != nil {
		ws, oErr := unix.IoctlGetWinsize(int(out.Fd()), unix.TIOCGWINSZ)
		runtime.KeepAlive(out)
		if oErr == nil {
			return ports.NewTerminalSize(ws.Col, ws.Row)
		}
		err = oErr
	}
	if in != nil && in != out {
		ws, iErr := unix.IoctlGetWinsize(int(in.Fd()), unix.TIOCGWINSZ)
		runtime.KeepAlive(in)
		if iErr == nil {
			return ports.NewTerminalSize(ws.Col, ws.Row)
		}
		err = iErr
	}
	if err == nil {
		return algebraic.Zero[ports.TerminalSize](), ports.ErrUnsupported
	}
	return algebraic.Zero[ports.TerminalSize](), i18n.Wrap(err, i18n.KeyHostSysTerminalSizeFailed)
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

const showCursorSeq = "\x1b[?25h"

func setUnixTermios(in *os.File, t *unix.Termios) error {
	fd := int(in.Fd())
	for {
		err := unix.IoctlSetTermios(fd, TermiosWriteIoctl, t)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		runtime.KeepAlive(in)
		return err
	}
}

type unixRawModeController struct {
	modeMu    sync.Mutex
	suspendMu sync.Mutex
	in        *os.File
	out       *os.File
	resizeDst chan ports.TerminalSize
	saved     unix.Termios
	raw       unix.Termios
	inputOnly bool
	inRaw     bool
	closed    bool
	ops       unixRawModeOps
}

func enterRawFileOS(in, out *os.File, resizeDst chan ports.TerminalSize) (rawModeController, error) {
	return newUnixRawModeController(in, out, resizeDst, false, defaultUnixRawModeOps())
}

func enterInputRawFileOS(in, out *os.File, resizeDst chan ports.TerminalSize) (rawModeController, error) {
	return newUnixRawModeController(in, out, resizeDst, true, defaultUnixRawModeOps())
}

func newUnixRawModeController(in, out *os.File, resizeDst chan ports.TerminalSize, inputOnly bool, ops unixRawModeOps) (*unixRawModeController, error) {
	orig, err := unix.IoctlGetTermios(int(in.Fd()), TermiosReadIoctl)
	runtime.KeepAlive(in)
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyHostSysTerminalRawModeFailed)
	}
	saved := *orig
	var raw unix.Termios
	if inputOnly {
		raw = buildInputRawUnixTermios(saved)
	} else {
		raw = buildRawUnixTermios(saved)
	}
	if err := ops.setTermios(in, &raw); err != nil {
		return nil, i18n.Wrap(err, i18n.KeyHostSysTerminalRawModeFailed)
	}
	return &unixRawModeController{
		in:        in,
		out:       out,
		resizeDst: resizeDst,
		saved:     saved,
		raw:       raw,
		inputOnly: inputOnly,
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

func buildInputRawUnixTermios(orig unix.Termios) unix.Termios {
	raw := buildRawUnixTermios(orig)
	raw.Oflag = orig.Oflag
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
	// SIGTSTP 前补发显示光标序列，避免远端全屏程序隐藏光标导致父 shell 丢光标。
	if !c.inputOnly && c.out != nil && probeStreamFileTTYOS(c.out).isTTY {
		_, _ = io.WriteString(c.out, showCursorSeq)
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
	var err error
	if c.inRaw {
		err = c.ops.setTermios(c.in, &c.saved)
		c.inRaw = false
	}
	// 还原 termios 后补发显示光标序列，避免异常断开全屏程序后终端光标不可见。
	if !c.inputOnly && c.out != nil && probeStreamFileTTYOS(c.out).isTTY {
		_, _ = io.WriteString(c.out, showCursorSeq)
	}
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
