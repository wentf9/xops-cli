//go:build linux

package sys

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
)

func openInternalLinuxPTYPair(t *testing.T) (master, slave *os.File) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("当前容器环境无法打开 /dev/ptmx，跳过真实 PTY 挂起光标测试: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		_ = ptmx.Close()
		t.Fatalf("解锁 Linux PTY 从端失败: %v", err)
	}
	ptsNum, err := unix.IoctlGetInt(int(ptmx.Fd()), unix.TIOCGPTN)
	if err != nil {
		_ = ptmx.Close()
		t.Fatalf("查询 Linux PTY 编号失败: %v", err)
	}
	pts, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", ptsNum), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		_ = ptmx.Close()
		t.Fatalf("打开 /dev/pts/%d 失败: %v", ptsNum, err)
	}
	t.Cleanup(func() {
		_ = pts.Close()
		_ = ptmx.Close()
	})
	return ptmx, pts
}

func readInternalPTYMaster(t *testing.T, master *os.File) string {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(master.Fd()), Events: unix.POLLIN}}
	nReady, err := unix.Poll(fds, 100)
	runtime.KeepAlive(master)
	if err != nil {
		t.Fatalf("Poll PTY master 失败: %v", err)
	}
	if nReady == 0 || fds[0].Revents&unix.POLLIN == 0 {
		return ""
	}
	var buf [128]byte
	n, err := master.Read(buf[:])
	if err != nil {
		t.Fatalf("读取 PTY master 失败: %v", err)
	}
	return string(buf[:n])
}

func TestUnixRawModeControllerSuspendShowsCursorBeforeTSTP(t *testing.T) {
	master, slave := openInternalLinuxPTYPair(t)
	saved := unix.Termios{Lflag: unix.ECHO | unix.ICANON}
	raw := buildRawUnixTermios(saved)

	var beforeTSTP string
	ctrl := &unixRawModeController{
		in:    slave,
		out:   slave,
		saved: saved,
		raw:   raw,
		inRaw: true,
		ops: unixRawModeOps{
			setTermios: func(*os.File, *unix.Termios) error { return nil },
			sendTSTP: func() error {
				beforeTSTP = readInternalPTYMaster(t, master)
				return nil
			},
			waitCONT: func(<-chan os.Signal) {},
			querySize: func(_, _ *os.File) (ports.TerminalSize, error) {
				return algebraic.Zero[ports.TerminalSize](), ports.ErrUnsupported
			},
		},
	}
	if err := ctrl.suspend(); err != nil {
		t.Fatalf("双向 TTY suspend 失败: %v", err)
	}
	if !strings.Contains(beforeTSTP, showCursorSeq) {
		t.Fatalf("suspend 在 SIGTSTP 之前未向交互式 TTY 补发 \\x1b[?25h: got=%q", beforeTSTP)
	}

	var inputOnlyOut string
	ctrlInOnly := &unixRawModeController{
		in:        slave,
		out:       slave,
		saved:     saved,
		raw:       buildInputRawUnixTermios(saved),
		inputOnly: true,
		inRaw:     true,
		ops: unixRawModeOps{
			setTermios: func(*os.File, *unix.Termios) error { return nil },
			sendTSTP: func() error {
				inputOnlyOut = readInternalPTYMaster(t, master)
				return nil
			},
			waitCONT: func(<-chan os.Signal) {},
			querySize: func(_, _ *os.File) (ports.TerminalSize, error) {
				return algebraic.Zero[ports.TerminalSize](), ports.ErrUnsupported
			},
		},
	}
	if err := ctrlInOnly.suspend(); err != nil {
		t.Fatalf("inputOnly suspend 失败: %v", err)
	}
	if inputOnlyOut != "" {
		t.Fatalf("inputOnly suspend 不得输出任何转义序列: got=%q", inputOnlyOut)
	}
}
