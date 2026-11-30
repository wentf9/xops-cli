//go:build linux

package sys_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"go.uber.org/goleak"
	"golang.org/x/sys/unix"
)

func openLinuxPTYPair(t *testing.T) (master, slave *os.File) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("当前容器环境无法打开 /dev/ptmx，跳过真实 PTY 测试: %v", err)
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
	slavePath := fmt.Sprintf("/dev/pts/%d", ptsNum)
	pts, err := os.OpenFile(slavePath, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		_ = ptmx.Close()
		t.Fatalf("打开 %s 失败: %v", slavePath, err)
	}
	t.Cleanup(func() {
		_ = pts.Close()
		_ = ptmx.Close()
	})
	return ptmx, pts
}

// TestLinuxRealPTYRawModeRestoreAndCancelableRelay 验证 Linux 真实 PTY 原始模式切换/无条件恢复、窗口尺寸查询与远端先 EOF 零泄漏退出。
func TestLinuxRealPTYRawModeRestoreAndCancelableRelay(t *testing.T) {
	defer goleak.VerifyNone(t)
	master, slave := openLinuxPTYPair(t)

	wantWS := &unix.Winsize{Col: 112, Row: 38}
	if err := unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, wantWS); err != nil {
		t.Fatalf("设置 PTY 窗口尺寸失败: %v", err)
	}
	origTermios, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("读取 PTY 初始 termios 失败: %v", err)
	}

	term, err := sys.NewFileTerminal(slave, slave)
	if err != nil {
		t.Fatalf("NewFileTerminal(slave) 失败: %v", err)
	}
	if !term.IsInteractive() {
		t.Fatal("真实 Linux PTY 从端必须被识别为交互式终端")
	}
	sz, err := term.Size()
	if err != nil || sz.Cols() != 112 || sz.Rows() != 38 {
		t.Fatalf("Size() = (%v, %v), 期望 112x38", sz, err)
	}

	var remoteIn bytes.Buffer
	err = term.WithRawTerminal(context.Background(), func(h ports.TerminalHandle) error {
		inRaw, rErr := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
		if rErr != nil {
			return rErr
		}
		if inRaw.Lflag&(unix.ECHO|unix.ICANON) != 0 {
			t.Fatalf("WithRawTerminal 内未进入原始模式: lflag=%#x", inRaw.Lflag)
		}
		// 远端立即 EOF 时，阻塞在真实 PTY slave poll 上的本地读协程必须被 self-pipe 立即唤醒且零泄漏。
		return h.Relay(context.Background(), &remoteIn, strings.NewReader("pty-remote-eof"), nil)
	})
	if err != nil {
		t.Fatalf("WithRawTerminal / Relay(PTY) 失败: %v", err)
	}

	afterTermios, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("读取恢复后 termios 失败: %v", err)
	}
	if afterTermios.Iflag != origTermios.Iflag || afterTermios.Oflag != origTermios.Oflag || afterTermios.Lflag != origTermios.Lflag {
		t.Fatalf("WithRawTerminal 退出后未完整恢复 termios 状态: before=%+v after=%+v", origTermios, afterTermios)
	}
}

// TestLinuxRealPTYNativeTTYFilesAndReentrancy 验证 ports.NativeTTYFDProvider（ADR-019 D3）：
//   - 真实 PTY 上 WithNativeTTYFiles 借出非 nil 的 stdin/stdout（NewFileTerminal 模式下 stderr 允许为 nil）；
//   - 在 WithRawTerminal 回调内重入调用 WithNativeTTYFiles 零死锁（raw/cooked 锁绝不跨越用户回调）；
//   - 非 TTY 管道句柄严格返回 ports.ErrUnsupported。
func TestLinuxRealPTYNativeTTYFilesAndReentrancy(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, slave := openLinuxPTYPair(t)

	term, err := sys.NewFileTerminal(slave, slave)
	if err != nil {
		t.Fatalf("NewFileTerminal(slave) 失败: %v", err)
	}
	var outerCalled, innerCalled bool
	if err := term.WithNativeTTYFiles(context.Background(), func(stdin, stdout, stderr *ports.NativeTTYFile) error {
		outerCalled = true
		if stdin == nil || stdout == nil {
			t.Fatal("WithNativeTTYFiles 传入了 nil 的 stdin 或 stdout")
		}
		if stderr != nil {
			t.Fatal("两句柄 NewFileTerminal 期望 stderr == nil")
		}
		return nil
	}); err != nil {
		t.Fatalf("WithNativeTTYFiles(outer) 失败: %v", err)
	}
	if !outerCalled {
		t.Fatal("WithNativeTTYFiles(outer) 回调未执行")
	}

	if err := term.WithRawTerminal(context.Background(), func(ports.TerminalHandle) error {
		return term.WithNativeTTYFiles(context.Background(), func(stdin, stdout, _ *ports.NativeTTYFile) error {
			innerCalled = stdin != nil && stdout != nil
			return nil
		})
	}); err != nil {
		t.Fatalf("WithRawTerminal 内重入 WithNativeTTYFiles 失败: %v", err)
	}
	if !innerCalled {
		t.Fatal("WithRawTerminal 内重入 WithNativeTTYFiles 回调未执行或句柄为 nil")
	}

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() { _ = rPipe.Close(); _ = wPipe.Close() }()
	pipeTerm, err := sys.NewFileTerminal(rPipe, wPipe)
	if err != nil {
		t.Fatalf("NewFileTerminal(pipe) 失败: %v", err)
	}
	if err := pipeTerm.WithNativeTTYFiles(context.Background(), func(_, _, _ *ports.NativeTTYFile) error { return nil }); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("非 TTY 管道 WithNativeTTYFiles = %v, 期望 ErrUnsupported", err)
	}
}
