//go:build linux

package sys_test

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"go.uber.org/goleak"
	"golang.org/x/sys/unix"
)

func TestLinuxRealPTY_StreamTTYColsAndRestoreShowCursor(t *testing.T) {
	defer goleak.VerifyNone(t)
	master, slave := openLinuxPTYPair(t)

	if err := unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: 132, Row: 40}); err != nil {
		t.Fatalf("设置初始 PTY 尺寸失败: %v", err)
	}
	if cols, ok := sys.StreamTTYCols(slave); !ok || cols != 132 {
		t.Fatalf("StreamTTYCols(slave) = (%d, %v), want (132, true)", cols, ok)
	}
	if err := unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: 96, Row: 25}); err != nil {
		t.Fatalf("调整 PTY 尺寸失败: %v", err)
	}
	if cols, ok := sys.StreamTTYCols(slave); !ok || cols != 96 {
		t.Fatalf("缩放后 StreamTTYCols(slave) = (%d, %v), want (96, true)", cols, ok)
	}
	assertRealPTYWrappedUnwrap(t, slave, 96)

	term, err := sys.NewFileTerminal(slave, slave)
	if err != nil {
		t.Fatalf("NewFileTerminal(slave, slave) 失败: %v", err)
	}
	if err := term.WithRawTerminal(context.Background(), func(ports.TerminalHandle) error {
		return nil
	}); err != nil {
		t.Fatalf("WithRawTerminal 失败: %v", err)
	}
	gotMaster := readNonBlockingPTYMaster(t, master)
	if !strings.Contains(gotMaster, "\x1b[?25h") {
		t.Fatalf("WithRawTerminal restore 退出后未向 PTY 补发 \\x1b[?25h: got=%q", gotMaster)
	}

	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe(out) 失败: %v", err)
	}
	defer func() { _ = outR.Close() }()
	inOnlyTerm, err := sys.NewFileTerminal(slave, outW)
	if err != nil {
		_ = outW.Close()
		t.Fatalf("NewFileTerminal(slave, pipeOut) 失败: %v", err)
	}
	if err := inOnlyTerm.WithInputRawTerminal(context.Background(), func(ports.TerminalHandle) error {
		return nil
	}); err != nil {
		_ = outW.Close()
		t.Fatalf("WithInputRawTerminal 失败: %v", err)
	}
	_ = outW.Close()
	pipeBytes, err := io.ReadAll(outR)
	if err != nil {
		t.Fatalf("读取管道 stdout 失败: %v", err)
	}
	if len(pipeBytes) != 0 {
		t.Fatalf("仅输入端 raw 模式退出时污染了管道 stdout: %q", string(pipeBytes))
	}
}

func readNonBlockingPTYMaster(t *testing.T, master *os.File) string {
	t.Helper()
	if err := master.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline 失败: %v", err)
	}
	defer func() { _ = master.SetReadDeadline(time.Time{}) }()
	var buf [256]byte
	n, err := master.Read(buf[:])
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("读取 PTY master 失败: %v", err)
	}
	return string(buf[:n])
}

func assertRealPTYWrappedUnwrap(t *testing.T, slave *os.File, wantCols int) {
	t.Helper()
	for _, hops := range []int{1, 8} {
		wrapped := wrapStreamHops(slave, hops)
		if !sys.IsStreamTTY(wrapped) {
			t.Fatalf("%d 跳包装的真实 PTY 须识别为 TTY", hops)
		}
		if cols, ok := sys.StreamTTYCols(wrapped); !ok || cols != wantCols {
			t.Fatalf("%d 跳包装 StreamTTYCols = (%d, %v), want (%d, true)", hops, cols, ok, wantCols)
		}
	}
	tooDeep := wrapStreamHops(slave, 9)
	if sys.IsStreamTTY(tooDeep) {
		t.Fatal("9 跳超深包装必须失败关闭返回 false")
	}
	if cols, ok := sys.StreamTTYCols(tooDeep); ok || cols != 0 {
		t.Fatalf("9 跳超深包装 StreamTTYCols = (%d, %v), want (0, false)", cols, ok)
	}
}
