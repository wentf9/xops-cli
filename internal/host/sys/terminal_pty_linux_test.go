//go:build linux

package sys_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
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

// TestLinuxRealPTYWrapCancelableStdin 验证真实 Linux PTY 下 Terminal.WrapCancelableStdin 全契约：
//   - stdout 重定向至非 TTY 管道时（IsInteractive()==false），仅凭 inFile 为真实 PTY 仍精确包装为 ports.ContextReader；
//   - 不切换终端 raw mode，ctx 取消/超时毫秒级唤醒且零协程泄漏，超时后同一 ContextReader 可继续读取真实 PTY 输入字节；
//   - 普通磁盘文件、未绑定管道、内存 Reader（strings.Reader）与未绑定至当前 Terminal 的其他 PTY 均零开销原样透传；
//   - 真实 PTY 配合管道 stdout 通过 core/ports/tck 的 WrapCancelableStdin 阻塞唤醒校验。
func TestLinuxRealPTYWrapCancelableStdin(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("RealPTYWithPipeStdout", verifyLinuxRealPTYCancelableWithPipeStdout)
	t.Run("ConcurrentReadContextAndCancel", verifyLinuxRealPTYConcurrentReadContext)
	t.Run("PassthroughAndExactBinding", verifyLinuxWrapCancelablePassthrough)
	t.Run("TCKRealPTYCancelableStdin", verifyLinuxRealPTYTCKWrapCancelableStdin)
}

func verifyLinuxRealPTYConcurrentReadContext(t *testing.T) {
	defer goleak.VerifyNone(t)
	master, slave := openLinuxPTYPair(t)
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe(out) 失败: %v", err)
	}
	defer func() { _ = outR.Close(); _ = outW.Close() }()

	term, err := sys.NewFileTerminal(slave, outW)
	if err != nil {
		t.Fatalf("NewFileTerminal(slave, pipeOut) 失败: %v", err)
	}
	err = term.WrapCancelableStdin(context.Background(), slave, func(stdin io.Reader) error {
		cr, ok := stdin.(ports.ContextReader)
		if !ok {
			t.Fatalf("期望 ports.ContextReader, 实际=%T", stdin)
		}
		assertRealPTYConcurrentReaders(t, master, cr)
		return nil
	})
	if err != nil {
		t.Fatalf("WrapCancelableStdin(PTY concurrent) 失败: %v", err)
	}
}

func assertRealPTYConcurrentReaders(t *testing.T, master *os.File, cr ports.ContextReader) {
	t.Helper()
	const readerCount = 4
	baseCtx, cancelAll := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelAll()

	launched := make(chan struct{}, readerCount)
	gotLine := make(chan string, readerCount)
	acc := &ptyConcurrentAcc{}

	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := spawnPTYConcurrentReaders(n, baseCtx, cr, readerCount, launched, gotLine, acc); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			return drivePTYConcurrentLines(master, readerCount, launched, gotLine, cancelAll)
		})
	})
	if runErr != nil {
		t.Fatalf("真实 PTY 并发 ReadContext 失败: %v", runErr)
	}
	joined := strings.Join(acc.lines, "")
	if len(acc.lines) != 2 || acc.canceled != readerCount-2 ||
		!strings.Contains(joined, "pty-concurrent-1") || !strings.Contains(joined, "pty-concurrent-2") {
		t.Fatalf("真实 PTY 并发结果异常: lines=%q canceled=%d", acc.lines, acc.canceled)
	}
}

type ptyConcurrentAcc struct {
	mu       sync.Mutex
	lines    []string
	canceled int
}

func (a *ptyConcurrentAcc) record(data string, err error, gotLine chan<- string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err == nil {
		a.lines = append(a.lines, data)
		gotLine <- data
		return nil
	}
	if errors.Is(err, context.Canceled) {
		a.canceled++
		return nil
	}
	return err
}

func spawnPTYConcurrentReaders(
	n *conc.Nursery,
	ctx context.Context,
	cr ports.ContextReader,
	count int,
	launched chan<- struct{},
	gotLine chan<- string,
	acc *ptyConcurrentAcc,
) error {
	for range count {
		if err := n.Go(func(context.Context) error {
			launched <- struct{}{}
			var buf [64]byte
			cnt, rErr := cr.ReadContext(ctx, buf[:])
			return acc.record(string(buf[:cnt]), rErr, gotLine)
		}); err != nil {
			return err
		}
	}
	return nil
}

func drivePTYConcurrentLines(master *os.File, count int, launched <-chan struct{}, gotLine <-chan string, cancelAll context.CancelFunc) error {
	for range count {
		<-launched
	}
	for _, line := range []string{"pty-concurrent-1\n", "pty-concurrent-2\n"} {
		if _, err := io.WriteString(master, line); err != nil {
			return err
		}
		<-gotLine
	}
	cancelAll()
	return nil
}

func verifyLinuxRealPTYCancelableWithPipeStdout(t *testing.T) {
	defer goleak.VerifyNone(t)
	master, slave := openLinuxPTYPair(t)
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe(out) 失败: %v", err)
	}
	defer func() { _ = outR.Close(); _ = outW.Close() }()

	origTermios, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("读取 PTY 初始 termios 失败: %v", err)
	}

	term, err := sys.NewFileTerminal(slave, outW)
	if err != nil {
		t.Fatalf("NewFileTerminal(slave, pipeOut) 失败: %v", err)
	}
	if term.IsInteractive() {
		t.Fatal("stdout 重定向至管道时 IsInteractive 必须为 false")
	}

	// 已取消的父 ctx 必须失败关闭，不调用回调。
	canceledParent, cancelParent := context.WithCancel(context.Background())
	cancelParent()
	called := false
	if err := term.WrapCancelableStdin(canceledParent, slave, func(io.Reader) error {
		called = true
		return nil
	}); !errors.Is(err, context.Canceled) || called {
		t.Fatalf("已取消父 ctx 调用 WrapCancelableStdin = (%v, called=%v), 期望 (context.Canceled, false)", err, called)
	}

	err = term.WrapCancelableStdin(context.Background(), slave, func(stdin io.Reader) error {
		cr, ok := stdin.(ports.ContextReader)
		if !ok {
			t.Fatalf("绑定真实 PTY 的 WrapCancelableStdin 须返回 ports.ContextReader, 实际=%T", stdin)
		}
		assertRealPTYContextReaderBehavior(t, master, slave, origTermios, cr)
		return nil
	})
	if err != nil {
		t.Fatalf("WrapCancelableStdin(PTY, pipeOut) 失败: %v", err)
	}
}

func assertRealPTYContextReaderBehavior(
	t *testing.T,
	master, slave *os.File,
	origTermios *unix.Termios,
	cr ports.ContextReader,
) {
	t.Helper()
	// 1. 不得修改终端为 raw mode。
	curTermios, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("读取 WrapCancelableStdin 内 termios 失败: %v", err)
	}
	if curTermios.Lflag != origTermios.Lflag || curTermios.Iflag != origTermios.Iflag {
		t.Fatalf("WrapCancelableStdin 不得切换 raw mode: before=%+v after=%+v", origTermios, curTermios)
	}

	// 2. nil ctx 与已取消 ctx 立即失败关闭。
	var nilCtx context.Context
	var buf [64]byte
	if _, err := cr.ReadContext(nilCtx, buf[:]); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("ReadContext(nil ctx) = %v, 期望 ErrNilContext", err)
	}
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := cr.ReadContext(canceledCtx, buf[:]); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadContext(canceled ctx) = %v, 期望 context.Canceled", err)
	}

	// 3. 阻塞在 PTY 读端时，超时取消须迅速唤醒且不破坏后续读取复用。
	start := time.Now()
	timeoutCtx, cancelTimeout := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancelTimeout()
	if _, err := cr.ReadContext(timeoutCtx, buf[:]); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ReadContext(timeout) = %v, 期望 context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("ReadContext 超时唤醒耗时过长: %v", elapsed)
	}

	// 4. 向 PTY 主端写入真实输入行后，同一 ContextReader 必须能完整读出字节。
	if _, err := io.WriteString(master, "hello-pty\n"); err != nil {
		t.Fatalf("向 PTY master 写入失败: %v", err)
	}
	readCtx, cancelRead := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelRead()
	n, err := cr.ReadContext(readCtx, buf[:])
	if err != nil {
		t.Fatalf("ReadContext 读取 PTY 真实字节失败: %v", err)
	}
	if !strings.Contains(string(buf[:n]), "hello-pty") {
		t.Fatalf("PTY 读出内容异常: got=%q, 期望包含 hello-pty", string(buf[:n]))
	}
}

func verifyLinuxWrapCancelablePassthrough(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, slave := openLinuxPTYPair(t)
	_, otherSlave := openLinuxPTYPair(t)
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() { _ = rPipe.Close(); _ = wPipe.Close() }()

	ptyTerm, err := sys.NewFileTerminal(slave, slave)
	if err != nil {
		t.Fatalf("NewFileTerminal(slave) 失败: %v", err)
	}
	memSrc := strings.NewReader("memory-passthrough")
	assertVerbatimPassthrough(t, ptyTerm, memSrc, "strings.Reader", "memory-passthrough")
	assertVerbatimPassthrough(t, ptyTerm, rPipe, "unbound pipe", "")
	assertVerbatimPassthrough(t, ptyTerm, otherSlave, "other PTY", "")

	regFile, err := os.CreateTemp(t.TempDir(), "pty-regular-stdin-*")
	if err != nil {
		t.Fatalf("os.CreateTemp 失败: %v", err)
	}
	defer func() { _ = regFile.Close() }()
	if _, err := io.WriteString(regFile, "regular-disk-body"); err != nil {
		t.Fatalf("写入临时文件失败: %v", err)
	}
	if _, err := regFile.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("Seek 临时文件失败: %v", err)
	}
	regTerm, err := sys.NewFileTerminal(regFile, wPipe)
	if err != nil {
		t.Fatalf("NewFileTerminal(regularFile) 失败: %v", err)
	}
	assertVerbatimPassthrough(t, regTerm, regFile, "regular file inFile", "regular-disk-body")
}

func assertVerbatimPassthrough(t *testing.T, term *sys.Terminal, src io.Reader, label, wantBody string) {
	t.Helper()
	err := term.WrapCancelableStdin(context.Background(), src, func(stdin io.Reader) error {
		if stdin != src {
			t.Fatalf("%s 未原样透传: got=%T", label, stdin)
		}
		if wantBody == "" {
			return nil
		}
		raw, rErr := io.ReadAll(stdin)
		if rErr != nil || string(raw) != wantBody {
			t.Fatalf("%s 透传读出异常: raw=%q err=%v", label, string(raw), rErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WrapCancelableStdin(%s) 失败: %v", label, err)
	}
}

func verifyLinuxRealPTYTCKWrapCancelableStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	newPair := func(t *testing.T) (ports.TerminalPort, io.Reader) {
		t.Helper()
		_, slave := openLinuxPTYPair(t)
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe(out) 失败: %v", err)
		}
		t.Cleanup(func() {
			_ = outR.Close()
			_ = outW.Close()
		})
		term, err := sys.NewFileTerminal(slave, outW)
		if err != nil {
			t.Fatalf("NewFileTerminal(slave, pipeOut) 失败: %v", err)
		}
		return term, slave
	}
	tck.RunTerminalSuite(t, tck.TerminalFixture{
		NewTerminal: func(t *testing.T) ports.TerminalPort {
			term, _ := newPair(t)
			return term
		},
		NewCancelableStdinTerminal: newPair,
		ExpectInteractive:          false,
	})
}
