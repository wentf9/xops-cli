//go:build unix

package sys_test

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"go.uber.org/goleak"
)

func TestUnixWrapCancelableStdinOSPipeRegularFileAndClosedFD(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("OSPipeReadCancelAndEOF", verifyUnixOSPipeCancelableStdin)
	t.Run("OSPipeTCKSuite", verifyUnixOSPipeTCKWrapCancelableStdin)
	t.Run("RegularDiskFilePassthrough", verifyUnixRegularDiskFilePassthrough)
	t.Run("ClosedFileImmediateErrClosed", verifyUnixClosedFileWrapCancelableStdin)
}

func verifyUnixOSPipeCancelableStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	inR, inW := mustPipePair(t)
	_, outW := mustPipePair(t)

	term, err := sys.NewFileTerminal(inR, outW)
	if err != nil {
		t.Fatalf("NewFileTerminal(pipe) 失败: %v", err)
	}
	if term.IsInteractive() {
		t.Fatal("OS 管道终端 IsInteractive 必须为 false")
	}

	err = term.WrapCancelableStdin(context.Background(), inR, func(stdin io.Reader) error {
		cr, ok := stdin.(ports.ContextReader)
		if !ok {
			t.Fatalf("绑定 OS 管道的 WrapCancelableStdin 须返回 ports.ContextReader, 实际=%T", stdin)
		}
		assertPipeReadCancelAndEOF(t, cr, inW)
		return nil
	})
	if err != nil {
		t.Fatalf("WrapCancelableStdin(OS pipe) 失败: %v", err)
	}
}

func assertPipeReadCancelAndEOF(t *testing.T, cr ports.ContextReader, inW *os.File) {
	t.Helper()
	if _, err := io.WriteString(inW, "piped-hello\n"); err != nil {
		t.Fatalf("向管道写端写入失败: %v", err)
	}
	assertReadContextEquals(t, cr, "piped-hello\n")

	cancelCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			var b [32]byte
			if _, rErr := cr.ReadContext(cancelCtx, b[:]); !errors.Is(rErr, context.Canceled) {
				return errors.New("expected context.Canceled on open OS pipe")
			}
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			timer := time.NewTimer(20 * time.Millisecond)
			defer timer.Stop()
			<-timer.C
			cancel()
			return nil
		})
	})
	if runErr != nil {
		t.Fatalf("打开写端管道 ctx 取消唤醒失败: %v", runErr)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("打开写端管道 ctx 取消耗时过长: %v", elapsed)
	}

	if _, err := io.WriteString(inW, "after-pipe-cancel"); err != nil {
		t.Fatalf("取消后向管道写入失败: %v", err)
	}
	assertReadContextEquals(t, cr, "after-pipe-cancel")
	if err := inW.Close(); err != nil {
		t.Fatalf("关闭管道写端失败: %v", err)
	}
	eofCtx, cancelEOF := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelEOF()
	var buf [16]byte
	if n, err := cr.ReadContext(eofCtx, buf[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("写端关闭后 ReadContext = (%d, %v), 期望 (0, io.EOF)", n, err)
	}
}

func assertReadContextEquals(t *testing.T, cr ports.ContextReader, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var buf [64]byte
	n, err := cr.ReadContext(ctx, buf[:])
	if err != nil || string(buf[:n]) != want {
		t.Fatalf("ReadContext = (%q, %v), 期望 (%q, nil)", string(buf[:n]), err, want)
	}
}

func verifyUnixOSPipeTCKWrapCancelableStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	newPair := func(t *testing.T) (ports.TerminalPort, io.Reader) {
		t.Helper()
		inR, _ := mustPipePair(t)
		_, outW := mustPipePair(t)
		term, err := sys.NewFileTerminal(inR, outW)
		if err != nil {
			t.Fatalf("NewFileTerminal(pipe) 失败: %v", err)
		}
		return term, inR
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

func verifyUnixRegularDiskFilePassthrough(t *testing.T) {
	defer goleak.VerifyNone(t)
	tmpFile, err := os.CreateTemp(t.TempDir(), "stdin-regular-*")
	if err != nil {
		t.Fatalf("os.CreateTemp 失败: %v", err)
	}
	defer func() { _ = tmpFile.Close() }()

	const want = "regular-disk-stdin-line\n"
	if _, err := io.WriteString(tmpFile, want); err != nil {
		t.Fatalf("写入临时磁盘文件失败: %v", err)
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("重置磁盘文件偏移失败: %v", err)
	}

	_, outW := mustPipePair(t)
	term, err := sys.NewFileTerminal(tmpFile, outW)
	if err != nil {
		t.Fatalf("NewFileTerminal(regularFile) 失败: %v", err)
	}
	err = term.WrapCancelableStdin(context.Background(), tmpFile, func(stdin io.Reader) error {
		if stdin != tmpFile {
			t.Fatalf("普通磁盘文件必须原样透传，实际=%T", stdin)
		}
		if _, isCR := stdin.(ports.ContextReader); isCR {
			t.Fatalf("普通磁盘文件不得实现或被包装为 ports.ContextReader: %T", stdin)
		}
		raw, rErr := io.ReadAll(stdin)
		if rErr != nil || string(raw) != want {
			t.Fatalf("普通磁盘文件透传读取 = (%q, %v), 期望 (%q, nil)", string(raw), rErr, want)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WrapCancelableStdin(regularFile) 失败: %v", err)
	}
}

func verifyUnixClosedFileWrapCancelableStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	inR, _ := mustPipePair(t)
	_, outW := mustPipePair(t)

	term, err := sys.NewFileTerminal(inR, outW)
	if err != nil {
		t.Fatalf("NewFileTerminal(pipe) 失败: %v", err)
	}

	err = term.WrapCancelableStdin(context.Background(), inR, func(stdin io.Reader) error {
		cr, ok := stdin.(ports.ContextReader)
		if !ok {
			t.Fatalf("期望 ports.ContextReader, 实际=%T", stdin)
		}
		if cErr := inR.Close(); cErr != nil {
			t.Fatalf("关闭管道读端失败: %v", cErr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		start := time.Now()
		var buf [16]byte
		if _, rErr := cr.ReadContext(ctx, buf[:]); !errors.Is(rErr, os.ErrClosed) {
			t.Fatalf("回调内关闭句柄后 ReadContext = %v, 期望 os.ErrClosed", rErr)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("已关闭句柄 ReadContext 耗时过长: %v", elapsed)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WrapCancelableStdin(close-inside) 失败: %v", err)
	}

	err = term.WrapCancelableStdin(context.Background(), inR, func(stdin io.Reader) error {
		if stdin != inR {
			t.Fatalf("已关闭句柄探测失败时应原样透传，实际=%T", stdin)
		}
		var buf [16]byte
		if _, rErr := stdin.Read(buf[:]); !errors.Is(rErr, os.ErrClosed) {
			t.Fatalf("已关闭句柄透传 Read = %v, 期望 os.ErrClosed", rErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WrapCancelableStdin(already-closed) 失败: %v", err)
	}
}

func mustPipePair(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	t.Cleanup(func() {
		_ = r.Close()
		_ = w.Close()
	})
	return r, w
}
