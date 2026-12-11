package sys_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"go.uber.org/goleak"
)

var (
	_ ports.Clock               = (*sys.SystemClock)(nil)
	_ ports.Entropy             = (*sys.CryptoEntropy)(nil)
	_ ports.EnvPort             = (*sys.SystemEnv)(nil)
	_ ports.ProcessPort         = (*sys.SystemProcess)(nil)
	_ ports.TerminalPort        = (*sys.Terminal)(nil)
	_ ports.NativeTTYFDProvider = (*sys.Terminal)(nil)
)

const (
	helperEnvModeKey = "XOPS_SYS_TEST_HELPER_MODE"
	helperReadyKey   = "XOPS_SYS_TEST_READY_FILE"
)

func TestHelperProcess(t *testing.T) {
	mode := os.Getenv(helperEnvModeKey)
	if mode == "" {
		return
	}
	switch mode {
	case "echo":
		_, _ = io.Copy(os.Stdout, os.Stdin)
		os.Exit(0)
	case "fail":
		_, _ = io.WriteString(os.Stderr, "helper-nonzero")
		os.Exit(7)
	case "stdio":
		runHelperStdioEcho()
	case "flood":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("A"), 2048))
		os.Exit(0)
	case "grandchild-hold":
		runHelperGrandchildHold()
	case "hold-stdout":
		runHelperHoldStdout()
	case "detached-noninteractive":
		runHelperDetachedChild(false)
	case "detached-interactive":
		runHelperDetachedChild(true)
	case "detached-crash":
		os.Exit(9)
	case "detached-hang":
		waitHelperUntilKilled()
	default:
		os.Exit(2)
	}
}

func waitHelperUntilKilled() {
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	<-timer.C
}

func runHelperStdioEcho() {
	buf := make([]byte, 4096)
	for {
		n, err := os.Stdin.Read(buf)
		if n > 0 {
			_, _ = os.Stdout.Write(buf[:n])
		}
		if err != nil {
			os.Exit(0)
		}
	}
}

func runHelperHoldStdout() {
	_, _ = io.WriteString(os.Stdout, "GRANDCHILD-READY\n")
	if p := os.Getenv(helperReadyKey); p != "" {
		_ = os.WriteFile(p, []byte("ready"), 0o600)
	}
	waitHelperUntilKilled()
}

func runHelperGrandchildHold() {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(3)
	}
	sub := exec.Command(exe, "-test.run=^TestHelperProcess$")
	sub.Env = append(os.Environ(), helperEnvModeKey+"=hold-stdout")
	sub.Stdout = os.Stdout
	sub.Stderr = os.Stderr
	if err := sub.Start(); err != nil {
		os.Exit(5)
	}
	_ = sub.Wait()
	os.Exit(0)
}

func mustHelperSpec(t *testing.T, mode string, maxOut algebraic.Option[uint64]) ports.ProcessSpec {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable 失败: %v", err)
	}
	spec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        exe,
		Args:           []string{"-test.run=^TestHelperProcess$"},
		Env:            map[string]string{helperEnvModeKey: mode},
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		t.Fatalf("NewProcessSpec(%q) 失败: %v", mode, err)
	}
	return spec
}

func TestTCKClockEntropyEnvProcess(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("Clock", func(t *testing.T) {
		tck.RunClockSuite(t, tck.ClockFixture{
			NewClock:      func(*testing.T) ports.Clock { return sys.NewSystemClock() },
			SleepDuration: 15 * time.Millisecond,
		})
	})

	t.Run("Entropy", func(t *testing.T) {
		tck.RunEntropySuite(t, func(*testing.T) ports.Entropy { return sys.NewCryptoEntropy() })
	})

	t.Run("Env", func(t *testing.T) {
		t.Setenv("XOPS_TCK_ENV_KEY", "xops-env-val")
		tck.RunEnvSuite(t, tck.EnvFixture{
			NewEnv:         func(*testing.T) ports.EnvPort { return sys.NewSystemEnv() },
			KnownKey:       "XOPS_TCK_ENV_KEY",
			ExpectedValue:  "xops-env-val",
			MissingKey:     "XOPS_TCK_ENV_MISSING_KEY_NEVER_SET",
			ExpectIdentity: true,
		})
	})

	t.Run("Process", func(t *testing.T) {
		tck.RunProcessSuite(t, tck.ProcessFixture{
			NewProcess:    func(*testing.T) ports.ProcessPort { return sys.NewSystemProcess() },
			EchoSpec:      mustHelperSpec(t, "echo", algebraic.None[uint64]()),
			FailSpec:      mustHelperSpec(t, "fail", algebraic.None[uint64]()),
			DialStdioSpec: mustHelperSpec(t, "stdio", algebraic.None[uint64]()),
		})
	})
}

func TestProcessOutputTruncation(t *testing.T) {
	defer goleak.VerifyNone(t)
	proc := sys.NewSystemProcess()
	spec := mustHelperSpec(t, "flood", algebraic.Some(uint64(128)))
	res, err := proc.Run(context.Background(), spec, nil)
	if err != nil {
		t.Fatalf("Process.Run(flood) 失败: %v", err)
	}
	if !res.Succeeded() || !res.Truncated() || len(res.Stdout()) != 128 {
		t.Fatalf("截断结果异常: ok=%v trunc=%v len=%d", res.Succeeded(), res.Truncated(), len(res.Stdout()))
	}
}

func TestProcessRunCancelWithPipeHoldingGrandchild(t *testing.T) {
	defer goleak.VerifyNone(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable 失败: %v", err)
	}
	readyPath := filepath.Join(t.TempDir(), "grandchild.ready")
	spec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command: exe,
		Args:    []string{"-test.run=^TestHelperProcess$"},
		Env: map[string]string{
			helperEnvModeKey: "grandchild-hold",
			helperReadyKey:   readyPath,
		},
	})
	if err != nil {
		t.Fatalf("NewProcessSpec 失败: %v", err)
	}

	proc := sys.NewSystemProcess()
	runCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var (
		runErr     error
		canceledAt time.Time
		returnedAt time.Time
		readySeen  bool
		waitDoneCh = make(chan struct{})
	)
	if err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			defer close(waitDoneCh)
			_, runErr = proc.Run(runCtx, spec, nil)
			returnedAt = time.Now()
			return nil
		}); gErr != nil {
			return gErr
		}
		return waitFileThenCancel(runCtx, waitDoneCh, readyPath, func() {
			readySeen = true
			canceledAt = time.Now()
			cancel()
		})
	}); err != nil {
		t.Fatalf("RunWait 失败: %v", err)
	}
	if !readySeen {
		t.Fatalf("孙进程未写出就绪信号即退出: runErr=%v", runErr)
	}
	if !errors.Is(runErr, context.Canceled) {
		t.Fatalf("Process.Run(grandchild-hold) = %v, 期望 context.Canceled", runErr)
	}
	if elapsed := returnedAt.Sub(canceledAt); elapsed > 5*time.Second {
		t.Fatalf("取消含孙进程子进程耗时过长 (%v)，疑似管道句柄未及时回收", elapsed)
	}
}

func waitFileThenCancel(ctx context.Context, done <-chan struct{}, path string, onReady func()) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			onReady()
			return nil
		}
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func TestProcessDialStdioSurvivesDialContextCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	proc := sys.NewSystemProcess()
	dialCtx, cancel := context.WithCancel(context.Background())
	conn, err := proc.DialStdio(dialCtx, mustHelperSpec(t, "stdio", algebraic.None[uint64]()))
	if err != nil {
		cancel()
		t.Fatalf("DialStdio 失败: %v", err)
	}
	defer func() { _ = conn.Close() }()

	cancel()
	msg := []byte("alive-after-dial-cancel")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("dialCtx 取消后 Write 失败: %v", err)
	}
	reply := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("dialCtx 取消后 Read 失败: %v", err)
	}
	if !bytes.Equal(reply, msg) {
		t.Fatalf("回显失配: got=%q want=%q", string(reply), string(msg))
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("conn.Close 失败: %v", err)
	}
}

type blockingStreamReader struct {
	unblockCh chan struct{}
	once      sync.Once
}

func newBlockingStreamReader() *blockingStreamReader {
	return &blockingStreamReader{unblockCh: make(chan struct{})}
}

func (b *blockingStreamReader) Read([]byte) (int, error) {
	<-b.unblockCh
	return 0, io.EOF
}

func (b *blockingStreamReader) Unblock() {
	b.once.Do(func() { close(b.unblockCh) })
}

func TestTCKTerminalInteractiveAndNonInteractive(t *testing.T) {
	defer goleak.VerifyNone(t)

	szBase, err := ports.NewTerminalSize(100, 32)
	if err != nil {
		t.Fatalf("NewTerminalSize 失败: %v", err)
	}
	szResize, err := ports.NewTerminalSize(132, 43)
	if err != nil {
		t.Fatalf("NewTerminalSize(resize) 失败: %v", err)
	}

	t.Run("InteractiveStreamTCK", func(t *testing.T) {
		tck.RunTerminalSuite(t, tck.TerminalFixture{
			NewTerminal: func(t *testing.T) ports.TerminalPort {
				resizeCh := make(chan ports.TerminalSize, 2)
				resizeCh <- szResize
				close(resizeCh)
				var out bytes.Buffer
				term, tErr := sys.NewStreamTerminal(sys.StreamTerminalSpec{
					In:          strings.NewReader("local-input-ok"),
					Out:         &out,
					Interactive: true,
					SizeFn:      func() (ports.TerminalSize, error) { return szBase, nil },
					ResizeCh:    resizeCh,
				})
				if tErr != nil {
					t.Fatalf("NewStreamTerminal 失败: %v", tErr)
				}
				return term
			},
			NewBlockingInputTerminal: func(t *testing.T) ports.TerminalPort {
				blk := newBlockingStreamReader()
				var out bytes.Buffer
				term, tErr := sys.NewStreamTerminal(sys.StreamTerminalSpec{
					In:           blk,
					Out:          &out,
					Interactive:  true,
					SizeFn:       func() (ports.TerminalSize, error) { return szBase, nil },
					UnblockInput: blk.Unblock,
				})
				if tErr != nil {
					t.Fatalf("NewStreamTerminal(blocking) 失败: %v", tErr)
				}
				return term
			},
			NewCancelableStdinTerminal: func(t *testing.T) (ports.TerminalPort, io.Reader) {
				blk := newBlockingStreamReader()
				var out bytes.Buffer
				term, tErr := sys.NewStreamTerminal(sys.StreamTerminalSpec{
					In:           blk,
					Out:          &out,
					Interactive:  true,
					SizeFn:       func() (ports.TerminalSize, error) { return szBase, nil },
					UnblockInput: blk.Unblock,
				})
				if tErr != nil {
					t.Fatalf("NewStreamTerminal(cancelable-stdin) 失败: %v", tErr)
				}
				return term, blk
			},
			ExpectInteractive:     true,
			ExpectedRelayInput:    "local-input-ok",
			ExpectResizeCount:     1,
			VerifyConcurrentWrite: true,
		})
	})

	t.Run("NonInteractiveStreamTCK", func(t *testing.T) {
		tck.RunTerminalSuite(t, tck.TerminalFixture{
			NewTerminal: func(t *testing.T) ports.TerminalPort {
				term, tErr := sys.NewStreamTerminal(sys.StreamTerminalSpec{Interactive: false})
				if tErr != nil {
					t.Fatalf("NewStreamTerminal(non-interactive) 失败: %v", tErr)
				}
				return term
			},
			ExpectInteractive: false,
		})
	})

	t.Run("InputTTYOnlyStream", func(t *testing.T) {
		verifyInputTTYOnlyStreamTerminal(t, szBase)
	})
}

func verifyInputTTYOnlyStreamTerminal(t *testing.T, szBase ports.TerminalSize) {
	t.Helper()
	if _, err := sys.NewStreamTerminal(sys.StreamTerminalSpec{InputTTY: true}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("缺少 In/Out 的 InputTTY 流终端 = %v, 期望 ErrInvalidArgument", err)
	}
	blk := newBlockingStreamReader()
	var out bytes.Buffer
	term, err := sys.NewStreamTerminal(sys.StreamTerminalSpec{
		In:           blk,
		Out:          &out,
		Interactive:  false,
		InputTTY:     true,
		SizeFn:       func() (ports.TerminalSize, error) { return szBase, nil },
		UnblockInput: blk.Unblock,
	})
	if err != nil {
		t.Fatalf("NewStreamTerminal(InputTTY) 失败: %v", err)
	}
	if term.IsInteractive() || !term.IsInputTTY() {
		t.Fatalf("状态异常: IsInteractive=%v IsInputTTY=%v", term.IsInteractive(), term.IsInputTTY())
	}
	if _, err := term.Size(); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("仅 InputTTY 时 Size() = %v, 期望 ErrUnsupported", err)
	}
	gotSz, err := term.InputSize()
	if err != nil || !gotSz.Equal(szBase) {
		t.Fatalf("InputSize() = (%v, %v), 期望 %v", gotSz, err, szBase)
	}
	if err := term.WithRawTerminal(context.Background(), func(ports.TerminalHandle) error { return nil }); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("仅 InputTTY 时 WithRawTerminal = %v, 期望 ErrUnsupported", err)
	}
	if err := term.WithInputRawTerminal(context.Background(), func(h ports.TerminalHandle) error {
		hSz, sErr := h.Size()
		if sErr != nil || !hSz.Equal(szBase) {
			t.Fatalf("handle.Size() = (%v, %v), 期望 %v", hSz, sErr, szBase)
		}
		_, wErr := io.WriteString(h, "stream-ok")
		return wErr
	}); err != nil {
		t.Fatalf("WithInputRawTerminal(stream) 失败: %v", err)
	}
	if out.String() != "stream-ok" {
		t.Fatalf("stream out = %q, 期望 %q", out.String(), "stream-ok")
	}
	verifyInputTTYStreamWrapCancelable(t, term, blk)
}

func verifyInputTTYStreamWrapCancelable(t *testing.T, term *sys.Terminal, blk io.Reader) {
	t.Helper()
	if err := term.WrapCancelableStdin(context.Background(), blk, func(stdin io.Reader) error {
		cr, ok := stdin.(ports.ContextReader)
		if !ok {
			t.Fatalf("期望 ports.ContextReader, 实际=%T", stdin)
		}
		tCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		var b [4]byte
		_, rErr := cr.ReadContext(tCtx, b[:])
		if !errors.Is(rErr, context.DeadlineExceeded) {
			t.Fatalf("ReadContext(timeout) = %v, 期望 DeadlineExceeded", rErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("WrapCancelableStdin(InputTTY stream) 失败: %v", err)
	}
}

func TestZeroValuesFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zeroClk sys.SystemClock
	if !zeroClk.Now().IsZero() || zeroClk.Sleep(context.Background(), time.Millisecond) == nil {
		t.Fatal("零值 SystemClock 必须失败关闭")
	}
	var zeroEnt sys.CryptoEntropy
	var buf [8]byte
	if _, err := zeroEnt.Read(buf[:]); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 CryptoEntropy.Read = %v, 期望 ErrInvalidArgument", err)
	}
	var zeroEnv sys.SystemEnv
	if _, ok := zeroEnv.LookupEnv("PATH"); ok || zeroEnv.Environ() != nil {
		t.Fatal("零值 SystemEnv 必须失败关闭")
	}
	if _, err := zeroEnv.LookupLocalIdentity(); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 LookupLocalIdentity = %v, 期望 ErrInvalidArgument", err)
	}
	var zeroProc sys.SystemProcess
	if _, err := zeroProc.Run(context.Background(), mustHelperSpec(t, "echo", algebraic.None[uint64]()), nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 SystemProcess.Run = %v, 期望 ErrInvalidArgument", err)
	}
	assertZeroTerminalFailClosed(t)
	if _, err := zeroProc.LookPath("sh"); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 SystemProcess.LookPath = %v, 期望 ErrInvalidArgument", err)
	}
	assertOpenSSHCompatZeroValuesFailClosed(t)
}

func assertZeroTerminalFailClosed(t *testing.T) {
	t.Helper()
	var zeroTerm sys.Terminal
	if zeroTerm.IsInteractive() || zeroTerm.IsInputTTY() {
		t.Fatal("零值 Terminal.IsInteractive 与 IsInputTTY 必须为 false")
	}
	if _, err := zeroTerm.InputSize(); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Terminal.InputSize = %v, 期望 ErrInvalidArgument", err)
	}
	if err := zeroTerm.WithInputRawTerminal(context.Background(), func(ports.TerminalHandle) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Terminal.WithInputRawTerminal = %v, 期望 ErrInvalidArgument", err)
	}
	if v, err := zeroTerm.CanSuspendProcessGroup(); v != security.VerdictDeny || !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 CanSuspendProcessGroup = (%v, %v), 期望 (VerdictDeny, ErrInvalidArgument)", v, err)
	}
	if err := zeroTerm.WithNativeTTYFiles(context.Background(), func(_, _, _ *ports.NativeTTYFile) error { return nil }); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("零值 Terminal.WithNativeTTYFiles = %v, 期望 ErrUnsupported", err)
	}
	if err := zeroTerm.WrapCancelableStdin(context.Background(), strings.NewReader("x"), func(io.Reader) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Terminal.WrapCancelableStdin = %v, 期望 ErrInvalidArgument", err)
	}
}

func assertOpenSSHCompatZeroValuesFailClosed(t *testing.T) {
	t.Helper()
	var zeroSpawner sys.DetachedMuxSpawner
	if _, err := zeroSpawner.Spawn(context.Background(), sys.DetachedSpawnRequest{Payload: []byte(`{}`)}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 DetachedMuxSpawner.Spawn = %v, 期望 ErrInvalidArgument", err)
	}
	var zeroConn sys.DetachedHandshakeConn
	if _, err := zeroConn.ReadPayload(context.Background()); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 DetachedHandshakeConn.ReadPayload = %v, 期望 ErrInvalidArgument", err)
	}
	if err := zeroConn.WriteReceipt(context.Background(), []byte(`{}`)); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 DetachedHandshakeConn.WriteReceipt = %v, 期望 ErrInvalidArgument", err)
	}
	if zeroConn.PeerCred().IsValid() {
		t.Fatal("零值 DetachedHandshakeConn.PeerCred 必须无效")
	}
	var zeroDetach sys.DetachController
	if err := zeroDetach.PrepareInteractiveDetach(); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 DetachController.PrepareInteractiveDetach = %v, 期望 ErrInvalidArgument", err)
	}
	if err := zeroDetach.CompleteDetach(); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 DetachController.CompleteDetach = %v, 期望 ErrInvalidArgument", err)
	}
}

func TestWorkingDir_MatchesOSGetwd(t *testing.T) {
	defer goleak.VerifyNone(t)

	got, err := sys.WorkingDir()
	if err != nil {
		t.Fatalf("WorkingDir() error = %v", err)
	}
	want, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd() error = %v", err)
	}
	if filepath.Clean(got.String()) != filepath.Clean(want) {
		t.Fatalf("WorkingDir() = %q, want %q", got.String(), want)
	}
}
