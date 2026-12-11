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
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

const (
	procHelperModeKey  = "XOPS_PROC_TEST_HELPER_MODE"
	procHelperReadyKey = "XOPS_PROC_TEST_READY_FILE"
)

func TestProcHelperProcess(t *testing.T) {
	mode := os.Getenv(procHelperModeKey)
	if mode == "" {
		return
	}
	switch mode {
	case "echo":
		_, _ = io.Copy(os.Stdout, os.Stdin)
		os.Exit(0)
	case "flood":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("X"), 4096))
		_, _ = io.WriteString(os.Stderr, "err-stream")
		os.Exit(0)
	case "fail":
		_, _ = io.WriteString(os.Stderr, "boom")
		os.Exit(9)
	case "grandchild-hold":
		runProcHelperGrandchild()
	case "hold-stdout":
		runProcHelperHold()
	default:
		os.Exit(2)
	}
}

func runProcHelperHold() {
	_, _ = io.WriteString(os.Stdout, "READY\n")
	if p := os.Getenv(procHelperReadyKey); p != "" {
		_ = os.WriteFile(p, []byte("ok"), 0o600)
	}
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	<-timer.C
}

func runProcHelperGrandchild() {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(3)
	}
	sub := exec.Command(exe, "-test.run=^TestProcHelperProcess$")
	sub.Env = append(os.Environ(), procHelperModeKey+"=hold-stdout")
	sub.Stdout = os.Stdout
	sub.Stderr = os.Stderr
	if err := sub.Start(); err != nil {
		os.Exit(4)
	}
	_ = sub.Wait()
	os.Exit(0)
}

func mustProcHelperSpec(t *testing.T, mode string, maxOut algebraic.Option[uint64], extraEnv map[string]string) ports.ProcessSpec {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	env := map[string]string{procHelperModeKey: mode}
	for k, v := range extraEnv {
		env[k] = v
	}
	spec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        exe,
		Args:           []string{"-test.run=^TestProcHelperProcess$"},
		Env:            env,
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		t.Fatalf("NewProcessSpec(%q): %v", mode, err)
	}
	return spec
}

func TestSystemProcess_RunInteractive_StreamingNoTruncationAndDefaults(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	p := sys.NewSystemProcess()

	floodSpec := mustProcHelperSpec(t, "flood", algebraic.Some(uint64(128)), nil)
	var outBuf, errBuf bytes.Buffer
	st, err := p.RunInteractive(ctx, floodSpec, ports.InteractiveProcessIO{
		Stdout: &outBuf,
		Stderr: &errBuf,
	})
	if err != nil {
		t.Fatalf("RunInteractive(flood): %v", err)
	}
	if !st.IsSuccess() || outBuf.Len() != 4096 || errBuf.String() != "err-stream" {
		t.Fatalf("流式直通结果不符: ok=%v outLen=%d stderr=%q", st.IsSuccess(), outBuf.Len(), errBuf.String())
	}

	echoSpec := mustProcHelperSpec(t, "echo", algebraic.None[uint64](), nil)
	outBuf.Reset()
	st, err = p.RunInteractive(ctx, echoSpec, ports.InteractiveProcessIO{
		Stdin:  strings.NewReader("interactive-payload\n"),
		Stdout: &outBuf,
	})
	if err != nil || !st.IsSuccess() || outBuf.String() != "interactive-payload\n" {
		t.Fatalf("双向流式 echo 失败: st=%v err=%v out=%q", st, err, outBuf.String())
	}
	st, err = p.RunInteractive(ctx, echoSpec, ports.InteractiveProcessIO{})
	if err != nil || !st.IsSuccess() {
		t.Fatalf("全零 InteractiveProcessIO 应安全收敛: st=%v err=%v", st, err)
	}

	failSpec := mustProcHelperSpec(t, "fail", algebraic.None[uint64](), nil)
	errBuf.Reset()
	st, err = p.RunInteractive(ctx, failSpec, ports.InteractiveProcessIO{Stderr: &errBuf})
	if err != nil || st == nil || st.IsSuccess() || errBuf.String() != "boom" {
		t.Fatalf("非零退出码结果异常: st=%v err=%v stderr=%q", st, err, errBuf.String())
	}
}

func TestSystemProcess_RunInteractive_GuardsAndGrandchildCancelCleanup(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	p := sys.NewSystemProcess()
	echoSpec := mustProcHelperSpec(t, "echo", algebraic.None[uint64](), nil)

	var zeroProc sys.SystemProcess
	if _, err := zeroProc.RunInteractive(ctx, echoSpec, ports.InteractiveProcessIO{}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 SystemProcess 期望 ErrInvalidArgument，实际 %v", err)
	}
	var nilCtx context.Context
	if _, err := p.RunInteractive(nilCtx, echoSpec, ports.InteractiveProcessIO{}); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx 期望 ErrNilContext，实际 %v", err)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.RunInteractive(canceledCtx, echoSpec, ports.InteractiveProcessIO{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 期望 context.Canceled，实际 %v", err)
	}
	var invalidSpec ports.ProcessSpec
	if _, err := p.RunInteractive(ctx, invalidSpec, ports.InteractiveProcessIO{}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("无效 ProcessSpec 期望 ErrInvalidArgument，实际 %v", err)
	}

	readyPath := filepath.Join(t.TempDir(), "ready.flag")
	holdSpec := mustProcHelperSpec(t, "grandchild-hold", algebraic.None[uint64](), map[string]string{
		procHelperReadyKey: readyPath,
	})
	runCtx, runCancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer runCancel()
	start := time.Now()
	_, err := p.RunInteractive(runCtx, holdSpec, ports.InteractiveProcessIO{
		Stdout: io.Discard,
		Stderr: io.Discard,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("超时取消期望 DeadlineExceeded，实际 %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("取消孙进程树耗时长达 %v，进程树回收未生效", elapsed)
	}
}
