package sessrt

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/ports"
)

type fakePreparedStream struct {
	stdinW  *io.PipeWriter
	stdinR  *io.PipeReader
	stdout  io.Reader
	stderr  io.Reader
	hupSent atomic.Bool
}

func newFakePreparedStream(stdoutText, stderrText string) *fakePreparedStream {
	pr, pw := io.Pipe()
	return &fakePreparedStream{
		stdinR: pr,
		stdinW: pw,
		stdout: strings.NewReader(stdoutText),
		stderr: strings.NewReader(stderrText),
	}
}

func (f *fakePreparedStream) Stdin() io.WriteCloser                               { return f.stdinW }
func (f *fakePreparedStream) Stdout() io.Reader                                   { return f.stdout }
func (f *fakePreparedStream) Stderr() io.Reader                                   { return f.stderr }
func (f *fakePreparedStream) ResizePTY(context.Context, ports.TerminalSize) error { return nil }
func (f *fakePreparedStream) Signal(_ context.Context, sig string) error {
	if sig == "HUP" {
		f.hupSent.Store(true)
	}
	return nil
}
func (f *fakePreparedStream) Wait(context.Context) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

// TestP2Fix_RelayPreparedStreamIO_OpenPipeStdinDoesNotDeadlockOnRemoteEOF 验证：
// 当 stdin 为永不关闭的打开 *io.PipeReader 且远端 stdout 正常 EOF 退出时，
// RelayPreparedStreamIO 必须在 stdout/stderr 排空后主动中止 stdin 泵并在超时内无泄漏返回。
func TestP2Fix_RelayPreparedStreamIO_OpenPipeStdinDoesNotDeadlockOnRemoteEOF(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	stdinR, stdinW := io.Pipe()
	defer func() { _ = stdinW.Close() }()

	stream := newFakePreparedStream("hello-out\n", "hello-err\n")
	defer func() { _ = stream.stdinR.Close() }()

	var outBuf, errBuf bytes.Buffer
	if err := RelayPreparedStreamIO(ctx, stream, stdinR, &outBuf, &errBuf, nil, nil); err != nil {
		t.Fatalf("RelayPreparedStreamIO 期望无错返回，实际=%v", err)
	}
	if outBuf.String() != "hello-out\n" || errBuf.String() != "hello-err\n" {
		t.Fatalf("输出不匹配: stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}
}
