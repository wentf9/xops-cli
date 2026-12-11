package sessrt

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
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

type blockingCloserContextReader struct {
	mu          sync.Mutex
	initial     []byte
	blocked     chan struct{}
	blockOnce   sync.Once
	ctxCanceled atomic.Bool
	closed      atomic.Bool
}

var (
	_ ports.ContextReader = (*blockingCloserContextReader)(nil)
	_ io.ReadCloser       = (*blockingCloserContextReader)(nil)
)

func (r *blockingCloserContextReader) Read(p []byte) (int, error) {
	return r.ReadContext(context.Background(), p)
}

func (r *blockingCloserContextReader) ReadContext(ctx context.Context, p []byte) (int, error) {
	r.mu.Lock()
	if len(r.initial) > 0 {
		n := copy(p, r.initial)
		r.initial = r.initial[n:]
		r.mu.Unlock()
		return n, nil
	}
	r.mu.Unlock()
	if r.blocked != nil {
		r.blockOnce.Do(func() { close(r.blocked) })
	}
	<-ctx.Done()
	r.ctxCanceled.Store(true)
	return 0, ctx.Err()
}

func (r *blockingCloserContextReader) Close() error {
	r.closed.Store(true)
	return nil
}

type gatedReader struct {
	ready <-chan struct{}
	inner *strings.Reader
}

func (g *gatedReader) Read(p []byte) (int, error) {
	<-g.ready
	return g.inner.Read(p)
}

type nonOwnedReadCloser struct {
	r      *strings.Reader
	closed atomic.Bool
}

func (r *nonOwnedReadCloser) Read(p []byte) (int, error) { return r.r.Read(p) }
func (r *nonOwnedReadCloser) Close() error               { r.closed.Store(true); return nil }

func TestRelayPreparedStreamIO_ContextReaderExitsWithoutClosingStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	blockedCh := make(chan struct{})
	stdinCR := &blockingCloserContextReader{initial: []byte("tty-in\n"), blocked: blockedCh}
	stream := newFakePreparedStream("remote-out\n", "remote-err\n")
	stream.stdout = &gatedReader{ready: blockedCh, inner: strings.NewReader("remote-out\n")}
	var gotIn bytes.Buffer
	var outBuf, errBuf bytes.Buffer
	if err := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			_, _ = io.Copy(&gotIn, stream.stdinR)
			return nil
		}); err != nil {
			return err
		}
		return RelayPreparedStreamIO(wCtx, stream, stdinCR, &outBuf, &errBuf, nil, nil)
	}); err != nil {
		t.Fatalf("RelayPreparedStreamIO(ContextReader) 期望无错，实际=%v", err)
	}
	if gotIn.String() != "tty-in\n" || outBuf.String() != "remote-out\n" || errBuf.String() != "remote-err\n" {
		t.Fatalf("流内容不匹配: stdin=%q stdout=%q stderr=%q", gotIn.String(), outBuf.String(), errBuf.String())
	}
	if !stdinCR.ctxCanceled.Load() {
		t.Fatal("远端退出后必须经 wCtx 取消唤醒 ContextReader.ReadContext")
	}
	if stdinCR.closed.Load() {
		t.Fatal("RelayPreparedStreamIO 严禁关闭实现 ports.ContextReader 的 stdin")
	}
}

func TestRelayPreparedStreamIO_NonOwnedReadCloserNotClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	src := &nonOwnedReadCloser{r: strings.NewReader("payload\n")}
	stream := newFakePreparedStream("ok-out\n", "")
	var outBuf bytes.Buffer
	if err := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			_, _ = io.Copy(io.Discard, stream.stdinR)
			return nil
		}); err != nil {
			return err
		}
		return RelayPreparedStreamIO(wCtx, stream, src, &outBuf, nil, nil, nil)
	}); err != nil {
		t.Fatalf("RelayPreparedStreamIO(non-owned ReadCloser) 失败: %v", err)
	}
	if src.closed.Load() {
		t.Fatal("RelayPreparedStreamIO 严禁关闭非 *io.PipeReader 外部 io.ReadCloser")
	}
}
