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

// blockingCloserContextReader 同时实现 ports.ContextReader 与 io.Closer：
// 用于验证 RelayPreparedStreamIO 仅凭作用域上下文取消唤醒 ReadContext，且绝不调用 Close() 破坏底层 stdin。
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

// gatedReader 等待前置就绪信号关闭后再读出载荷，避免并发调度下 stdout 抢先 EOF。
type gatedReader struct {
	ready <-chan struct{}
	inner *strings.Reader
}

func (g *gatedReader) Read(p []byte) (int, error) {
	<-g.ready
	return g.inner.Read(p)
}

// nonOwnedReadCloser 模拟非 *io.PipeReader 且非 ContextReader 的外部流（如重定向的 *os.File），
// 验证 RelayPreparedStreamIO 绝不擅自关闭调用方文件描述符。
type nonOwnedReadCloser struct {
	r      *strings.Reader
	closed atomic.Bool
}

func (r *nonOwnedReadCloser) Read(p []byte) (int, error) { return r.r.Read(p) }
func (r *nonOwnedReadCloser) Close() error               { r.closed.Store(true); return nil }

// TestRelayPreparedStreamIO_ContextReaderExitsWithoutClosingStdin 验证：
// 当 stdin 实现 ports.ContextReader（即使同时实现 io.Closer）时，远端退出后通过作用域取消唤醒 ReadContext，
// 零协程泄漏返回且绝不关闭 stdin。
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

// TestRelayPreparedStreamIO_NonOwnedReadCloserNotClosed 验证：
// 对非 *io.PipeReader、非 ContextReader 的外部 io.ReadCloser（如非 TTY os.Stdin），
// RelayPreparedStreamIO 读取至 EOF 后绝不调用其 Close()。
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
