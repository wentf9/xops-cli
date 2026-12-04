package session_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

// recordingRunPrivEscalator 同时实现 PrivilegeEscalationPort 与 PrivilegedStreamPort：
// 记录 RunPrivileged 与 WithPrivilegedStream 调用次数及 PTY 决策，用于校验 Stdin==nil 绝不误入 Raw-TTY 流路径。
type recordingRunPrivEscalator struct {
	mu          sync.Mutex
	runCalls    int
	streamCalls int
	lastPTY     algebraic.Option[ports.PTYRequest]
	stdoutData  []byte
}

func (e *recordingRunPrivEscalator) RunPrivileged(
	_ context.Context,
	_ ports.SessionOpener,
	_ ports.PrivilegeRequest,
	//xops:borrowed
	_ *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	e.mu.Lock()
	e.runCalls++
	e.lastPTY = streams.PTY
	payload := bytes.Clone(e.stdoutData)
	e.mu.Unlock()
	if streams.Stdout != nil && len(payload) > 0 {
		_, _ = streams.Stdout.Write(payload)
	}
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

//xops:syncclosure
func (e *recordingRunPrivEscalator) WithPrivilegedStream(
	_ context.Context,
	//xops:borrowed
	_ ports.SessionOpener,
	_ ports.PrivilegeStreamRequest,
	//xops:borrowed
	_ *secret.SecretBox,
	_ ports.ExecStreams,
	_ func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	e.mu.Lock()
	e.streamCalls++
	e.mu.Unlock()
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

// deterministicEscapeEscalator 驱动可确定性收口的提权流：
// 支持按远端 stdin 收到指定标记或外部就绪通道关闭后释放 stdout EOF，零竞态校验转义字符与可取消 stdin。
type deterministicEscapeEscalator struct {
	mu               sync.Mutex
	stopOnStdinToken string
	waitBeforeEOF    <-chan struct{}
	outPayload       []byte
	receivedStdin    bytes.Buffer
	hupSent          atomic.Bool
	lastPTY          algebraic.Option[ports.PTYRequest]
}

func (*deterministicEscapeEscalator) RunPrivileged(
	context.Context, ports.SessionOpener, ports.PrivilegeRequest, *secret.SecretBox, ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	return nil, ports.ErrUnsupported
}

//xops:syncclosure
func (e *deterministicEscapeEscalator) WithPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	_ ports.PrivilegeStreamRequest,
	//xops:borrowed
	_ *secret.SecretBox,
	streams ports.ExecStreams,
	fn func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	e.mu.Lock()
	e.lastPTY = streams.PTY
	e.receivedStdin.Reset()
	payload := bytes.Clone(e.outPayload)
	token := e.stopOnStdinToken
	e.mu.Unlock()
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()
	h := &deterministicPrivStreamHandle{owner: e, token: token, closed: make(chan struct{})}
	var waitCh <-chan struct{} = h.closed
	if e.waitBeforeEOF != nil {
		waitCh = e.waitBeforeEOF
	}
	h.outR = &prefixThenBlockReader{prefix: bytes.NewReader(payload), waitCh: waitCh}
	defer h.closeAll()
	if cbErr := fn(ctx, h); cbErr != nil {
		return nil, cbErr
	}
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

type deterministicPrivStreamHandle struct {
	owner  *deterministicEscapeEscalator
	token  string
	outR   io.Reader
	closed chan struct{}
	once   sync.Once
}

func (h *deterministicPrivStreamHandle) closeAll() { h.once.Do(func() { close(h.closed) }) }

func (h *deterministicPrivStreamHandle) Write(p []byte) (int, error) {
	h.owner.mu.Lock()
	_, _ = h.owner.receivedStdin.Write(p)
	matched := h.token != "" && strings.Contains(h.owner.receivedStdin.String(), h.token)
	h.owner.mu.Unlock()
	if matched {
		h.closeAll()
	}
	return len(p), nil
}

func (h *deterministicPrivStreamHandle) Close() error          { return nil }
func (h *deterministicPrivStreamHandle) Stdin() io.WriteCloser { return h }
func (h *deterministicPrivStreamHandle) Stdout() io.Reader     { return h.outR }
func (h *deterministicPrivStreamHandle) Stderr() io.Reader     { return bytes.NewReader(nil) }
func (h *deterministicPrivStreamHandle) ResizePTY(context.Context, ports.TerminalSize) error {
	return nil
}
func (h *deterministicPrivStreamHandle) Signal(_ context.Context, sig string) error {
	if sig == "HUP" {
		h.owner.hupSent.Store(true)
	}
	h.closeAll()
	return nil
}
func (h *deterministicPrivStreamHandle) Wait(context.Context) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

// headlessCancelableTermPort 模拟 stdout 为管道（IsInteractive==false）但 stdin 为真实 TTY 的无头终端：
// WrapCancelableStdin 将 stdin 包装为可取消 ports.ContextReader 并记录关闭与取消状态，绝不进入 WithRawTerminal。
type headlessCancelableTermPort struct {
	rawCalls    atomic.Int32
	wrapCalls   atomic.Int32
	ctxCanceled atomic.Bool
	wrapClosed  atomic.Bool
	initialData []byte
	blockedCh   chan struct{}
	blockOnce   sync.Once
}

func (*headlessCancelableTermPort) IsInteractive() bool { return false }
func (*headlessCancelableTermPort) Size() (ports.TerminalSize, error) {
	return ports.NewTerminalSize(80, 24)
}
func (*headlessCancelableTermPort) CanSuspendProcessGroup() (security.Verdict, error) {
	return security.VerdictDeny, nil
}

//xops:syncclosure
//xops:borrowed
func (t *headlessCancelableTermPort) WithRawTerminal(context.Context, func(term ports.TerminalHandle) error) error {
	t.rawCalls.Add(1)
	return ports.ErrUnsupported
}

//xops:syncclosure
func (t *headlessCancelableTermPort) WrapCancelableStdin(ctx context.Context, src io.Reader, fn func(stdin io.Reader) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	t.wrapCalls.Add(1)
	if src == nil {
		return fn(nil)
	}
	wrapped := &headlessBlockingContextReader{owner: t, initial: bytes.Clone(t.initialData)}
	return fn(wrapped)
}

type headlessBlockingContextReader struct {
	owner   *headlessCancelableTermPort
	mu      sync.Mutex
	initial []byte
}

func (r *headlessBlockingContextReader) Read(p []byte) (int, error) {
	return r.ReadContext(context.Background(), p)
}

func (r *headlessBlockingContextReader) ReadContext(ctx context.Context, p []byte) (int, error) {
	r.mu.Lock()
	if len(r.initial) > 0 {
		n := copy(p, r.initial)
		r.initial = r.initial[n:]
		r.mu.Unlock()
		return n, nil
	}
	r.mu.Unlock()
	if r.owner.blockedCh != nil {
		r.owner.blockOnce.Do(func() { close(r.owner.blockedCh) })
	}
	<-ctx.Done()
	r.owner.ctxCanceled.Store(true)
	return 0, ctx.Err()
}

func (r *headlessBlockingContextReader) Close() error {
	r.owner.wrapClosed.Store(true)
	return nil
}

type spyRawStdinCloser struct {
	readCalls atomic.Int32
	closed    atomic.Bool
}

func (s *spyRawStdinCloser) Read([]byte) (int, error) { s.readCalls.Add(1); return 0, io.EOF }
func (s *spyRawStdinCloser) Close() error             { s.closed.Store(true); return nil }

// permDeniedSpillEscalator 模拟在 OnDemand 模式下首轮写入超阈值输出后返回不可重试 ErrPermissionDenied 的提权器。
type permDeniedSpillEscalator struct {
	calls   atomic.Int32
	payload []byte
}

func (e *permDeniedSpillEscalator) RunPrivileged(
	_ context.Context, _ ports.SessionOpener, _ ports.PrivilegeRequest, _ *secret.SecretBox, streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	e.calls.Add(1)
	if streams.Stdout != nil && len(e.payload) > 0 {
		_, _ = streams.Stdout.Write(e.payload)
	}
	return nil, domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied)
}

// countingOpenSessionDialer 包装 SimDialer 并精确计数池直连上的 OpenSession 调用次数，
// 用于验证 WithoutLeafControlPolicy 回退后不再执行冗余的 DirectTTY 探测。
type countingOpenSessionDialer struct {
	inner     *sim.SimDialer
	openCount atomic.Int32
}

func (d *countingOpenSessionDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, via ports.TransportConn) (ports.TransportConn, error) {
	conn, err := d.inner.DialHop(ctx, hop, dig, via)
	if err != nil {
		return nil, err
	}
	return &countingOpenSessionConn{TransportConn: conn, openCount: &d.openCount}, nil
}

type countingOpenSessionConn struct {
	ports.TransportConn
	openCount *atomic.Int32
}

func (c *countingOpenSessionConn) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	c.openCount.Add(1)
	return c.TransportConn.OpenSession(ctx)
}

// teardownErrPromptUI 在 PromptSecret 回调成功返回后再注入后置清理错误，
// 用于校验 ADR-016：escalate.go 与 priv_interactive.go 在 ErrFromAttempt==true 且已进入提权执行时，
// 必须保留 OutcomeCompleted（严禁覆写为 OutcomeNotStarted）同时忠实返回后置错误。
type teardownErrPromptUI struct {
	inner       ports.InteractionPort
	teardownErr error
}

func (u *teardownErrPromptUI) CanInteract() bool { return u.inner.CanInteract() }
func (u *teardownErrPromptUI) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	return u.inner.Confirm(ctx, req)
}
func (u *teardownErrPromptUI) PromptApproval(ctx context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	return u.inner.PromptApproval(ctx, env)
}
func (u *teardownErrPromptUI) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	return u.inner.PromptText(ctx, req)
}

//xops:syncclosure
//xops:borrowed
func (u *teardownErrPromptUI) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	if err := u.inner.PromptSecret(ctx, req, func(box *secret.SecretBox) error { return fn(box) }); err != nil {
		return err
	}
	return u.teardownErr
}

var (
	_ ports.PrivilegedStreamPort    = (*recordingRunPrivEscalator)(nil)
	_ ports.PrivilegedStreamPort    = (*deterministicEscapeEscalator)(nil)
	_ ports.TerminalPort            = (*headlessCancelableTermPort)(nil)
	_ ports.ContextReader           = (*headlessBlockingContextReader)(nil)
	_ io.ReadCloser                 = (*headlessBlockingContextReader)(nil)
	_ ports.PrivilegeEscalationPort = (*permDeniedSpillEscalator)(nil)
	_ ports.DialerPort              = (*countingOpenSessionDialer)(nil)
	_ ports.InteractionPort         = (*teardownErrPromptUI)(nil)
)
