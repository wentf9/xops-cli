package priv

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// 编译期接口断言：确保 *Escalator 严格满足 ports.PrivilegedStreamPort 渐进扩展契约（ADR-020）。
var _ ports.PrivilegedStreamPort = (*Escalator)(nil)

// WithPrivilegedStream 实现 ports.PrivilegedStreamPort（仅方法级 //xops:syncclosure + 参数级 //xops:borrowed，
// 严禁方法级 //xops:borrowed）：在调用方同步协程内完成随机令牌/就绪帧提权握手，随即经同步回调向调用方交付
// 退出即吊销的 PrivilegedStreamHandle，并保证就绪后任何中止返回不可重试的 *execution.OutcomeUnknown。
//
//xops:syncclosure
func (e *Escalator) WithPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
	fn func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	if err := e.validateStreamCall(ctx, opener, req, password, streams, fn); err != nil {
		return nil, err
	}
	runCtx, cancel := applyOptionalStreamTimeout(ctx, req)
	defer cancel()

	customPromptRE, err := compileStreamPromptPattern(req)
	if err != nil {
		return nil, err
	}
	tokens, err := generateStreamTokens(e.entropy, req.Mode())
	if err != nil {
		return nil, err
	}
	wrappedPlan, err := buildStreamEscalationPlan(req, tokens)
	if err != nil {
		return nil, err
	}
	sess, err := opener.OpenSession(runCtx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()

	// 直接在调用方同步协程局部获取 (ports.RemoteSession).StdinPipe，确保 secrettaint 正向白名单精准溯源（0 nolint）。
	stdinPipe, err := sess.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdoutPipe, stderrPipe, err := claimOutputPipes(sess)
	if err != nil {
		return nil, err
	}
	startStreams := ports.ExecStreams{
		PTY:        streams.PTY,
		Env:        streams.Env,
		EscapeChar: streams.EscapeChar,
	}
	// 非 PTY SFTP 模式严禁携带 SSH Agent 转发（最小攻击面防线）。
	if req.Mode() != ports.PrivilegeStreamModeSFTPServer {
		startStreams.ForwardAgent = streams.ForwardAgent
	}
	if err := sess.Start(runCtx, wrappedPlan, startStreams); err != nil {
		return nil, err
	}

	state := newStreamHandshakeState(req, tokens, customPromptRE)
	writeSecret := func() error {
		return password.Use(func(plain []byte) error {
			line := make([]byte, len(plain)+1)
			defer clear(line)
			copy(line, plain)
			line[len(plain)] = '\n'
			_, wErr := stdinPipe.Write(line)
			return wErr
		})
	}
	return e.driveStreamLifecycle(runCtx, sess, stdinPipe, stdoutPipe, stderrPipe, req, password != nil, state, writeSecret, fn)
}

func (e *Escalator) validateStreamCall(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
	fn func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) error {
	if e == nil || !e.valid {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "Escalator"))
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	if opener == nil || !req.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_stream_request"))
	}
	if password != nil && !password.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "password_box"))
	}
	if ptyReq, ok := streams.PTY.Get(); ok && !ptyReq.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PTYRequest"))
	}
	return validateStreamRequestMode(req, streams)
}

func applyOptionalStreamTimeout(ctx context.Context, req ports.PrivilegeStreamRequest) (context.Context, context.CancelFunc) {
	var chosen time.Duration
	if d, ok := req.Timeout().Get(); ok && d.IsPositive() {
		chosen = d.Std()
	}
	if cmd, ok := req.Command().Get(); ok {
		if d, hasT := cmd.Timeout().Get(); hasT && d.IsPositive() && (chosen == 0 || d.Std() < chosen) {
			chosen = d.Std()
		}
	}
	if chosen > 0 {
		return context.WithTimeout(ctx, chosen)
	}
	return context.WithCancel(ctx)
}

// driveStreamLifecycle 在 conc.RunWait 监管下先完成同步提权握手，再移交可吊销流句柄至 fn，
// 退出回调后立即置位 revoked、关闭会话与管道并确定性汇合所有后台协程（0 goleak）。
//
//xops:syncclosure
func (e *Escalator) driveStreamLifecycle(
	runCtx context.Context,
	sess ports.RemoteSession,
	stdinPipe io.WriteCloser,
	stdoutPipe, stderrPipe io.Reader,
	req ports.PrivilegeStreamRequest,
	hasSecret bool,
	state *streamHandshakeState,
	writeSecret func() error,
	fn func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	waitHolder := newStreamWaitHolder()
	stdoutDone := make(chan struct{})
	var stderrDone chan struct{}
	var errPipeR *io.PipeReader
	var errPipeW *io.PipeWriter
	if req.Mode() == ports.PrivilegeStreamModeSFTPServer {
		stderrDone = make(chan struct{})
		errPipeR, errPipeW = io.Pipe()
		defer func() { _ = errPipeR.Close() }()
	}

	ioCtx, cancelIO := context.WithCancel(runCtx)
	defer cancelIO()
	waitCtx, cancelWait := context.WithCancel(runCtx)
	defer cancelWait()
	fnDone := make(chan struct{})
	var fnDoneOnce sync.Once
	markFnDone := func() { fnDoneOnce.Do(func() { close(fnDone) }) }

	abortSession := func() {
		markFnDone()
		cancelIO()
		cancelWait()
		if errPipeR != nil {
			_ = errPipeR.Close()
		}
		_ = stdinPipe.Close()
		_ = sess.Close()
	}

	var (
		sentAttempts  int
		hsErr         error
		cbErr         error
		exitedBeforeT bool
	)
	nurseryErr := conc.RunWait(runCtx, func(nCtx context.Context, n *conc.Nursery) error {
		defer abortSession()
		if err := spawnStreamWorkers(n, ioCtx, waitCtx, sess, stdoutPipe, stderrPipe, errPipeW, state, stdoutDone, stderrDone, waitHolder, fnDone); err != nil {
			return err
		}
		sentAttempts, hsErr = e.awaitStreamHandshakeOnCaller(nCtx, req, hasSecret, state, stdoutDone, stderrDone, writeSecret)
		if hsErr != nil {
			return nil
		}
		handoverStderr := stderrPipe
		if errPipeR != nil {
			handoverStderr = errPipeR
		}
		handle := newPrivStreamHandle(sess, stdinPipe, spliceStdoutReader(state.takeStdoutTail(), stdoutPipe), handoverStderr, waitHolder)
		cbErr = invokeStreamCallback(nCtx, handle, fn)
		exitedBeforeT = waitHolder.isDone()
		return nil
	})
	return finalizeStreamResult(runCtx, req, state, sentAttempts, hsErr, cbErr, nurseryErr, exitedBeforeT, waitHolder)
}

func spawnStreamWorkers(
	n *conc.Nursery,
	ioCtx, waitCtx context.Context,
	sess ports.RemoteSession,
	stdoutPipe, stderrPipe io.Reader,
	errPipeW *io.PipeWriter,
	state *streamHandshakeState,
	stdoutDone, stderrDone chan struct{},
	waitHolder *streamWaitHolder,
	fnDone <-chan struct{},
) error {
	if err := n.Go(func(context.Context) error {
		defer close(stdoutDone)
		if state.mode == ports.PrivilegeStreamModeSFTPServer {
			return runSFTPStdoutHandshakeScanner(ioCtx, stdoutPipe, state)
		}
		return runPTYHandshakeScanner(ioCtx, stdoutPipe, state)
	}); err != nil {
		close(stdoutDone)
		if stderrDone != nil {
			close(stderrDone)
		}
		if errPipeW != nil {
			_ = errPipeW.Close()
		}
		waitHolder.finish(nil, err)
		return err
	}
	if stderrDone != nil {
		if err := n.Go(func(context.Context) error {
			defer close(stderrDone)
			return runSFTPSingleStderrPump(ioCtx, stderrPipe, errPipeW, state)
		}); err != nil {
			close(stderrDone)
			_ = errPipeW.Close()
			waitHolder.finish(nil, err)
			return err
		}
	}
	if err := n.Go(func(context.Context) error {
		out, wErr := sess.Wait(waitCtx)
		waitHolder.finish(out, wErr)
		return nil
	}); err != nil {
		waitHolder.finish(nil, err)
		return err
	}
	// 上下文取消看门狗：一旦 runCtx 取消或超时，立即关闭会话解除回调内阻塞读/写（O(1) 防黑洞）。
	return n.Go(func(nCtx context.Context) error {
		select {
		case <-nCtx.Done():
			_ = sess.Close()
		case <-fnDone:
		}
		return nil
	})
}

// invokeStreamCallback 同步调用上层流回调，确保 panic 或正常返回均先由外层统一吊销句柄。
//
//xops:syncclosure
func invokeStreamCallback(
	ctx context.Context,
	handle *privStreamHandle,
	fn func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) error {
	defer handle.revoke()
	return fn(ctx, handle)
}

func spliceStdoutReader(tail []byte, stdoutPipe io.Reader) io.Reader {
	if len(tail) == 0 {
		return stdoutPipe
	}
	return io.MultiReader(bytes.NewReader(tail), stdoutPipe)
}

func finalizeStreamResult(
	runCtx context.Context,
	req ports.PrivilegeStreamRequest,
	state *streamHandshakeState,
	sentAttempts int,
	hsErr, cbErr, nurseryErr error,
	exitedBeforeTeardown bool,
	waitHolder *streamWaitHolder,
) (execution.ExecutionOutcome, error) {
	waitOut, waitErr := waitHolder.result()
	if !state.readyFlag.Load() {
		rawErr := hsErr
		if rawErr == nil || (runCtx.Err() == nil && nurseryErr != nil && errors.Is(rawErr, context.Canceled)) {
			rawErr = firstNonNilErr(nurseryErr, hsErr, waitErr)
		}
		return nil, classifyStreamHandshakeErr(runCtx, req, state, sentAttempts, firstNonNilErr(rawErr, waitErr, errStreamReadyNotFound))
	}
	return finalizePostReadyStreamResult(runCtx, cbErr, exitedBeforeTeardown, waitOut, waitErr)
}

func finalizePostReadyStreamResult(
	runCtx context.Context,
	cbErr error,
	exitedBeforeTeardown bool,
	waitOut execution.ExecutionOutcome,
	waitErr error,
) (execution.ExecutionOutcome, error) {
	if ctxErr := runCtx.Err(); ctxErr != nil {
		return synthesizePostReadyUnknown(ctxErr), ctxErr
	}
	validWaitOut := waitOut != nil && waitOut.IsValid()
	if cbErr != nil {
		if exitedBeforeTeardown && validWaitOut {
			return waitOut, cbErr
		}
		return synthesizePostReadyUnknown(cbErr), cbErr
	}
	if exitedBeforeTeardown && validWaitOut {
		return waitOut, waitErr
	}
	if validWaitOut && waitErr == nil {
		return waitOut, nil
	}
	if exitedBeforeTeardown && waitErr != nil {
		return synthesizePostReadyUnknown(waitErr), waitErr
	}
	out, _ := execution.NewOutcomeUnknown(execution.ExecPhaseCanceled, "priv_stream_closed_by_callback", "privileged stream closed on callback exit")
	return out, nil
}
