package priv

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

var _ ports.PrivilegedStreamPort = (*Escalator)(nil)

func (e *Escalator) OpenPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
) (ports.OwnedPrivilegedStream, error) {
	if err := e.validateOpenStreamCall(ctx, opener, req, password, streams); err != nil {
		return nil, err
	}
	hsCtx, cancelHS := applyOptionalStreamTimeout(ctx, req)
	defer cancelHS()
	owned, err := e.openPrivilegedStream(hsCtx, opener, req, password, streams)
	if err != nil {
		return nil, err
	}
	return owned, nil
}

// WithPrivilegedStream 须用方法级 //xops:syncclosure + 参数级 //xops:borrowed（严禁方法级 //xops:borrowed），就绪后中止恒返不可重试 OutcomeUnknown。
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

	owned, err := e.openPrivilegedStream(runCtx, opener, req, password, streams)
	if err != nil {
		return nil, err
	}
	defer func() { _ = owned.Close() }()

	fnDone := make(chan struct{})
	var cbErr error
	var exitedBeforeT bool
	_ = conc.RunWait(runCtx, func(nCtx context.Context, n *conc.Nursery) error {
		_ = n.Go(func(wCtx context.Context) error {
			select {
			case <-wCtx.Done():
				owned.abortSession()
			case <-fnDone:
			}
			return nil
		})
		defer close(fnDone)
		cbErr = invokeStreamCallback(nCtx, owned.privStreamHandle, fn)
		exitedBeforeT = owned.waitHolder.isDone()
		return nil
	})
	_ = owned.Close()
	waitOut, waitErr := owned.waitHolder.result()
	return finalizePostReadyStreamResult(runCtx, cbErr, exitedBeforeT, waitOut, waitErr)
}

type startedPrivSession struct {
	sess       ports.RemoteSession
	stdoutPipe io.Reader
	stderrPipe io.Reader
	state      *streamHandshakeState
	lifeCtx    context.Context
	cancelLife context.CancelFunc
}

type streamFinishSpec struct {
	started   startedPrivSession
	stdinPipe io.WriteCloser
	req       ports.PrivilegeStreamRequest
	hasSecret bool
	onReady   func(secretSubmitted bool)
}

type streamBootstrap struct {
	started        startedPrivSession
	nursery        *conc.Nursery
	errPipeW       *io.PipeWriter
	stdoutDone     chan struct{}
	stderrDone     chan struct{}
	waitHolder     *streamWaitHolder
	hsDone         chan struct{}
	hsWatchdogDone chan struct{}
	hsEnded        atomic.Bool
	hsAborted      atomic.Bool
}

func (e *Escalator) openPrivilegedStream(
	hsCtx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
) (*ownedPrivStream, error) {
	started, stdinPipe, err := e.startPrivilegedSession(hsCtx, opener, req, streams)
	if err != nil {
		return nil, err
	}
	// 在持有 stdinPipe 的同作用域闭合 writeSecret，确保 secrettaint 溯源至 (ports.RemoteSession).StdinPipe。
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
	return e.finishOpenPrivilegedStream(hsCtx, streamFinishSpec{
		started:   started,
		stdinPipe: stdinPipe,
		req:       req,
		hasSecret: password != nil,
		onReady:   streams.OnPrivilegeReady,
	}, writeSecret)
}

func (e *Escalator) startPrivilegedSession(
	hsCtx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	streams ports.ExecStreams,
) (startedPrivSession, io.WriteCloser, error) {
	customPromptRE, err := compileStreamPromptPattern(req)
	if err != nil {
		return startedPrivSession{}, nil, err
	}
	tokens, err := generateStreamTokens(e.entropy, req.Mode())
	if err != nil {
		return startedPrivSession{}, nil, err
	}
	wrappedPlan, err := buildStreamEscalationPlan(req, tokens)
	if err != nil {
		return startedPrivSession{}, nil, err
	}
	sess, err := opener.OpenSession(hsCtx)
	if err != nil {
		return startedPrivSession{}, nil, err
	}
	stdinPipe, stdoutPipe, stderrPipe, err := claimSessionPipes(sess)
	if err != nil {
		_ = sess.Close()
		return startedPrivSession{}, nil, err
	}
	lifeCtx, cancelLife := context.WithCancel(context.Background())
	if err := startStreamSessionGuarded(hsCtx, lifeCtx, cancelLife, sess, req, wrappedPlan, streams); err != nil {
		cancelLife()
		_ = stdinPipe.Close()
		_ = sess.Close()
		return startedPrivSession{}, nil, err
	}
	return startedPrivSession{
		sess:       sess,
		stdoutPipe: stdoutPipe,
		stderrPipe: stderrPipe,
		state:      newStreamHandshakeState(req, tokens, customPromptRE),
		lifeCtx:    lifeCtx,
		cancelLife: cancelLife,
	}, stdinPipe, nil
}

func startStreamSessionGuarded(
	hsCtx, lifeCtx context.Context,
	cancelLife context.CancelFunc,
	sess ports.RemoteSession,
	req ports.PrivilegeStreamRequest,
	wrappedPlan execution.CommandPlan,
	streams ports.ExecStreams,
) error {
	abortDone := make(chan struct{})
	stopAbort := context.AfterFunc(hsCtx, func() {
		defer close(abortDone)
		cancelLife()
		_ = sess.Close()
	})
	startErr := startStreamSession(lifeCtx, sess, req, wrappedPlan, streams)
	if !stopAbort() {
		<-abortDone
		if hsErr := hsCtx.Err(); hsErr != nil {
			return hsErr
		}
	}
	return startErr
}

func claimSessionPipes(sess ports.RemoteSession) (io.WriteCloser, io.Reader, io.Reader, error) {
	stdinPipe, err := sess.StdinPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	stdoutPipe, stderrPipe, err := claimOutputPipes(sess)
	if err != nil {
		_ = stdinPipe.Close()
		return nil, nil, nil, err
	}
	return stdinPipe, stdoutPipe, stderrPipe, nil
}

func startStreamSession(
	hsCtx context.Context,
	sess ports.RemoteSession,
	req ports.PrivilegeStreamRequest,
	wrappedPlan execution.CommandPlan,
	streams ports.ExecStreams,
) error {
	startStreams := ports.ExecStreams{
		PTY:        streams.PTY,
		Env:        streams.Env,
		EscapeChar: streams.EscapeChar,
	}
	if req.Mode() != ports.PrivilegeStreamModeSFTPServer {
		startStreams.ForwardAgent = streams.ForwardAgent
	}
	return sess.Start(hsCtx, wrappedPlan, startStreams)
}

//xops:syncclosure
func (e *Escalator) finishOpenPrivilegedStream(
	hsCtx context.Context,
	in streamFinishSpec,
	writeSecret func() error,
) (*ownedPrivStream, error) {
	s := in.started
	lifeN, err := conc.NewNursery(context.Background())
	if err != nil {
		s.cancelLife()
		_ = in.stdinPipe.Close()
		_ = s.sess.Close()
		return nil, err
	}
	var stderrDone chan struct{}
	var errPipeR *io.PipeReader
	var errPipeW *io.PipeWriter
	if in.req.Mode() == ports.PrivilegeStreamModeSFTPServer {
		stderrDone = make(chan struct{})
		errPipeR, errPipeW = io.Pipe()
	}
	owned := &ownedPrivStream{
		sess: s.sess, stdinPipe: in.stdinPipe, errPipeR: errPipeR,
		cancelLife: s.cancelLife, lifeNursery: lifeN,
	}
	boot := &streamBootstrap{
		started:        s,
		nursery:        lifeN,
		errPipeW:       errPipeW,
		stdoutDone:     make(chan struct{}),
		stderrDone:     stderrDone,
		waitHolder:     newStreamWaitHolder(),
		hsDone:         make(chan struct{}),
		hsWatchdogDone: make(chan struct{}),
	}

	if err := boot.spawnWorkers(hsCtx); err != nil {
		close(boot.hsDone)
		_ = owned.Close()
		waitOut, waitErr := boot.waitHolder.result()
		exitCode, hasExit := extractCompletedExitCode(waitOut)
		return nil, classifyStreamHandshakeErr(hsCtx, in.req, s.state, 0, exitCode, hasExit, cmp.Or(err, waitErr, errStreamReadyNotFound))
	}
	hsStart := e.now()
	sentAttempts, hsErr := e.awaitStreamHandshakeOnCaller(hsCtx, in.req, in.hasSecret, s.state, boot.stdoutDone, boot.stderrDone, writeSecret)
	boot.hsEnded.Store(true)
	close(boot.hsDone)
	<-boot.hsWatchdogDone

	if hsErr != nil || boot.hsAborted.Load() || s.lifeCtx.Err() != nil || !s.state.readyFlag.Load() {
		if (hsErr == nil || errors.Is(hsErr, errStreamReadyNotFound)) && !boot.hsAborted.Load() && sentAttempts == 0 && !s.state.noiseOverflow.Load() && hsCtx.Err() == nil {
			e.waitPreReadyExitGrace(hsCtx, hsStart, boot.waitHolder.doneCh)
		}
		_ = owned.Close()
		waitOut, waitErr := boot.waitHolder.result()
		exitCode, hasExit := extractCompletedExitCode(waitOut)
		return nil, classifyStreamHandshakeErr(hsCtx, in.req, s.state, sentAttempts, exitCode, hasExit, cmp.Or(hsErr, hsCtx.Err(), s.lifeCtx.Err(), waitErr, errStreamReadyNotFound))
	}
	notifyPrivilegeReady(in.onReady, sentAttempts)
	handoverStderr := s.stderrPipe
	if errPipeR != nil {
		handoverStderr = errPipeR
	}
	owned.privStreamHandle = newPrivStreamHandle(s.sess, in.stdinPipe, spliceStdoutReader(s.state.takeStdoutTail(), s.stdoutPipe), handoverStderr, boot.waitHolder)
	return owned, nil
}

func (e *Escalator) validateOpenStreamCall(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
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
	return e.validateOpenStreamCall(ctx, opener, req, password, streams)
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

func (b *streamBootstrap) spawnWorkers(hsCtx context.Context) error {
	if err := b.spawnIOAndWait(); err != nil {
		close(b.hsWatchdogDone)
		return err
	}
	if err := b.nursery.Go(func(context.Context) error {
		defer close(b.hsWatchdogDone)
		select {
		case <-hsCtx.Done():
			if !b.hsEnded.Load() {
				b.hsAborted.Store(true)
				b.started.cancelLife()
				_ = b.started.sess.Close()
			}
		case <-b.hsDone:
		}
		return nil
	}); err != nil {
		close(b.hsWatchdogDone)
		return err
	}
	return nil
}

func (b *streamBootstrap) spawnIOAndWait() error {
	if err := b.nursery.Go(func(context.Context) error {
		defer close(b.stdoutDone)
		if b.started.state.mode == ports.PrivilegeStreamModeSFTPServer {
			return runSFTPStdoutHandshakeScanner(b.started.lifeCtx, b.started.stdoutPipe, b.started.state)
		}
		return runPTYHandshakeScanner(b.started.lifeCtx, b.started.stdoutPipe, b.started.state)
	}); err != nil {
		close(b.stdoutDone)
		if b.stderrDone != nil {
			close(b.stderrDone)
		}
		if b.errPipeW != nil {
			_ = b.errPipeW.Close()
		}
		b.waitHolder.finish(nil, err)
		return err
	}
	if b.stderrDone != nil {
		if err := b.nursery.Go(func(context.Context) error {
			defer close(b.stderrDone)
			return runSFTPSingleStderrPump(b.started.lifeCtx, b.started.stderrPipe, b.errPipeW, b.started.state, b.stdoutDone)
		}); err != nil {
			close(b.stderrDone)
			_ = b.errPipeW.Close()
			b.waitHolder.finish(nil, err)
			return err
		}
	}
	if err := b.nursery.Go(func(context.Context) error {
		out, wErr := b.started.sess.Wait(b.started.lifeCtx)
		b.waitHolder.finish(out, wErr)
		return nil
	}); err != nil {
		b.waitHolder.finish(nil, err)
		return err
	}
	return nil
}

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
