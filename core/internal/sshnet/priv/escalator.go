package priv

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

func (e *Escalator) RunPrivileged(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	if err := e.validateCall(ctx, opener, req, password, streams); err != nil {
		return nil, err
	}
	return e.executeEscalation(ctx, opener, req, password, nil, streams)
}

func (e *Escalator) RunPrivilegedWithCombinedSecret(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	//xops:borrowed
	primary *secret.SecretBox,
	//xops:borrowed
	secondary *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	if err := e.validateCall(ctx, opener, req, primary, streams); err != nil {
		return nil, err
	}
	if primary == nil || secondary == nil || !secondary.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "secret_box"))
	}
	return e.executeEscalation(ctx, opener, req, primary, secondary, streams)
}

func (e *Escalator) validateCall(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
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
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_request"))
	}
	if password != nil && !password.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "password_box"))
	}
	if ptyReq, ok := streams.PTY.Get(); ok && !ptyReq.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PTYRequest"))
	}
	return ports.ValidateExecStreamsForPlan(req.Command(), streams, false)
}

func (e *Escalator) executeEscalation(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	//xops:borrowed
	primary *secret.SecretBox,
	//xops:borrowed
	secondary *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	runCtx, cancel := applyOptionalRequestTimeout(ctx, req)
	defer cancel()

	customPromptRE, err := compileCustomPromptPattern(req)
	if err != nil {
		return nil, err
	}
	tokens, err := generateHandshakeTokens(e.entropy)
	if err != nil {
		return nil, err
	}
	wrappedPlan, scriptBody, hasScript, err := buildEscalationPlan(req, tokens)
	if err != nil {
		return nil, err
	}

	sess, err := opener.OpenSession(runCtx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()

	// 须在本地作用域直接取 (ports.RemoteSession).StdinPipe，保证 secrettaint 正向白名单溯源。
	stdinPipe, err := sess.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdoutPipe, stderrPipe, err := claimOutputPipes(sess)
	if err != nil {
		return nil, err
	}
	startStreams := ports.ExecStreams{
		PTY:          streams.PTY,
		Env:          streams.Env,
		ForwardAgent: streams.ForwardAgent,
	}
	if err := sess.Start(runCtx, wrappedPlan, startStreams); err != nil {
		return nil, err
	}

	state := newSharedHandshakeState(req.Method(), tokens, req.Command().MaxOutputBytes(), customPromptRE)
	postStdin := buildPostReadyStdin(scriptBody, hasScript, streams.Stdin)
	writeSecret := func() error {
		if secondary == nil {
			return primary.Use(func(plain []byte) error {
				line := make([]byte, len(plain)+1)
				defer clear(line)
				copy(line, plain)
				line[len(plain)] = '\n'
				_, wErr := stdinPipe.Write(line)
				return wErr
			})
		}
		return primary.Use(func(p1 []byte) error {
			return secondary.Use(func(p2 []byte) error {
				line := make([]byte, len(p1)+len(p2)+1)
				defer clear(line)
				copy(line, p1)
				copy(line[len(p1):], p2)
				line[len(p1)+len(p2)] = '\n'
				_, wErr := stdinPipe.Write(line)
				return wErr
			})
		})
	}

	res := e.driveSessionIOAndHandshake(
		runCtx, sess, stdinPipe, stdoutPipe, stderrPipe, postStdin,
		req, primary != nil, state, streams, writeSecret,
	)
	return finalizeEscalationResult(runCtx, req, state, res)
}

//xops:syncclosure
func (e *Escalator) driveSessionIOAndHandshake(
	runCtx context.Context,
	sess ports.RemoteSession,
	stdinPipe io.WriteCloser,
	stdoutPipe, stderrPipe io.Reader,
	postStdin io.Reader,
	req ports.PrivilegeRequest,
	hasSecret bool,
	state *sharedHandshakeState,
	streams ports.ExecStreams,
	writeSecret func() error,
) driveResult {
	readersDone := make(chan struct{})
	ioCtx, cancelIO := context.WithCancel(runCtx)
	defer cancelIO()
	stdinCtx, cancelStdin := context.WithCancel(runCtx)
	defer cancelStdin()
	waitCtx, cancelWait := context.WithCancel(runCtx)
	defer cancelWait()

	abortAll := func() {
		cancelIO()
		cancelStdin()
		cancelWait()
		_ = sess.Close()
	}

	waitDone := make(chan struct{})
	var (
		sentAttempts int
		hsErr        error
		waitOut      execution.ExecutionOutcome
		waitErr      error
	)
	nurseryErr := conc.RunWait(runCtx, func(nCtx context.Context, n *conc.Nursery) error {
		if err := spawnOutputScanners(n, ioCtx, stdoutPipe, stderrPipe, state, streams, readersDone); err != nil {
			abortAll()
			return err
		}
		if err := spawnWaitDriver(n, waitCtx, sess, &waitOut, &waitErr, waitDone); err != nil {
			abortAll()
			return err
		}
		if err := spawnPostReadyStdinPump(n, stdinCtx, state.readyCh, stdinPipe, postStdin); err != nil {
			abortAll()
			return err
		}
		hsStart := e.now()
		sentAttempts, hsErr = e.awaitHandshakeOnCaller(nCtx, req, hasSecret, state, readersDone, writeSecret)
		if hsErr != nil {
			e.maybeWaitPreReadyExitGrace(nCtx, runCtx, state, hsErr, sentAttempts, hsStart, waitDone)
			abortAll()
			<-readersDone
			return nil
		}
		notifyPrivilegeReady(streams.OnPrivilegeReady, sentAttempts)
		waitReadersOrCancel(nCtx, readersDone)
		if nCtx.Err() != nil || runCtx.Err() != nil {
			abortAll()
			<-readersDone
			return nil
		}
		cancelStdin()
		return nil
	})
	return buildDriveResult(runCtx, sentAttempts, waitOut, waitErr, hsErr, nurseryErr)
}

func (e *Escalator) maybeWaitPreReadyExitGrace(nCtx, runCtx context.Context, state *sharedHandshakeState, hsErr error, sentAttempts int, hsStart time.Time, waitDone <-chan struct{}) {
	if errors.Is(hsErr, errHandshakeEndedBeforeReady) && sentAttempts == 0 && !state.noiseOverflow.Load() && nCtx.Err() == nil && runCtx.Err() == nil {
		e.waitPreReadyExitGrace(nCtx, hsStart, waitDone)
	}
}

func claimOutputPipes(sess ports.RemoteSession) (io.Reader, io.Reader, error) {
	outPipe, err := sess.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	errPipe, err := sess.StderrPipe()
	if err != nil {
		return nil, nil, err
	}
	return outPipe, errPipe, nil
}

func spawnWaitDriver(
	n *conc.Nursery,
	waitCtx context.Context,
	sess ports.RemoteSession,
	waitOut *execution.ExecutionOutcome,
	waitErr *error,
	waitDone chan struct{},
) error {
	return n.Go(func(context.Context) error {
		defer close(waitDone)
		*waitOut, *waitErr = sess.Wait(waitCtx)
		return nil
	})
}

func buildPostReadyStdin(scriptBody string, hasScript bool, userStdin io.Reader) io.Reader {
	if !hasScript {
		return userStdin
	}
	return strings.NewReader(scriptBody)
}

func waitReadersOrCancel(ctx context.Context, readersDone <-chan struct{}) {
	select {
	case <-readersDone:
	case <-ctx.Done():
	}
}
