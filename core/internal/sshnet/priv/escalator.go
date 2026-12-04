package priv

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// RunPrivileged 通过借用的 opener 打开远端会话并按 req 执行随机化 -p / 就绪帧提权握手，
// 实现 ports.PrivilegeEscalationPort；口令仅在调用方同步协程内写入经验证的 (ports.RemoteSession).StdinPipe。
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

// RunPrivilegedWithCombinedSecret 支持双因素提权（如口令 + 第二因子 PIN/OTP 拼接场景），
// 在同步调用方协程内以嵌套 primary.Use -> secondary.Use 方式将拼接明文写入经验证的 StdinPipe 并立即清零（0 nolint）。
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
	// PlanKindScript 独占远端标准输入，严禁在打开会话前携带非空 streams.Stdin（防止未审计脚本代码注入）。
	if _, hasScript := req.Command().StdinPayload(); hasScript && streams.Stdin != nil {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "PlanKindScript"), domi18n.Str("second", "Stdin"))
	}
	return nil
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

	// 直接在本地获取 (ports.RemoteSession).StdinPipe，确保 secrettaint 正向白名单精准溯源（零 nolint）。
	stdinPipe, err := sess.StdinPipe()
	if err != nil {
		return nil, err
	}
	// 直接借用 StdoutPipe()/StderrPipe()：各流 EOF 完全解耦（规避 4 协程等待环）且绕过外层 MaxOutputBytes 计量，
	// 并依赖上游独立 io.Pipe 桥接在 Session.Close 时 O(1) 解除半开 TCP 黑洞读取阻塞（ADR-015）。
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

// driveSessionIOAndHandshake 在 core/conc.RunWait 下并发驱动独立输出扫描器、sess.Wait 与就绪后输入泵，
// 同时在调用方同步协程内执行提权握手回调 writeSecret（严禁跨协程传递 SecretBox）。
//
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
		if err := spawnWaitDriver(n, waitCtx, sess, &waitOut, &waitErr); err != nil {
			abortAll()
			return err
		}
		if err := spawnPostReadyStdinPump(n, stdinCtx, state.readyCh, stdinPipe, postStdin); err != nil {
			abortAll()
			return err
		}
		sentAttempts, hsErr = e.awaitHandshakeOnCaller(nCtx, req, hasSecret, state, readersDone, writeSecret)
		if hsErr != nil {
			abortAll()
			<-readersDone
			return nil
		}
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
) error {
	return n.Go(func(context.Context) error {
		*waitOut, *waitErr = sess.Wait(waitCtx)
		return nil
	})
}

// buildPostReadyStdin 构造提权就绪帧后的标准输入数据源；
// PlanKindScript 独占远端标准输入（仅投递脚本载荷，非空 streams.Stdin 已在 validateCall 拦截，严禁 MultiReader 拼接）。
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
