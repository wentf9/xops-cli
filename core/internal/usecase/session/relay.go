package session

import (
	"context"
	"io"
	"sync"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type sessionStarter func(ctx context.Context, streams ports.ExecStreams) error

// runRawTerminalSession 在 TerminalPort.WithRawTerminal 同步作用域内绑定 RemoteSession 三管道，
// 启动远端命令或 Shell，并经 TerminalHandle.Relay 双向中继输入/输出与窗口缩放事件（0 linearlease、0 goleak）。
// 仅在 starter 成功启动远端进程后才标记 started=true；此前（含 WithRawTerminal 进入失败）一律返回 OutcomeNotStarted。
func runRawTerminalSession(
	ctx context.Context, sess ports.RemoteSession, termPort ports.TerminalPort, starter sessionStarter,
	termName string, sendEnv map[string]string, stderrDst io.Writer, emitter *sessplan.OperationEmitter, wantPTY bool,
) (execution.ExecutionOutcome, error) {
	started, startPhase, startCode := false, execution.StartPhaseSessionOpen, "raw_terminal_failed"
	relayErr := termPort.WithRawTerminal(ctx, func(term ports.TerminalHandle) error {
		remoteIn, remoteOut, remoteErr, pErr := sessplan.ClaimSessionPipes(sess)
		if pErr != nil {
			startPhase, startCode = execution.StartPhaseSessionOpen, "session_pipes_failed"
			return pErr
		}
		var sz ports.TerminalSize
		if wantPTY {
			sz, _ = term.Size()
		}
		ptyOpt, ptyErr := sessplan.PrepareOptionalPTY(wantPTY, termName, sz)
		if ptyErr != nil {
			startPhase, startCode = execution.StartPhaseValidate, "invalid_pty"
			return ptyErr
		}
		if sErr := starter(ctx, ports.ExecStreams{PTY: ptyOpt, Env: sendEnv}); sErr != nil {
			startPhase, startCode = execution.StartPhaseRequestRejected, "session_start_failed"
			return sErr
		}
		started = true
		return relayPipesThroughTerminal(ctx, sess, term, remoteIn, remoteOut, remoteErr, stderrDst, emitter, wantPTY)
	})
	if !started {
		err := sessplan.FirstNonNilErr(relayErr, ctx.Err(), ports.ErrClosed)
		return sessplan.NotStartedOutcome(startPhase, startCode, err), err
	}
	if relayErr != nil || ctx.Err() != nil {
		_ = sess.Close()
		err := sessplan.FirstNonNilErr(relayErr, ctx.Err(), nil)
		return sessplan.OutcomeForAbortedRun(ctx, err), err
	}
	return sess.Wait(ctx)
}

// relayPipesThroughTerminal 经无缓冲 io.Pipe 将 remoteOut（及无独立 stderrDst 时的 remoteErr）
// 汇流至 term.Relay，避免将借用句柄 term 传入任何后台协程；通过先置同步 AfterFunc 熔断、
// 管道写错双向打断与 GracefulStdinWriter 消除取消死锁与远端并发退出误报。
func relayPipesThroughTerminal(
	ctx context.Context, sess ports.RemoteSession, term ports.TerminalHandle,
	remoteIn io.WriteCloser, remoteOut, remoteErr io.Reader, stderrDst io.Writer, emitter *sessplan.OperationEmitter, wantPTY bool,
) error {
	pr, pw := io.Pipe()
	defer func() { _ = pr.Close() }()
	var abortOnce sync.Once
	// 先关闭写入端 pw 使阻塞于 pr.Read 的终端中继以 io.EOF 干净唤醒，再关 pr/sess 解除写端阻塞。
	abort := func() { abortOnce.Do(func() { _ = sessplan.CloseClosers(pw, pr, sess) }) }
	onResize := sessplan.BuildResizeCallback(sess, wantPTY)
	var relayErr, pumpErr error
	runErr := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		defer sessplan.RegisterSyncAbort(wCtx, abort)()
		if err := n.Go(func(pCtx context.Context) error {
			pumpErr = pumpRemotePipesToRelay(pCtx, pw, remoteOut, remoteErr, stderrDst, emitter, abort)
			return pumpErr
		}); err != nil {
			abort()
			return err
		}
		relayErr = term.Relay(wCtx, sessplan.NewGracefulStdinWriter(wCtx, remoteIn), pr, onResize)
		if relayErr != nil || wCtx.Err() != nil {
			abort()
		}
		return relayErr
	})
	if ctx.Err() != nil && sessplan.IsRemotePipeClosedErr(relayErr) {
		relayErr = ctx.Err()
	}
	return sessplan.FirstNonNilErr(pumpErr, relayErr, runErr)
}

// pumpRemotePipesToRelay 并发排空 remoteOut 与 remoteErr 并在二者全部到达 EOF 后关闭 pw；
// 若任一侧遭遇真实非关闭错误（如 stderrDst 写失败），立即触发 abort 唤醒另一侧与 term.Relay 防止死锁。
func pumpRemotePipesToRelay(ctx context.Context, pw *io.PipeWriter, remoteOut, remoteErr io.Reader, stderrDst io.Writer, emitter *sessplan.OperationEmitter, abort func()) error {
	defer func() { _ = pw.Close() }()
	lockedPW := sessplan.NewSyncWriter(pw)
	outWriter := sessplan.WrapOutputWriter(ctx, lockedPW, emitter, events.OutputStreamStdout)
	errDst := io.Writer(lockedPW)
	if stderrDst != nil {
		errDst = stderrDst
	}
	errWriter := sessplan.WrapOutputWriter(ctx, errDst, emitter, events.OutputStreamStderr)
	copyAndAbort := func(dst io.Writer, src io.Reader) error {
		err := sessplan.CopyPipeBestEffort(dst, src)
		if err != nil {
			abort()
		}
		return err
	}
	return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error { return copyAndAbort(outWriter, remoteOut) }); err != nil {
			abort()
			return err
		}
		return copyAndAbort(errWriter, remoteErr)
	})
}

// runStreamSession 执行非原始终端模式（无 PTY 或非交互强分配 PTY -tt）的会话流接线与退出等待。
func runStreamSession(
	ctx context.Context, sess ports.RemoteSession, starter sessionStarter, termName string,
	sendEnv map[string]string, stdin io.Reader, stdout, stderr io.Writer, emitter *sessplan.OperationEmitter, wantPTY bool,
) (execution.ExecutionOutcome, error) {
	ptyOpt, err := sessplan.PrepareOptionalPTY(wantPTY, termName, sessplan.ZeroVal[ports.TerminalSize]())
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_pty", err), err
	}
	streams := ports.ExecStreams{Stdin: stdin, Stdout: sessplan.WrapOutputWriter(ctx, stdout, emitter, events.OutputStreamStdout), Stderr: sessplan.WrapOutputWriter(ctx, stderr, emitter, events.OutputStreamStderr), PTY: ptyOpt, Env: sendEnv}
	if err := starter(ctx, streams); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "session_start_failed", err), err
	}
	return sess.Wait(ctx)
}
