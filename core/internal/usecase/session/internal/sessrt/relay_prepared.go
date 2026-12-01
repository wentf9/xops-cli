package sessrt

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// RelayPreparedStream 在 WithPrivilegedStream 同步回调内承接已完成提权认证握手的远端流（ADR-020）：
//   - 进入 termPort.WithRawTerminal 后立即向远端同步当前真实窗口尺寸（stream.ResizePTY）；
//   - 在 conc.RunScoped 外层协程中通过 relayTerminalWithOptionalEscape 持有 term（满足 linearlease 零逃逸），
//     并驱动 EscapeFilter、relayOutputMux 与 TerminalHandle.Relay 完成双向交互与窗口缩放中继；
//   - 若触发 ~. 转义断连，返回 escapedDisconnect=true 与 nil 错误（由调用方映射为退出码 255）。
func RelayPreparedStream(
	ctx context.Context,
	channels ports.ActiveChannelSnapshotProvider,
	stream ports.PrivilegedStreamHandle,
	termPort ports.TerminalPort,
	cfg RawSessionConfig,
) (escaped bool, err error) {
	if stream == nil || stream.Stdin() == nil || stream.Stdout() == nil {
		return false, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "privileged_stream"))
	}
	if termPort == nil {
		return false, domi18n.EF(sessplan.ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "TerminalPort"))
	}
	var escapedDisconnect atomic.Bool
	relayErr := termPort.WithRawTerminal(ctx, func(term ports.TerminalHandle) error {
		syncPreparedInitialSize(ctx, stream, term, cfg.WantPTY)
		if cfg.OnStarted != nil {
			if oErr := cfg.OnStarted(); oErr != nil {
				return oErr
			}
		}
		return relayPreparedWithRawTerm(ctx, channels, stream, termPort, term, cfg, &escapedDisconnect)
	})
	if escapedDisconnect.Load() || errors.Is(relayErr, sessplan.ErrEscapeDisconnected) {
		return true, nil
	}
	return false, relayErr
}

func syncPreparedInitialSize(
	ctx context.Context,
	stream ports.PrivilegedStreamHandle,
	//xops:borrowed
	term ports.TerminalHandle,
	wantPTY bool,
) {
	if !wantPTY {
		return
	}
	if sz, err := term.Size(); err == nil && sz.IsValid() {
		_ = stream.ResizePTY(ctx, sz)
	}
}

func relayPreparedWithRawTerm(
	ctx context.Context,
	channels ports.ActiveChannelSnapshotProvider,
	stream ports.PrivilegedStreamHandle,
	termPort ports.TerminalPort,
	//xops:borrowed
	term ports.TerminalHandle,
	cfg RawSessionConfig,
	escapedDisconnect *atomic.Bool,
) error {
	outMux := newRelayOutputMux()
	var abortOnce sync.Once
	abort := func() {
		abortOnce.Do(func() {
			outMux.Abort()
			_ = stream.Signal(context.WithoutCancel(ctx), "HUP")
			_ = sessplan.CloseClosers(stream.Stdin())
		})
	}
	onResize := buildPreparedResizeCallback(stream, cfg.WantPTY)
	var relayErr, pumpErr error
	runErr := conc.RunScoped(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		defer sessplan.RegisterSyncAbort(wCtx, abort)()
		if err := n.Go(func(pCtx context.Context) error {
			pumpErr = pumpRemotePipesToRelay(pCtx, outMux, stream.Stdout(), stream.Stderr(), cfg.StderrDst, cfg.Emitter, abort)
			return pumpErr
		}); err != nil {
			abort()
			return err
		}
		gracefulIn := NewGracefulStdinWriter(wCtx, stream.Stdin())
		relayErr = relayTerminalWithOptionalEscape(wCtx, channels, termPort, term, gracefulIn, outMux, onResize, cfg, escapedDisconnect, abort)
		if relayErr != nil || wCtx.Err() != nil {
			abort()
		}
		return relayErr
	})
	if rem := outMux.DrainNotices(); len(rem) > 0 {
		_, _ = term.Write(rem)
	}
	if ctx.Err() != nil && sessplan.IsRemotePipeClosedErr(relayErr) {
		relayErr = ctx.Err()
	}
	return sessplan.FirstNonNilErr(pumpErr, relayErr, runErr)
}

func buildPreparedResizeCallback(stream ports.PrivilegedStreamHandle, wantPTY bool) func(context.Context, ports.TerminalSize) error {
	if !wantPTY {
		return nil
	}
	return func(rCtx context.Context, sz ports.TerminalSize) error {
		err := stream.ResizePTY(rCtx, sz)
		if err != nil && !errors.Is(err, ports.ErrClosed) && !errors.Is(err, ports.ErrHandleExpired) && rCtx.Err() == nil {
			return err
		}
		return nil
	}
}

// RelayPreparedStreamIO 在非原始终端（例如非交互流式或 headless -tt）下将标准输入/输出/错误桥接至已提权会话流；
// 远端 stdout/stderr 排空或 ctx 取消时主动关闭 stream.Stdin() 与可关闭 stdin（如 io.Pipe），杜绝开放 stdin 永久阻塞（0 goleak）。
func RelayPreparedStreamIO(
	ctx context.Context,
	stream ports.PrivilegedStreamHandle,
	stdin io.Reader,
	stdout, stderr io.Writer,
	emitter *sessplan.OperationEmitter,
	onStarted func() error,
) error {
	if stream == nil || stream.Stdin() == nil || stream.Stdout() == nil {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "privileged_stream"))
	}
	if onStarted != nil {
		if err := onStarted(); err != nil {
			return err
		}
	}
	outW := sessplan.WrapOutputWriter(ctx, stdout, emitter, events.OutputStreamStdout)
	errW := sessplan.WrapOutputWriter(ctx, stderr, emitter, events.OutputStreamStderr)
	stdinRC := AdoptStdioReader(stdin)
	var aborted atomic.Bool
	var abortOnce sync.Once
	abort := func() {
		abortOnce.Do(func() {
			aborted.Store(true)
			_ = sessplan.CloseClosers(stream.Stdin(), stdinRC)
		})
	}
	defer abort()
	return conc.RunScoped(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		defer sessplan.RegisterSyncAbort(wCtx, abort)()
		if err := startPreparedStdinPump(n, stream.Stdin(), stdinRC, &aborted); err != nil {
			abort()
			return err
		}
		stderrDone, err := startPreparedStderrPump(n, errW, stream.Stderr())
		if err != nil {
			abort()
			return err
		}
		outErr := drainPreparedStdout(outW, stream.Stdout())
		if stderrDone != nil {
			select {
			case <-stderrDone:
			case <-wCtx.Done():
			}
		}
		abort()
		return outErr
	})
}

func startPreparedStderrPump(n *conc.Nursery, errW io.Writer, src io.Reader) (<-chan struct{}, error) {
	if src == nil || errW == nil {
		return nil, nil
	}
	done := make(chan struct{})
	if err := n.Go(func(context.Context) error {
		defer close(done)
		return CopyPipeBestEffort(errW, src)
	}); err != nil {
		close(done)
		return nil, err
	}
	return done, nil
}

func startPreparedStdinPump(n *conc.Nursery, dst io.WriteCloser, src io.ReadCloser, aborted *atomic.Bool) error {
	if src == nil {
		_ = dst.Close()
		return nil
	}
	return n.Go(func(context.Context) error {
		_, cErr := io.Copy(dst, src)
		_ = dst.Close()
		if cErr == nil || sessplan.IsRemotePipeClosedErr(cErr) {
			return nil
		}
		if aborted.Load() && (errors.Is(cErr, fs.ErrClosed) || errors.Is(cErr, io.ErrClosedPipe)) {
			return nil
		}
		return cErr
	})
}

func drainPreparedStdout(dst io.Writer, src io.Reader) error {
	if dst != nil {
		return CopyPipeBestEffort(dst, src)
	}
	_, _ = io.Copy(io.Discard, src)
	return nil
}
