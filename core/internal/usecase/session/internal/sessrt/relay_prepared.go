package sessrt

import (
	"cmp"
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
	return cmp.Or(pumpErr, relayErr, runErr)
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

// ContextReader wakes via ctx without closing (protects os.Stdin FD 0); close only owned *io.PipeReader on EOF/cancel, never external *os.File.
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
	cr, ownedPipe := classifyPreparedStdin(stdin)
	var aborted atomic.Bool
	var abortOnce sync.Once
	abort := func() {
		abortOnce.Do(func() {
			aborted.Store(true)
			_ = sessplan.CloseClosers(stream.Stdin(), ownedPipe)
		})
	}
	defer abort()
	return conc.RunScoped(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		defer sessplan.RegisterSyncAbort(wCtx, abort)()
		if err := startPreparedStdinPump(n, stream.Stdin(), stdin, cr, &aborted); err != nil {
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

func classifyPreparedStdin(stdin io.Reader) (ports.ContextReader, io.Closer) {
	if cr, ok := stdin.(ports.ContextReader); ok {
		return cr, nil
	}
	if pr, ok := stdin.(*io.PipeReader); ok {
		return nil, pr
	}
	return nil, nil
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

const preparedStdinCopyChunk = 32 * 1024

func startPreparedStdinPump(n *conc.Nursery, dst io.WriteCloser, src io.Reader, cr ports.ContextReader, aborted *atomic.Bool) error {
	if src == nil {
		_ = dst.Close()
		return nil
	}
	return n.Go(func(pCtx context.Context) error {
		if cr != nil {
			return copyPreparedContextStdin(pCtx, dst, cr, aborted)
		}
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

func copyPreparedContextStdin(ctx context.Context, dst io.WriteCloser, cr ports.ContextReader, aborted *atomic.Bool) error {
	defer func() { _ = dst.Close() }()
	buf := make([]byte, preparedStdinCopyChunk)
	for {
		if ctx.Err() != nil || aborted.Load() {
			return nil
		}
		n, rErr := cr.ReadContext(ctx, buf)
		if stop, wErr := writePreparedStdinChunk(ctx, dst, buf[:n], aborted); stop || wErr != nil {
			return wErr
		}
		if rErr != nil {
			if ctx.Err() != nil || aborted.Load() || isIgnoredPreparedStdinErr(rErr) {
				return nil
			}
			return rErr
		}
	}
}

func writePreparedStdinChunk(ctx context.Context, dst io.Writer, chunk []byte, aborted *atomic.Bool) (bool, error) {
	if len(chunk) == 0 || ctx.Err() != nil || aborted.Load() {
		return false, nil
	}
	if _, wErr := dst.Write(chunk); wErr != nil {
		if sessplan.IsRemotePipeClosedErr(wErr) || aborted.Load() {
			return true, nil
		}
		return true, wErr
	}
	return false, nil
}

func isIgnoredPreparedStdinErr(err error) bool {
	return err == nil || errors.Is(err, io.EOF) || sessplan.IsRemotePipeClosedErr(err)
}

func drainPreparedStdout(dst io.Writer, src io.Reader) error {
	if dst != nil {
		return CopyPipeBestEffort(dst, src)
	}
	_, _ = io.Copy(io.Discard, src)
	return nil
}

func RelayPreparedAndAwaitExit(
	cbCtx context.Context,
	channels ports.ActiveChannelSnapshotProvider,
	stream ports.PrivilegedStreamHandle,
	termPort ports.TerminalPort,
	useRawTerminal bool,
	rawCfg RawSessionConfig,
	stdin io.Reader,
	stdout, stderr io.Writer,
	emitter *sessplan.OperationEmitter,
	onStarted func() error,
	escapedDisconnect *bool,
) error {
	var rErr error
	switch {
	case useRawTerminal:
		*escapedDisconnect, rErr = RelayPreparedStream(cbCtx, channels, stream, termPort, rawCfg)
		if *escapedDisconnect {
			_ = stream.Signal(context.WithoutCancel(cbCtx), "HUP")
			return sessplan.ErrEscapeDisconnected
		}
	case termPort != nil && stdin != nil:
		rErr = termPort.WrapCancelableStdin(cbCtx, stdin, func(cancelStdin io.Reader) error {
			return RelayPreparedStreamIO(cbCtx, stream, cancelStdin, stdout, stderr, emitter, onStarted)
		})
	default:
		rErr = RelayPreparedStreamIO(cbCtx, stream, stdin, stdout, stderr, emitter, onStarted)
	}
	if rErr != nil {
		return rErr
	}
	_, waitErr := stream.Wait(cbCtx)
	return waitErr
}
