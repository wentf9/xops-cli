package priv

import (
	"context"
	"io"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

var errHandshakeEndedBeforeReady = domi18n.Sentinel(domi18n.KeyPrivHandshakeEnded)

// awaitHandshakeOnCaller 在调用方同步协程内驱动提权握手，按需触发同步回调 writeSecret。
//
//xops:syncclosure
func (e *Escalator) awaitHandshakeOnCaller(
	ctx context.Context,
	req ports.PrivilegeRequest,
	hasSecret bool,
	state *sharedHandshakeState,
	readersDone <-chan struct{},
	writeSecret func() error,
) (int, error) {
	timerCh, stopTimer := e.startHandshakeTimer()
	defer stopTimer()

	attempts := 0
	for {
		if state.readyFlag.Load() {
			return attempts, nil
		}
		select {
		case <-state.readyCh:
			return attempts, nil
		case <-readersDone:
			return finishHandshakeOnReadersDone(state, attempts)
		case <-state.promptCh:
			done, err := handlePromptSignal(req, hasSecret, state, &attempts, writeSecret)
			if done || err != nil {
				return attempts, err
			}
		case <-timerCh:
			return attempts, domi18n.EF(context.DeadlineExceeded, domi18n.KeyPrivHandshakeTimeout)
		case <-ctx.Done():
			return attempts, ctx.Err()
		}
	}
}

func finishHandshakeOnReadersDone(state *sharedHandshakeState, attempts int) (int, error) {
	if state.readyFlag.Load() {
		return attempts, nil
	}
	return attempts, errHandshakeEndedBeforeReady
}

// handlePromptSignal 在调用方同步协程内校验并向远端写入单次提权口令；若已就绪则立即返回 done=true。
//
//xops:syncclosure
func handlePromptSignal(
	req ports.PrivilegeRequest,
	hasSecret bool,
	state *sharedHandshakeState,
	attempts *int,
	writeSecret func() error,
) (bool, error) {
	if state.readyFlag.Load() {
		return true, nil
	}
	if err := checkCanSendPassword(req, hasSecret, *attempts); err != nil {
		return false, err
	}
	if err := writeSecret(); err != nil {
		return false, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyPrivWritePasswordFailed)
	}
	*attempts++
	return false, nil
}

func checkCanSendPassword(req ports.PrivilegeRequest, hasSecret bool, attempts int) error {
	if req.NonInteractive() || !hasSecret {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	if attempts >= 1 {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	return nil
}

func spawnOutputScanners(
	n *conc.Nursery,
	ioCtx context.Context,
	stdoutPipe, stderrPipe io.Reader,
	state *sharedHandshakeState,
	streams ports.ExecStreams,
	readersDone chan struct{},
) error {
	hasPTY := streams.PTY.IsSome()
	outScanner := newStreamScanner(state, streams.Stdout, hasPTY)
	errScanner := newStreamScanner(state, streams.Stderr, !hasPTY)
	secondary := outScanner
	if hasPTY {
		secondary = errScanner
	}

	var rem atomic.Int32
	rem.Store(3)
	doneOne := func() {
		if rem.Add(-1) == 0 {
			close(readersDone)
		}
	}
	if err := n.Go(func(context.Context) error {
		defer doneOne()
		runSecondaryReadyFlusher(ioCtx, state, secondary)
		return nil
	}); err != nil {
		secondary.discardPreReadyIfPending()
		state.markControlDone()
		close(readersDone)
		return err
	}
	if err := spawnScannerPump(n, ioCtx, stdoutPipe, outScanner, doneOne); err != nil {
		state.markControlDone()
		doneOne()
		doneOne()
		return err
	}
	if err := spawnScannerPump(n, ioCtx, stderrPipe, errScanner, doneOne); err != nil {
		state.markControlDone()
		doneOne()
		return err
	}
	return nil
}

func spawnScannerPump(
	n *conc.Nursery,
	ioCtx context.Context,
	src io.Reader,
	sc *streamScanner,
	doneOne func(),
) error {
	return n.Go(func(context.Context) error {
		defer doneOne()
		return sc.pump(ioCtx, src)
	})
}

func spawnPostReadyStdinPump(
	n *conc.Nursery,
	stdinCtx context.Context,
	readyCh <-chan struct{},
	stdinPipe io.WriteCloser,
	postStdin io.Reader,
) error {
	return n.Go(func(context.Context) error {
		select {
		case <-readyCh:
		case <-stdinCtx.Done():
			return nil
		}
		defer func() { _ = stdinPipe.Close() }()
		if postStdin == nil {
			return nil
		}
		return copyPostReadyStdin(stdinCtx, stdinPipe, postStdin)
	})
}

func copyPostReadyStdin(ctx context.Context, dst io.WriteCloser, src io.Reader) error {
	buf := make([]byte, copyChunkBytes)
	cr, _ := src.(ports.ContextReader)
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, rErr := readPostReadyStdinChunk(ctx, src, cr, buf)
		if n > 0 && ctx.Err() == nil {
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				return nil
			}
		}
		if rErr != nil {
			return nil
		}
	}
}

func readPostReadyStdinChunk(ctx context.Context, src io.Reader, cr ports.ContextReader, buf []byte) (int, error) {
	if cr != nil {
		return cr.ReadContext(ctx, buf)
	}
	return src.Read(buf)
}

func (e *Escalator) startHandshakeTimer() (<-chan time.Time, func()) {
	if e.clock != nil {
		tm := e.clock.NewTimer(e.handshakeTimeout)
		return tm.C(), func() { tm.Stop() }
	}
	tm := time.NewTimer(e.handshakeTimeout)
	return tm.C, func() { tm.Stop() }
}
