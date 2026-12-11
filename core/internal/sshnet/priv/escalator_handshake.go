package priv

import (
	"bytes"
	"context"
	"io"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

type handshakeDiagBuffer struct {
	mu            sync.Mutex
	buf           bytes.Buffer
	preSendFrozen bool
	preSendDiag   string
}

func (d *handshakeDiagBuffer) recordDiag(data []byte) {
	if len(data) == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rem := maxDiagBufferBytes - d.buf.Len()
	if rem <= 0 {
		return
	}
	if len(data) > rem {
		data = data[:rem]
	}
	_, _ = d.buf.Write(data)
}

func (d *handshakeDiagBuffer) diagText() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.buf.String()
}

func (d *handshakeDiagBuffer) freezePreSendDiag() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.preSendFrozen {
		d.preSendDiag = d.buf.String()
		d.preSendFrozen = true
	}
}

func (d *handshakeDiagBuffer) safePreSendDiagText(sentAttempts int) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.preSendFrozen || sentAttempts > 0 {
		return d.preSendDiag
	}
	return d.buf.String()
}

func matchPromptWithWindow(
	method ports.PrivilegeMethod,
	promptTok string,
	customRE *regexp.Regexp,
	pending []byte,
	authHeaderConsumed int,
	windowExhausted *bool,
) (start, end int, found, needMore bool) {
	if customRE == nil {
		return matchPrivilegePrompt(method, promptTok, pending)
	}
	if *windowExhausted {
		return 0, 0, false, false
	}
	remaining := maxCustomPromptWindowBytes - authHeaderConsumed
	if remaining <= 0 {
		*windowExhausted = true
		return 0, 0, false, false
	}
	start, end, found, needMore = matchCustomPrompt(customRE, pending, remaining)
	if !found && !needMore {
		*windowExhausted = true
	}
	return start, end, found, needMore
}

var errHandshakeEndedBeforeReady = domi18n.Sentinel(domi18n.KeyPrivHandshakeEnded)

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
	if err := checkCanSendPassword(req.NonInteractive(), hasSecret, *attempts); err != nil {
		return false, err
	}
	state.freezePreSendDiag()
	if err := writeSecret(); err != nil {
		return false, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyPrivWritePasswordFailed)
	}
	*attempts++
	return false, nil
}

func checkCanSendPassword(nonInteractive, hasSecret bool, attempts int) error {
	if nonInteractive || !hasSecret {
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

const maxPreReadyWaitGrace = 2 * time.Second

func (e *Escalator) now() time.Time {
	if e.clock != nil {
		return e.clock.Now()
	}
	return time.Now()
}

func (e *Escalator) since(start time.Time) time.Duration {
	if e.clock != nil {
		return e.clock.Since(start)
	}
	return time.Since(start)
}

func (e *Escalator) startTimer(d time.Duration) (<-chan time.Time, func()) {
	if e.clock != nil {
		tm := e.clock.NewTimer(d)
		return tm.C(), func() { tm.Stop() }
	}
	tm := time.NewTimer(d)
	return tm.C, func() { tm.Stop() }
}

func (e *Escalator) startHandshakeTimer() (<-chan time.Time, func()) {
	return e.startTimer(e.handshakeTimeout)
}

// waitPreReadyExitGrace 在就绪前正常 EOF 时有界等待（<=2s）SSH exit-status，防抢先关会话丢失 exitCode=127 分类。
func (e *Escalator) waitPreReadyExitGrace(ctx context.Context, hsStart time.Time, waitDone <-chan struct{}) {
	if ctx.Err() != nil {
		return
	}
	select {
	case <-waitDone:
		return
	default:
	}
	rem := e.handshakeTimeout - e.since(hsStart)
	if rem <= 0 {
		return
	}
	timerCh, stop := e.startTimer(min(rem, maxPreReadyWaitGrace))
	defer stop()
	select {
	case <-waitDone:
	case <-timerCh:
	case <-ctx.Done():
	}
}
