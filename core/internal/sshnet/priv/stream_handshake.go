package priv

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	maxSFTPPreReadyNoiseBytes   = 256 * 1024
	sftpHandshakeReadChunkBytes = 4096
)

var errStreamReadyNotFound = domi18n.Sentinel(domi18n.KeyPrivStreamReadyNotFound)

type streamHandshakeState struct {
	mode           ports.PrivilegeStreamMode
	method         ports.PrivilegeMethod
	tokens         streamTokens
	customPromptRE *regexp.Regexp

	readyFlag     atomic.Bool
	notFoundFlag  atomic.Bool
	noiseOverflow atomic.Bool
	readyOnce     sync.Once
	readyCh       chan struct{}
	promptCh      chan struct{}

	tailMu     sync.Mutex
	stdoutTail []byte

	handshakeDiagBuffer
}

func newStreamHandshakeState(req ports.PrivilegeStreamRequest, tokens streamTokens, customPromptRE *regexp.Regexp) *streamHandshakeState {
	return &streamHandshakeState{
		mode:           req.Mode(),
		method:         req.Method(),
		tokens:         tokens,
		customPromptRE: customPromptRE,
		readyCh:        make(chan struct{}),
		promptCh:       make(chan struct{}, maxPromptSignals),
	}
}

func (s *streamHandshakeState) markReadyWithTail(tail []byte) {
	if len(tail) > 0 {
		copied := make([]byte, len(tail))
		copy(copied, tail)
		s.tailMu.Lock()
		s.stdoutTail = copied
		s.tailMu.Unlock()
	}
	s.readyFlag.Store(true)
	s.readyOnce.Do(func() { close(s.readyCh) })
}

func (s *streamHandshakeState) takeStdoutTail() []byte {
	s.tailMu.Lock()
	defer s.tailMu.Unlock()
	return s.stdoutTail
}

type promptScanCursor struct {
	state                 *streamHandshakeState
	pending               []byte
	feedback              sudoPromptFeedback
	authHeaderConsumed    int
	preReadyBytes         int
	customWindowExhausted bool
}

func (c *promptScanCursor) matchPendingPrompt() (start, end int, found, needMore bool) {
	return matchPromptWithWindow(
		c.state.method,
		c.state.tokens.prompt,
		c.state.customPromptRE,
		c.pending,
		c.authHeaderConsumed,
		&c.customWindowExhausted,
	)
}

func (c *promptScanCursor) emitPrompt(pStart, pEnd int) error {
	c.state.recordDiag(c.pending[:pStart])
	isSudoRS := c.state.method == ports.PrivilegeMethodSudo &&
		bytes.HasPrefix(c.pending[pStart:pEnd], []byte(sudoRSPromptPrefix))
	c.feedback = sudoPromptFeedback(isSudoRS)
	c.authHeaderConsumed += pEnd
	c.pending = append(c.pending[:0], c.pending[pEnd:]...)
	select {
	case c.state.promptCh <- struct{}{}:
		return nil
	default:
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
}

func (c *promptScanCursor) trimSafeDiagPrefix() {
	keep := max(len(c.state.tokens.readyMarker), len(c.state.tokens.prompt), len(c.state.tokens.notFoundMarker)) +
		max(defaultKeepTailHoldBytes, len(sudoRSPromptPrefix)+maxSudoRSSuffixBytes)
	if len(c.pending) <= keep {
		return
	}
	cut := len(c.pending) - keep
	c.state.recordDiag(c.pending[:cut])
	c.authHeaderConsumed += cut
	c.pending = append(c.pending[:0], c.pending[cut:]...)
}

func (c *promptScanCursor) appendPreReady(data []byte) error {
	c.preReadyBytes += len(data)
	c.pending = append(c.pending, data...)
	if c.preReadyBytes > maxSFTPPreReadyNoiseBytes {
		c.state.noiseOverflow.Store(true)
		return errStreamReadyNotFound
	}
	return nil
}

func runPTYHandshakeScanner(ctx context.Context, src io.Reader, state *streamHandshakeState) error {
	cur := promptScanCursor{state: state}
	readyBytes := []byte(state.tokens.readyMarker)
	buf := make([]byte, sftpHandshakeReadChunkBytes)
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			if capErr := cur.appendPreReady(buf[:n]); capErr != nil {
				state.recordDiag(cur.pending)
				return capErr
			}
			done, sErr := scanPTYChunk(&cur, readyBytes)
			if sErr != nil {
				return sErr
			}
			if done {
				return nil
			}
		}
		if rErr != nil {
			state.recordDiag(cur.pending)
			return mapStreamHandshakeReadErr(ctx, rErr)
		}
	}
}

func scanPTYChunk(cur *promptScanCursor, readyBytes []byte) (bool, error) {
	for {
		prevLen := len(cur.pending)
		cur.pending = cur.feedback.consume(cur.pending)
		cur.authHeaderConsumed += prevLen - len(cur.pending)
		if readyIdx := bytes.Index(cur.pending, readyBytes); readyIdx >= 0 {
			cur.state.recordDiag(cur.pending[:readyIdx])
			cur.state.markReadyWithTail(cur.pending[readyIdx+len(readyBytes):])
			return true, nil
		}
		pStart, pEnd, found, needMore := cur.matchPendingPrompt()
		if found {
			if err := cur.emitPrompt(pStart, pEnd); err != nil {
				return false, err
			}
			continue
		}
		if cur.state.customPromptRE == nil || !needMore {
			cur.trimSafeDiagPrefix()
		}
		return false, nil
	}
}

func runSFTPStdoutHandshakeScanner(ctx context.Context, src io.Reader, state *streamHandshakeState) error {
	readyBytes := []byte(state.tokens.readyMarker)
	keepTail := max(len(readyBytes)-1, 0)
	buf := make([]byte, sftpHandshakeReadChunkBytes)
	var pending []byte
	discarded := 0
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			pending = append(pending, buf[:n]...)
			if idx := bytes.Index(pending, readyBytes); idx >= 0 {
				state.markReadyWithTail(pending[idx+len(readyBytes):])
				return nil
			}
			if len(pending) > keepTail {
				cut := len(pending) - keepTail
				discarded += cut
				pending = append(pending[:0], pending[cut:]...)
				if discarded > maxSFTPPreReadyNoiseBytes {
					state.noiseOverflow.Store(true)
					return errStreamReadyNotFound
				}
			}
		}
		if rErr != nil {
			return mapStreamHandshakeReadErr(ctx, rErr)
		}
	}
}

func runSFTPSingleStderrPump(
	ctx context.Context,
	src io.Reader,
	errPipeW *io.PipeWriter,
	state *streamHandshakeState,
	stdoutDone <-chan struct{},
) error {
	defer func() { _ = errPipeW.Close() }()
	cur := promptScanCursor{state: state}
	readyBytes := []byte(state.tokens.readyMarker)
	buf := make([]byte, sftpHandshakeReadChunkBytes)
	stderrReady := false
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			stop, err := handleSFTPStderrChunk(ctx, &cur, errPipeW, readyBytes, stdoutDone, &stderrReady, buf[:n])
			if err != nil {
				return err
			}
			if stop {
				return nil
			}
		}
		if rErr != nil {
			if !stderrReady && !state.readyFlag.Load() {
				state.recordDiag(cur.pending)
			}
			return mapStreamHandshakeReadErr(ctx, rErr)
		}
	}
}

func waitSFTPStdoutReady(ctx context.Context, state *streamHandshakeState, stdoutDone <-chan struct{}) bool {
	if state.readyFlag.Load() {
		return true
	}
	select {
	case <-state.readyCh:
		return true
	case <-stdoutDone:
		return state.readyFlag.Load()
	case <-ctx.Done():
		return false
	}
}

func handleSFTPStderrChunk(
	ctx context.Context,
	cur *promptScanCursor,
	errPipeW *io.PipeWriter,
	readyBytes []byte,
	stdoutDone <-chan struct{},
	stderrReady *bool,
	data []byte,
) (stop bool, err error) {
	if *stderrReady {
		return writeSFTPStderrPipe(errPipeW, data)
	}
	if capErr := cur.appendPreReady(data); capErr != nil {
		cur.state.recordDiag(cur.pending)
		return false, capErr
	}
	if cur.state.tokens.notFoundMarker != "" && bytes.Contains(cur.pending, []byte(cur.state.tokens.notFoundMarker)) {
		cur.state.notFoundFlag.Store(true)
	}
	return scanSFTPStderrPending(ctx, cur, errPipeW, readyBytes, stdoutDone, stderrReady)
}

func scanSFTPStderrPending(
	ctx context.Context,
	cur *promptScanCursor,
	errPipeW *io.PipeWriter,
	readyBytes []byte,
	stdoutDone <-chan struct{},
	stderrReady *bool,
) (bool, error) {
	for {
		prevLen := len(cur.pending)
		cur.pending = cur.feedback.consume(cur.pending)
		cur.authHeaderConsumed += prevLen - len(cur.pending)
		if len(readyBytes) > 0 {
			if readyIdx := bytes.Index(cur.pending, readyBytes); readyIdx >= 0 {
				return completeSFTPStderrReady(ctx, cur, errPipeW, readyIdx, len(readyBytes), stdoutDone, stderrReady)
			}
		}
		pStart, pEnd, found, needMore := cur.matchPendingPrompt()
		if found {
			if err := cur.emitPrompt(pStart, pEnd); err != nil {
				return false, err
			}
			continue
		}
		if cur.state.customPromptRE == nil || !needMore {
			cur.trimSafeDiagPrefix()
		}
		return false, nil
	}
}

func completeSFTPStderrReady(
	ctx context.Context,
	cur *promptScanCursor,
	errPipeW *io.PipeWriter,
	readyIdx int,
	readyLen int,
	stdoutDone <-chan struct{},
	stderrReady *bool,
) (bool, error) {
	cur.state.recordDiag(cur.pending[:readyIdx])
	postTail := append([]byte(nil), cur.pending[readyIdx+readyLen:]...)
	cur.pending = nil
	*stderrReady = true
	if !waitSFTPStdoutReady(ctx, cur.state, stdoutDone) {
		return true, nil
	}
	if len(postTail) > 0 {
		return writeSFTPStderrPipe(errPipeW, postTail)
	}
	return false, nil
}

func writeSFTPStderrPipe(errPipeW *io.PipeWriter, data []byte) (bool, error) {
	if _, wErr := errPipeW.Write(data); wErr != nil {
		if errors.Is(wErr, io.ErrClosedPipe) {
			return true, nil
		}
		return true, wErr
	}
	return false, nil
}

func mapStreamHandshakeReadErr(ctx context.Context, rErr error) error {
	if errors.Is(rErr, io.EOF) || (ctx.Err() != nil && errors.Is(rErr, io.ErrClosedPipe)) {
		return nil
	}
	return rErr
}

//xops:syncclosure
func (e *Escalator) awaitStreamHandshakeOnCaller(
	ctx context.Context,
	req ports.PrivilegeStreamRequest,
	hasSecret bool,
	state *streamHandshakeState,
	stdoutDone <-chan struct{},
	stderrDone <-chan struct{},
	writeSecret func() error,
) (int, error) {
	timerCh, stopTimer := e.startHandshakeTimer()
	defer stopTimer()

	attempts := 0
	for {
		if state.readyFlag.Load() {
			<-stdoutDone
			return attempts, nil
		}
		select {
		case <-state.readyCh:
			<-stdoutDone
			return attempts, nil
		case <-stdoutDone:
			return finishStreamOnStdoutDone(ctx, state, stderrDone, timerCh, attempts)
		case <-state.promptCh:
			done, err := handleStreamPromptSignal(req, hasSecret, state, stdoutDone, &attempts, writeSecret)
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

func finishStreamOnStdoutDone(
	ctx context.Context,
	state *streamHandshakeState,
	stderrDone <-chan struct{},
	timerCh <-chan time.Time,
	attempts int,
) (int, error) {
	if state.readyFlag.Load() {
		return attempts, nil
	}
	if stderrDone != nil {
		select {
		case <-stderrDone:
		case <-timerCh:
			return attempts, domi18n.EF(context.DeadlineExceeded, domi18n.KeyPrivHandshakeTimeout)
		case <-ctx.Done():
			return attempts, ctx.Err()
		}
	}
	return attempts, errStreamReadyNotFound
}

//xops:syncclosure
func handleStreamPromptSignal(
	req ports.PrivilegeStreamRequest,
	hasSecret bool,
	state *streamHandshakeState,
	stdoutDone <-chan struct{},
	attempts *int,
	writeSecret func() error,
) (bool, error) {
	if state.readyFlag.Load() {
		<-stdoutDone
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

func classifyStreamHandshakeErr(
	ctx context.Context,
	req ports.PrivilegeStreamRequest,
	state *streamHandshakeState,
	sentAttempts int,
	exitCode int,
	hasExit bool,
	err error,
) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if isPassThroughHandshakeErr(err) {
		return err
	}
	diag := state.diagText()
	isSFTP := req.Mode() == ports.PrivilegeStreamModeSFTPServer
	sftpNotFound := isSFTP && (state.notFoundFlag.Load() || (state.tokens.notFoundMarker != "" && strings.Contains(diag, state.tokens.notFoundMarker)))
	cls := classifyPreReadyDiagSnapshot(preReadyDiagClassifySpec{
		method: req.Method(), diag: diag, preSendDiag: state.safePreSendDiagText(sentAttempts),
		stripTokens:  streamDiagStripTokens(state.tokens, isSFTP),
		sentAttempts: sentAttempts, exitCode: exitCode, hasExit: hasExit,
		isSFTP: isSFTP, sftpNotFound: sftpNotFound, nonInteractive: req.NonInteractive(),
	})
	if cls.diagErr != nil {
		return cls.diagErr
	}
	if errors.Is(err, errStreamReadyNotFound) {
		if cls.authErr != nil {
			return cls.authErr
		}
		if cls.safeSummary != "" {
			return domi18n.WrapS(ports.ErrAuthFailed, domi18n.DynamicDetailError(cls.safeSummary), domi18n.KeyPrivStreamReadyNotFound)
		}
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivStreamReadyNotFound)
	}
	return err
}
