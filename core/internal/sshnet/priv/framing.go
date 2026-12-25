package priv

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"sync"
	"sync/atomic"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultKeepTailHoldBytes = 96
	maxPreReadyHoldBytes     = 64 * 1024
	maxPreReadyNoiseBytes    = 256 * 1024
)

type sharedHandshakeState struct {
	method         ports.PrivilegeMethod
	tokens         handshakeTokens
	customPromptRE *regexp.Regexp
	maxBytes       uint64
	usedBytes      atomic.Uint64
	truncated      atomic.Bool

	readyFlag       atomic.Bool
	noiseOverflow   atomic.Bool
	readyOnce       sync.Once
	readyCh         chan struct{}
	controlDoneOnce sync.Once
	controlDone     chan struct{}
	promptCh        chan struct{}

	handshakeDiagBuffer
}

func newSharedHandshakeState(method ports.PrivilegeMethod, tokens handshakeTokens, maxBytes uint64, customPromptRE *regexp.Regexp) *sharedHandshakeState {
	return &sharedHandshakeState{
		method:         method,
		tokens:         tokens,
		customPromptRE: customPromptRE,
		maxBytes:       maxBytes,
		readyCh:        make(chan struct{}),
		controlDone:    make(chan struct{}),
		promptCh:       make(chan struct{}, maxPromptSignals),
	}
}

func (s *sharedHandshakeState) markReady() {
	s.readyFlag.Store(true)
	s.readyOnce.Do(func() { close(s.readyCh) })
}

func (s *sharedHandshakeState) markControlDone() {
	s.controlDoneOnce.Do(func() { close(s.controlDone) })
}

type streamScanner struct {
	state                 *sharedHandshakeState
	dst                   io.Writer
	isControl             bool
	pending               []byte
	feedback              sudoPromptFeedback
	authHeaderConsumed    int
	preReadyBytes         int
	customWindowExhausted bool
	writeErr              error

	preMu          sync.Mutex
	preDone        bool
	preBuf         []byte
	preDiscarded   bool
	preFlushedOnce sync.Once
	preFlushed     chan struct{}
	preLocalDone   bool
}

func newStreamScanner(state *sharedHandshakeState, dst io.Writer, isControl bool) *streamScanner {
	if dst == nil {
		dst = io.Discard
	}
	sc := &streamScanner{
		state:     state,
		dst:       dst,
		isControl: isControl,
	}
	if !isControl {
		sc.preFlushed = make(chan struct{})
	}
	return sc
}

func (sc *streamScanner) pump(ctx context.Context, src io.Reader) error {
	if sc.isControl {
		defer sc.state.markControlDone()
	}
	buf := make([]byte, copyChunkBytes)
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			if err := sc.feed(ctx, buf[:n]); err != nil {
				return err
			}
		}
		if rErr != nil {
			return sc.finishPumpOnReadErr(ctx, rErr)
		}
	}
}

func (sc *streamScanner) finishPumpOnReadErr(ctx context.Context, rErr error) error {
	if err := sc.flushTailOnEOF(ctx); err != nil {
		return err
	}
	if sc.writeErr != nil {
		return sc.writeErr
	}
	if errors.Is(rErr, io.EOF) || (ctx.Err() != nil && errors.Is(rErr, io.ErrClosedPipe)) {
		return nil
	}
	return rErr
}

func (sc *streamScanner) feed(ctx context.Context, data []byte) error {
	if !sc.isControl {
		return sc.feedSecondary(ctx, data)
	}
	if sc.state.readyFlag.Load() {
		sc.flushPendingToDst()
		sc.writeToDst(data)
		return nil
	}
	sc.pending = append(sc.pending, data...)
	if err := sc.scanControlPending(); err != nil {
		return err
	}
	if !sc.state.readyFlag.Load() {
		sc.preReadyBytes += len(data)
		if sc.preReadyBytes > maxPreReadyNoiseBytes {
			sc.state.noiseOverflow.Store(true)
			sc.state.recordDiag(sc.pending)
			sc.pending = nil
			return errHandshakeEndedBeforeReady
		}
	}
	return nil
}

func (sc *streamScanner) feedSecondary(ctx context.Context, data []byte) error {
	if sc.preLocalDone {
		sc.writeToDst(data)
		return nil
	}
	if sc.state.readyFlag.Load() {
		if err := sc.ensureSecondaryReady(ctx); err != nil {
			return err
		}
		if sc.preDiscarded {
			sc.state.recordDiag(data)
			return nil
		}
		sc.writeToDst(data)
		return nil
	}
	return sc.bufferSecondaryPreReady(ctx, data)
}

func (sc *streamScanner) bufferSecondaryPreReady(ctx context.Context, data []byte) error {
	sc.preMu.Lock()
	if sc.preDone {
		sc.preMu.Unlock()
		return sc.deliverSecondaryAfterPreDone(ctx, data)
	}
	if !sc.state.readyFlag.Load() {
		sc.preBuf = append(sc.preBuf, data...)
		needWait := len(sc.preBuf) >= maxPreReadyHoldBytes
		sc.preMu.Unlock()
		if !needWait {
			return nil
		}
		return sc.waitPreReadyAndMarkLocal(ctx)
	}
	batch := sc.preBuf
	sc.preBuf = nil
	sc.preDone = true
	sc.preMu.Unlock()
	sc.completePreReadyWrite(batch)
	sc.preLocalDone = true
	sc.writeToDst(data)
	return nil
}

func (sc *streamScanner) waitPreReadyAndMarkLocal(ctx context.Context) error {
	if err := sc.waitPreReadyFlushed(ctx); err != nil {
		return err
	}
	if !sc.preDiscarded && sc.state.readyFlag.Load() {
		sc.preLocalDone = true
	}
	return nil
}

func (sc *streamScanner) deliverSecondaryAfterPreDone(ctx context.Context, data []byte) error {
	if err := sc.waitPreReadyAndMarkLocal(ctx); err != nil {
		return err
	}
	if sc.preLocalDone {
		sc.writeToDst(data)
		return nil
	}
	sc.state.recordDiag(data)
	return nil
}

func runSecondaryReadyFlusher(ctx context.Context, state *sharedHandshakeState, sec *streamScanner) {
	select {
	case <-state.readyCh:
		sec.flushPreReadyIfPending()
	case <-state.controlDone:
		finishPreReadyByFlag(state, sec)
	case <-ctx.Done():
		finishPreReadyByFlag(state, sec)
	}
}

func finishPreReadyByFlag(state *sharedHandshakeState, sec *streamScanner) {
	if state.readyFlag.Load() {
		sec.flushPreReadyIfPending()
		return
	}
	sec.discardPreReadyIfPending()
}

func (sc *streamScanner) claimPreReady() (batch []byte, won bool) {
	sc.preMu.Lock()
	defer sc.preMu.Unlock()
	if sc.preDone {
		return nil, false
	}
	sc.preDone = true
	batch = sc.preBuf
	sc.preBuf = nil
	return batch, true
}

func (sc *streamScanner) markPreFlushed() {
	sc.preFlushedOnce.Do(func() { close(sc.preFlushed) })
}

func (sc *streamScanner) completePreReadyWrite(batch []byte) {
	defer sc.markPreFlushed()
	if len(batch) > 0 {
		sc.writeToDst(batch)
	}
}

func (sc *streamScanner) flushPreReadyIfPending() {
	if batch, won := sc.claimPreReady(); won {
		sc.completePreReadyWrite(batch)
	}
}

func (sc *streamScanner) discardPreReadyIfPending() {
	if batch, won := sc.claimPreReady(); won {
		defer sc.markPreFlushed()
		sc.preDiscarded = true
		sc.state.recordDiag(batch)
	}
}

func (sc *streamScanner) ensureSecondaryReady(ctx context.Context) error {
	if batch, won := sc.claimPreReady(); won {
		sc.completePreReadyWrite(batch)
		sc.preLocalDone = true
		return nil
	}
	if err := sc.waitPreReadyFlushed(ctx); err != nil {
		return err
	}
	if !sc.preDiscarded {
		sc.preLocalDone = true
	}
	return nil
}

func (sc *streamScanner) waitPreReadyFlushed(ctx context.Context) error {
	select {
	case <-sc.preFlushed:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (sc *streamScanner) scanControlPending() error {
	readyBytes := []byte(sc.state.tokens.ready)
	for !sc.state.readyFlag.Load() {
		prevLen := len(sc.pending)
		sc.pending = sc.feedback.consume(sc.pending)
		sc.authHeaderConsumed += prevLen - len(sc.pending)
		if readyIdx := bytes.Index(sc.pending, readyBytes); readyIdx >= 0 {
			sc.state.recordDiag(sc.pending[:readyIdx])
			sc.pending = sc.pending[readyIdx+len(readyBytes):]
			sc.state.markReady()
			sc.flushPendingToDst()
			return nil
		}
		pStart, pEnd, foundPrompt, needMore := sc.matchPendingPrompt()
		if foundPrompt {
			if err := sc.handleMatchedPrompt(pStart, pEnd); err != nil {
				return err
			}
			continue
		}
		if sc.state.customPromptRE == nil || !needMore {
			sc.trimSafeDiagPrefix()
		}
		return nil
	}
	sc.flushPendingToDst()
	return nil
}

func (sc *streamScanner) matchPendingPrompt() (start, end int, found, needMore bool) {
	return matchPromptWithWindow(
		sc.state.method,
		sc.state.tokens.prompt,
		sc.state.customPromptRE,
		sc.pending,
		sc.authHeaderConsumed,
		&sc.customWindowExhausted,
	)
}

func (sc *streamScanner) handleMatchedPrompt(pStart, pEnd int) error {
	sc.state.recordDiag(sc.pending[:pStart])
	isSudoRS := sc.state.method == ports.PrivilegeMethodSudo && bytes.HasPrefix(sc.pending[pStart:pEnd], []byte(sudoRSPromptPrefix))
	sc.feedback = sudoPromptFeedback(isSudoRS)
	sc.authHeaderConsumed += pEnd
	sc.pending = append(sc.pending[:0], sc.pending[pEnd:]...)
	select {
	case sc.state.promptCh <- struct{}{}:
		return nil
	default:
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
}

func (sc *streamScanner) trimSafeDiagPrefix() {
	keep := max(len(sc.state.tokens.ready), len(sc.state.tokens.prompt)) +
		max(defaultKeepTailHoldBytes, len(sudoRSPromptPrefix)+maxSudoRSSuffixBytes)
	if len(sc.pending) <= keep {
		return
	}
	cut := len(sc.pending) - keep
	sc.state.recordDiag(sc.pending[:cut])
	sc.authHeaderConsumed += cut
	sc.pending = append(sc.pending[:0], sc.pending[cut:]...)
}

func (sc *streamScanner) flushTailOnEOF(ctx context.Context) error {
	if !sc.isControl {
		if sc.preLocalDone {
			return nil
		}
		if err := sc.waitPreReadyFlushed(ctx); err != nil {
			return err
		}
		if !sc.preDiscarded && sc.state.readyFlag.Load() {
			sc.preLocalDone = true
		}
		return nil
	}
	if len(sc.pending) == 0 {
		return nil
	}
	if sc.state.readyFlag.Load() {
		sc.flushPendingToDst()
		return nil
	}
	sc.state.recordDiag(sc.pending)
	sc.pending = nil
	return nil
}

func (sc *streamScanner) flushPendingToDst() {
	if len(sc.pending) == 0 {
		return
	}
	sc.writeToDst(sc.pending)
	sc.pending = nil
}

func (sc *streamScanner) writeToDst(data []byte) {
	if sc.writeErr != nil || len(data) == 0 {
		return
	}
	chunk := sliceWithinBudget(data, sc.state.maxBytes, &sc.state.usedBytes, &sc.state.truncated)
	if len(chunk) == 0 {
		return
	}
	if _, err := sc.dst.Write(chunk); err != nil {
		sc.writeErr = err
		sc.dst = io.Discard
	}
}

func sliceWithinBudget(data []byte, maxBytes uint64, used *atomic.Uint64, truncated *atomic.Bool) []byte {
	if maxBytes == 0 {
		return data
	}
	for {
		cur := used.Load()
		if cur >= maxBytes {
			truncated.Store(true)
			return nil
		}
		take := min(uint64(len(data)), maxBytes-cur)
		if used.CompareAndSwap(cur, cur+take) {
			if take < uint64(len(data)) {
				truncated.Store(true)
			}
			return data[:take]
		}
	}
}
