package lineedit

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	defaultMaxLineBytes  = 1 << 20
	defaultMaxPasteBytes = 64 << 10
)

type TermHandle interface {
	ReadContext(ctx context.Context, p []byte) (int, error)
	io.Writer
	Size() (cols, rows int, ok bool)
	ResizeEvents() <-chan struct{}
}

type CompleteFunc func(ctx context.Context, runes []rune, cursor int) complete.Result

type Config struct {
	Prompt         string
	MaxLineBytes   int
	MaxPasteBytes  int
	History        *history.Ring
	Complete       CompleteFunc
	CompleteWorker *complete.Worker
	ErrSyntax      error
	Localizer      *i18n.Localizer
	Session        *SessionState
	DisconnectCh   <-chan struct{}
	EscTimeout     time.Duration
	Style          termstyle.Styler
	SuppressOutput bool
}

type Result struct {
	Line         string
	EOF          bool
	Interrupted  bool
	Disconnected bool
}

type editState struct {
	prompt         string
	maxLineBytes   int
	maxPasteBytes  int
	hist           *history.Ring
	completeFn     CompleteFunc
	compWorker     *complete.Worker
	errSyntax      error
	loc            *i18n.Localizer
	session        *SessionState
	disconnectCh   <-chan struct{}
	escTimeout     time.Duration
	style          termstyle.Styler
	suppressOutput bool
	confirmMode    bool
	redrawSeq      uint64

	buf          []rune
	bufBytes     int
	cursor       int
	histIdx      int
	histBrowsing bool
	histPrefix   string
	savedDraft   []rune

	search histSearchState

	menu             compMenuState
	compReqID        uint64
	compLoading      bool
	compLoadingShown bool
	compStatus       string
	eofPending       bool

	rs renderState
}

func ReadLine(
	ctx context.Context,
	cfg Config,
	//xops:borrowed
	term TermHandle,
) (Result, error) {
	if ctx == nil {
		return Result{}, i18n.E(i18n.KeySFTPNilContext)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	return runEditState(ctx, newEditState(cfg), term)
}

func runEditState(
	ctx context.Context,
	st *editState,
	//xops:borrowed
	term TermHandle,
) (Result, error) {
	resizeCh := term.ResizeEvents()
	writeTermSessionToggle(term, true, st.suppressOutput)
	defer writeTermSessionToggle(term, false, st.suppressOutput)

	var res Result
	err := runTermSession(ctx, term, st.session.enqueueBytes, func(scopeCtx context.Context, tc *termChannel) error {
		var rErr error
		res, rErr = st.runLoop(scopeCtx, tc, resizeCh)
		return rErr
	})
	return res, err
}

func newEditState(cfg Config) *editState {
	maxLine := cfg.MaxLineBytes
	if maxLine <= 0 {
		maxLine = defaultMaxLineBytes
	}
	maxPaste := cfg.MaxPasteBytes
	if maxPaste <= 0 {
		maxPaste = defaultMaxPasteBytes
	}
	histIdx := 0
	if cfg.History != nil {
		histIdx = cfg.History.Len()
	}
	sess := cfg.Session
	if sess == nil {
		sess = NewSessionState()
	}
	return &editState{
		prompt:         SanitizeDisplay(cfg.Prompt),
		maxLineBytes:   maxLine,
		maxPasteBytes:  maxPaste,
		hist:           cfg.History,
		completeFn:     cfg.Complete,
		compWorker:     cfg.CompleteWorker,
		errSyntax:      cfg.ErrSyntax,
		loc:            cfg.Localizer,
		session:        sess,
		disconnectCh:   cfg.DisconnectCh,
		escTimeout:     cfg.EscTimeout,
		style:          cfg.Style,
		suppressOutput: cfg.SuppressOutput,
		histIdx:        histIdx,
		rs:             renderState{suppressOutput: cfg.SuppressOutput},
	}
}

func (st *editState) runLoop(ctx context.Context, tc *termChannel, resizeCh <-chan struct{}) (Result, error) {
	defer st.cancelCompletion()
	sz := tc.querySize()
	st.redraw(tc, sz)

	escT := newEscTimerState(st.escTimeout)
	defer escT.stop()

	compCh := st.workerResultsChan()
	for {
		res, done, err := st.stepLoop(ctx, tc, &resizeCh, &escT, compCh, &sz)
		if done || err != nil {
			return res, err
		}
	}
}

func (st *editState) workerResultsChan() <-chan complete.WorkerResult {
	if st.compWorker == nil {
		return nil
	}
	return st.compWorker.Results()
}

func (st *editState) stepLoop(
	ctx context.Context,
	tc *termChannel,
	resizeCh *<-chan struct{},
	escT *escTimerState,
	compCh <-chan complete.WorkerResult,
	sz *termSize,
) (Result, bool, error) {
	if st.canDrainPending() {
		res, done, err := st.drainPendingEvents(ctx, tc, *sz)
		if done || err != nil {
			return res, done, err
		}
	}
	if st.eofPending && !st.compLoading && !st.session.hasPending() {
		res, err := st.finishOnEOF(ctx, tc, *sz)
		return res, true, err
	}
	if st.consumeReadyComp(tc, compCh, *sz) {
		return Result{}, false, nil
	}
	escT.sync(st.session.pendingEsc())
	if !st.eofPending {
		tc.startRead()
	}
	return st.waitNextSignal(ctx, tc, resizeCh, escT, compCh, sz)
}

func (st *editState) consumeReadyComp(tc *termChannel, compCh <-chan complete.WorkerResult, sz termSize) bool {
	if compCh == nil {
		return false
	}
	select {
	case msg := <-compCh:
		if st.applyWorkerMessage(tc, msg) {
			st.redraw(tc, sz)
		}
		return true
	default:
		return false
	}
}

func (st *editState) waitNextSignal(
	ctx context.Context,
	tc *termChannel,
	resizeCh *<-chan struct{},
	escT *escTimerState,
	compCh <-chan complete.WorkerResult,
	sz *termSize,
) (Result, bool, error) {
	select {
	case <-ctx.Done():
		st.clearOnAbort(tc)
		return Result{}, true, ctx.Err()
	case <-st.disconnectCh:
		st.clearOnAbort(tc)
		return Result{Disconnected: true}, true, nil
	case _, ok := <-*resizeCh:
		if !ok {
			*resizeCh = nil
			return st.handleResizeClosed(ctx, tc, *sz)
		}
		return st.handleResizeSignal(ctx, tc, *resizeCh, sz)
	case chunk := <-tc.readCh:
		tc.consumeRead()
		return st.handleReadChunk(ctx, tc, chunk, *sz)
	case <-escT.ch:
		escT.fired()
		return st.handleEscTimeout(ctx, tc, *sz)
	case msg := <-compCh:
		return st.handleCompSignal(ctx, tc, msg, *sz)
	}
}

func (st *editState) clearOnAbort(tc *termChannel) {
	st.cancelCompletion()
	if chunk, hadRead := tc.stopRead(); hadRead && len(chunk.data) > 0 {
		st.session.enqueueBytes(chunk.data)
	}
	tc.write(buildClearFrameSeq(&st.rs))
}

func (st *editState) handleResizeClosed(ctx context.Context, tc *termChannel, sz termSize) (Result, bool, error) {
	chunk, hadRead := tc.stopRead()
	if hadRead {
		return st.handleReadChunk(ctx, tc, chunk, sz)
	}
	return Result{}, false, nil
}

func (st *editState) handleResizeSignal(
	ctx context.Context,
	tc *termChannel,
	resizeCh <-chan struct{},
	sz *termSize,
) (Result, bool, error) {
	chunk, hadRead := tc.stopRead()
	drainResizeSignals(resizeCh)
	*sz = tc.querySize()
	prevSeq := st.redrawSeq
	if hadRead {
		if res, done, err := st.consumeResizeReadChunk(ctx, tc, chunk, *sz); done || err != nil {
			return res, done, err
		}
	}
	if st.redrawSeq == prevSeq {
		st.redraw(tc, *sz)
	}
	return Result{}, false, nil
}

func (st *editState) consumeResizeReadChunk(
	ctx context.Context,
	tc *termChannel,
	chunk readChunk,
	sz termSize,
) (Result, bool, error) {
	if res, done, err := st.handleReadChunk(ctx, tc, chunk, sz); done || err != nil {
		return res, done, err
	}
	if st.canDrainPending() {
		return st.drainPendingEvents(ctx, tc, sz)
	}
	return Result{}, false, nil
}

func (st *editState) handleEscTimeout(ctx context.Context, tc *termChannel, sz termSize) (Result, bool, error) {
	chunk, hadRead := tc.stopRead()
	if hadRead && (len(chunk.data) > 0 || chunk.err != nil) {
		if res, done, err := st.handleReadChunk(ctx, tc, chunk, sz); done || err != nil {
			return res, done, err
		}
	}
	if pending, _ := st.session.pendingEsc(); pending {
		st.session.flushPendingEsc()
	}
	return Result{}, false, nil
}

func (st *editState) handleCompSignal(
	ctx context.Context,
	tc *termChannel,
	msg complete.WorkerResult,
	sz termSize,
) (Result, bool, error) {
	chunk, hadRead := tc.stopRead()
	if hadRead && len(chunk.data) > 0 {
		return st.handleReadChunk(ctx, tc, chunk, sz)
	}
	if hadRead && chunk.err != nil {
		if res, done, err := st.handleReadChunk(ctx, tc, chunk, sz); done || err != nil {
			return res, done, err
		}
	}
	if st.applyWorkerMessage(tc, msg) {
		st.redraw(tc, sz)
	}
	return Result{}, false, nil
}

func (st *editState) handleReadChunk(ctx context.Context, tc *termChannel, chunk readChunk, sz termSize) (Result, bool, error) {
	canceledLoading := false
	if len(chunk.data) > 0 {
		if st.compLoading {
			st.cancelCompletion()
			canceledLoading = true
		}
		st.session.enqueueBytes(chunk.data)
	}
	if chunk.err == nil {
		st.redrawIfLoadingCleared(ctx, tc, sz, canceledLoading)
		return Result{}, false, nil
	}
	if chunk.woken && ctx.Err() == nil && errors.Is(chunk.err, context.Canceled) {
		st.redrawIfLoadingCleared(ctx, tc, sz, canceledLoading)
		return Result{}, false, nil
	}
	if errors.Is(chunk.err, io.EOF) {
		st.eofPending = true
		st.redrawIfLoadingCleared(ctx, tc, sz, canceledLoading)
		return Result{}, false, nil
	}
	if ctx.Err() != nil {
		tc.write(buildClearFrameSeq(&st.rs))
		return Result{}, true, ctx.Err()
	}
	return Result{}, true, chunk.err
}

func (st *editState) redrawIfLoadingCleared(ctx context.Context, tc *termChannel, sz termSize, canceledLoading bool) {
	if canceledLoading && !st.session.hasPending() && ctx.Err() == nil {
		st.redraw(tc, sz)
	}
}

func (st *editState) finishOnEOF(ctx context.Context, tc *termChannel, sz termSize) (Result, error) {
	st.session.flushEOF()
	if st.session.hasPending() {
		res, done, err := st.drainPendingEvents(ctx, tc, sz)
		if done || err != nil {
			return res, err
		}
	}
	if st.session.pasteExceed {
		st.session.resetPaste()
		tc.write(buildTranscriptSeq(&st.rs, st.prompt, st.buf, "", st.style, st.confirmMode))
		return Result{}, i18n.EF(st.errSyntax, i18n.KeySFTPPasteTooLarge, i18n.Int("max", st.maxPasteBytes))
	}
	if st.session.inPaste {
		st.session.resetPaste()
		tc.write(buildClearFrameSeq(&st.rs))
		return Result{EOF: true}, nil
	}
	if len(st.buf) > 0 {
		tc.write(buildTranscriptSeq(&st.rs, st.prompt, st.buf, "", st.style, st.confirmMode))
		return Result{Line: string(st.buf), EOF: true}, nil
	}
	tc.write(buildTranscriptSeq(&st.rs, st.prompt, nil, "", st.style, st.confirmMode))
	return Result{EOF: true}, nil
}

func (st *editState) canDrainPending() bool {
	if !st.session.hasPending() {
		return false
	}
	if !st.compLoading {
		return true
	}
	ev, ok := st.session.peekPending()
	return ok && isLoadingCancelEvent(ev.Kind)
}

func isLoadingCancelEvent(kind EventKind) bool {
	return kind == EventCtrlC || kind == EventEscape || kind == EventCtrlG
}

func (st *editState) drainPendingEvents(ctx context.Context, tc *termChannel, sz termSize) (Result, bool, error) {
	for st.canDrainPending() {
		ev, ok := st.session.popPending()
		if !ok {
			break
		}
		if st.suppressOutput && ev.Kind == EventCtrlL {
			continue
		}
		res, done, err := st.dispatchEvent(ctx, ev, tc, sz)
		if done || err != nil {
			return res, done, err
		}
	}
	return Result{}, false, nil
}

func drainResizeSignals(ch <-chan struct{}) {
	if ch == nil {
		return
	}
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		default:
			return
		}
	}
}
