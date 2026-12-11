package lineedit

import (
	"context"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
)

const (
	inputChunkBytes   = 4096
	defaultEscTimeout = 50 * time.Millisecond
)

type termSize struct {
	cols int
	rows int
}

type ioCmdKind uint8

const (
	ioCmdInvalid ioCmdKind = iota
	ioCmdWrite
	ioCmdQuerySize
	ioCmdStartRead
	ioCmdDone
)

type ioCmd struct {
	kind ioCmdKind
	text string
}

type readChunk struct {
	data  []byte
	err   error
	woken bool
}

type readWakeGate struct {
	mu       sync.Mutex
	cancel   context.CancelFunc
	wantWake bool
}

func (g *readWakeGate) arm() {
	g.mu.Lock()
	g.wantWake = false
	g.cancel = nil
	g.mu.Unlock()
}

func (g *readWakeGate) attach(cancel context.CancelFunc) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.wantWake {
		return false
	}
	g.cancel = cancel
	return true
}

func (g *readWakeGate) finish() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cancel = nil
	woken := g.wantWake
	g.wantWake = false
	return woken
}

func (g *readWakeGate) trigger() {
	g.mu.Lock()
	g.wantWake = true
	cancel := g.cancel
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

type termChannel struct {
	cmdCh    chan ioCmd
	ackCh    chan struct{}
	sizeCh   chan termSize
	readCh   chan readChunk
	wake     *readWakeGate
	onUnread func([]byte)
	reading  bool
	doneSent bool
}

func (tc *termChannel) write(text string) {
	if text == "" {
		return
	}
	tc.cmdCh <- ioCmd{kind: ioCmdWrite, text: text}
	<-tc.ackCh
}

func (tc *termChannel) querySize() termSize {
	tc.cmdCh <- ioCmd{kind: ioCmdQuerySize}
	return <-tc.sizeCh
}

func (tc *termChannel) startRead() {
	if tc.reading {
		return
	}
	tc.wake.arm()
	tc.reading = true
	tc.cmdCh <- ioCmd{kind: ioCmdStartRead}
}

func (tc *termChannel) consumeRead() {
	tc.reading = false
}

func (tc *termChannel) stopRead() (readChunk, bool) {
	if !tc.reading {
		return readChunk{}, false
	}
	tc.wake.trigger()
	chunk := <-tc.readCh
	tc.reading = false
	return chunk, true
}

func (tc *termChannel) sendDoneSafe() {
	if tc.doneSent {
		return
	}
	if tc.reading {
		if chunk, had := tc.stopRead(); had && len(chunk.data) > 0 && tc.onUnread != nil {
			tc.onUnread(chunk.data)
		}
	}
	tc.doneSent = true
	tc.cmdCh <- ioCmd{kind: ioCmdDone}
}

//xops:syncclosure
func runTermSession(
	ctx context.Context,
	//xops:borrowed
	term TermHandle,
	onUnread func([]byte),
	runLoop func(scopeCtx context.Context, tc *termChannel) error,
) error {
	tc := &termChannel{
		cmdCh:    make(chan ioCmd),
		ackCh:    make(chan struct{}),
		sizeCh:   make(chan termSize),
		readCh:   make(chan readChunk, 1),
		wake:     &readWakeGate{},
		onUnread: onUnread,
	}
	var loopErr error
	nErr := conc.RunScoped(ctx, func(scopeCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(gCtx context.Context) error {
			defer tc.sendDoneSafe()
			loopErr = runLoop(gCtx, tc)
			return nil
		}); err != nil {
			return err
		}
		driveTermIO(scopeCtx, tc, term)
		return nil
	})
	if loopErr != nil {
		return loopErr
	}
	return nErr
}

func driveTermIO(
	scopeCtx context.Context,
	tc *termChannel,
	//xops:borrowed
	term TermHandle,
) {
	buf := make([]byte, inputChunkBytes)
	for cmd := range tc.cmdCh {
		switch cmd.kind {
		case ioCmdWrite:
			_, _ = io.WriteString(term, cmd.text)
			tc.ackCh <- struct{}{}
		case ioCmdQuerySize:
			tc.sizeCh <- queryTermSize(term)
		case ioCmdStartRead:
			tc.readCh <- readOneTermChunk(scopeCtx, tc.wake, term, buf)
		case ioCmdDone:
			return
		}
	}
}

func readOneTermChunk(
	scopeCtx context.Context,
	wake *readWakeGate,
	//xops:borrowed
	term TermHandle,
	buf []byte,
) readChunk {
	readCtx, readCancel := context.WithCancel(scopeCtx)
	if !wake.attach(readCancel) {
		readCancel()
		return readChunk{woken: true}
	}
	n, err := term.ReadContext(readCtx, buf)
	woken := wake.finish()
	readCancel()
	var data []byte
	if n > 0 {
		data = slices.Clone(buf[:n])
	}
	return readChunk{data: data, err: err, woken: woken}
}

func queryTermSize(
	//xops:borrowed
	term TermHandle,
) termSize {
	cols, rows, ok := term.Size()
	if !ok || cols <= 0 {
		cols = defaultTermCols
	}
	if !ok || rows <= 0 {
		rows = defaultTermRows
	}
	return termSize{cols: cols, rows: rows}
}

type escTimerState struct {
	timeout time.Duration
	timer   *time.Timer
	ch      <-chan time.Time
	seq     uint64
}

func newEscTimerState(timeout time.Duration) escTimerState {
	if timeout <= 0 {
		timeout = defaultEscTimeout
	}
	return escTimerState{timeout: timeout}
}

func (e *escTimerState) sync(pending bool, seq uint64) {
	if !pending {
		e.stop()
		return
	}
	if e.ch != nil && e.seq == seq {
		return
	}
	e.stop()
	if e.timer == nil {
		e.timer = time.NewTimer(e.timeout)
	} else {
		e.timer.Reset(e.timeout)
	}
	e.seq = seq
	e.ch = e.timer.C
}

func (e *escTimerState) fired() {
	e.ch = nil
}

func (e *escTimerState) stop() {
	if e.timer != nil {
		if !e.timer.Stop() {
			select {
			case <-e.timer.C:
			default:
			}
		}
	}
	e.ch = nil
}
