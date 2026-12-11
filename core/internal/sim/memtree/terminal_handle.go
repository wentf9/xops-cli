package memtree

import (
	"bytes"
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/ports"
)

type TerminalHandle struct {
	size       ports.TerminalSize
	inMu       sync.Mutex
	inR        *bytes.Reader
	blockAfter bool
	writeMu    sync.Mutex
	onWrite    func([]byte)
	stopMu     sync.Mutex
	stopCh     chan struct{}
	resizeCh   chan ports.TerminalSize
	valid      bool
	expired    atomic.Bool
}

func NewTerminalHandle(size ports.TerminalSize, inSnap []byte, blockAfter bool, resizes []ports.TerminalSize, onWrite func([]byte)) (*TerminalHandle, func()) {
	resizeCh := make(chan ports.TerminalSize, max(4, len(resizes)))
	for _, rsz := range resizes {
		resizeCh <- rsz
	}
	h := &TerminalHandle{size: size, inR: bytes.NewReader(inSnap), blockAfter: blockAfter, onWrite: onWrite, resizeCh: resizeCh, valid: true}
	return h, func() { h.expired.Store(true); close(resizeCh) }
}

func (h *TerminalHandle) alive() bool                             { return h != nil && h.valid && !h.expired.Load() }
func (h *TerminalHandle) ResizeEvents() <-chan ports.TerminalSize { return h.resizeCh }
func (h *TerminalHandle) setStopCh(ch chan struct{}) {
	h.stopMu.Lock()
	h.stopCh = ch
	h.stopMu.Unlock()
}
func (h *TerminalHandle) currentStopCh() chan struct{} {
	h.stopMu.Lock()
	ch := h.stopCh
	h.stopMu.Unlock()
	return ch
}

func (h *TerminalHandle) Read(p []byte) (int, error) {
	if !h.alive() {
		return 0, ports.ErrHandleExpired
	}
	h.inMu.Lock()
	var n int
	var err error
	if h.inR != nil {
		n, err = h.inR.Read(p)
	} else {
		err = io.EOF
	}
	h.inMu.Unlock()
	if n > 0 || err != io.EOF || !h.blockAfter {
		return n, err
	}
	if ch := h.currentStopCh(); ch != nil {
		<-ch
	}
	return 0, io.EOF
}

func (h *TerminalHandle) Write(p []byte) (int, error) {
	if !h.alive() {
		return 0, ports.ErrHandleExpired
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if h.onWrite != nil {
		h.onWrite(p)
	}
	return len(p), nil
}

func (h *TerminalHandle) Size() (out ports.TerminalSize, err error) {
	if !h.alive() {
		return out, ports.ErrHandleExpired
	}
	return h.size, nil
}

//xops:syncclosure
func (h *TerminalHandle) Relay(ctx context.Context, remoteIn io.Writer, remoteOut io.Reader, onResize func(ctx context.Context, size ports.TerminalSize) error) error {
	if !h.alive() {
		return ports.ErrHandleExpired
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if remoteIn == nil || remoteOut == nil {
		return ports.ErrInvalidArgument
	}
	stopCh := make(chan struct{})
	var stopOnce sync.Once
	triggerStop := func() { stopOnce.Do(func() { close(stopCh) }) }
	h.setStopCh(stopCh)
	defer func() { triggerStop(); h.setStopCh(nil) }()
	return RelayTerminalStreams(ctx, h, h, remoteIn, remoteOut, h.resizeCh, onResize, triggerStop)
}
