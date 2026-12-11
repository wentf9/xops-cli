package simports

import (
	"bytes"
	"context"
	"io"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type TerminalPort struct {
	simBase
	interactive      bool
	size             ports.TerminalSize
	suspendErr       error
	suspendV         security.Verdict
	suspendHandleErr error
	suspendCount     atomic.Uint64
	inData           []byte
	blockInput       bool
	ttyStdin         *simTTYStdinSource
	outBuf           bytes.Buffer
	resizes          []ports.TerminalSize
}

func NewTerminalPort(interactive bool, cols, rows uint16) *TerminalPort {
	sz, err := ports.NewTerminalSize(cols, rows)
	if err != nil {
		sz, _ = ports.NewTerminalSize(80, 24)
	}
	return &TerminalPort{simBase: newSimBase(), interactive: interactive, size: sz, suspendV: security.VerdictAllow}
}

func (t *TerminalPort) SetSuspendResult(v security.Verdict, err error) {
	t.withLock(func() { t.suspendV, t.suspendErr = v, err })
}
func (t *TerminalPort) SetHandleSuspendErr(err error) {
	t.withLock(func() { t.suspendHandleErr = err })
}
func (t *TerminalPort) SuspendCount() uint64 {
	if !t.ok() {
		return 0
	}
	return t.suspendCount.Load()
}
func (t *TerminalPort) SetInput(data []byte) {
	t.withLock(func() { t.inData = bytes.Clone(data) })
}
func (t *TerminalPort) SetBlockInputAfterData(block bool) {
	t.withLock(func() { t.blockInput = block })
}
func (t *TerminalPort) QueueResize(sizes ...ports.TerminalSize) {
	t.withLock(func() {
		for _, sz := range sizes {
			if sz.IsValid() {
				t.resizes = append(t.resizes, sz)
			}
		}
	})
}
func (t *TerminalPort) Output() []byte {
	return withLockRet(&t.simBase, nil, func() []byte { return bytes.Clone(t.outBuf.Bytes()) })
}
func (t *TerminalPort) IsInteractive() bool {
	return withLockRet(&t.simBase, false, func() bool { return t.interactive })
}
func (t *TerminalPort) Size() (out ports.TerminalSize, err error) {
	return out, withLockRet(&t.simBase, ErrSimNotInitialized, func() error {
		if !t.interactive {
			return ports.ErrUnsupported
		}
		out = t.size
		return nil
	})
}
func (t *TerminalPort) CanSuspendProcessGroup() (v security.Verdict, err error) {
	if !t.ok() {
		return security.VerdictDeny, ErrSimNotInitialized
	}
	t.withLock(func() { v, err = t.suspendV, t.suspendErr })
	if err != nil {
		return security.VerdictDeny, err
	}
	return v.Normalize(), nil
}

//xops:syncclosure
//xops:borrowed
func (t *TerminalPort) WithRawTerminal(ctx context.Context, fn func(term ports.TerminalHandle) error) error {
	if err := t.checkFn(ctx, fn != nil, "term.raw"); err != nil {
		return err
	}
	sz, err := t.Size()
	if err != nil {
		return err
	}
	var inSnap []byte
	var blockInput bool
	var resizeSnap []ports.TerminalSize
	t.withLock(func() {
		inSnap, blockInput, resizeSnap, t.resizes = bytes.Clone(t.inData), t.blockInput, slices.Clone(t.resizes), nil
	})
	inner, expire := memtree.NewTerminalHandle(sz, inSnap, blockInput, resizeSnap, func(p []byte) {
		t.withLock(func() { _, _ = t.outBuf.Write(p) })
	})
	h := &terminalHandle{port: t, inner: inner}
	defer func() {
		h.expired.Store(true)
		expire()
	}()
	return fn(h)
}

//xops:syncclosure
//xops:borrowed
func (t *TerminalPort) WithNativeTTYFiles(ctx context.Context, fn func(stdin, stdout, stderr *ports.NativeTTYFile) error) error {
	if err := t.checkFn(ctx, fn != nil, "term.native_tty"); err != nil {
		return err
	}
	return ports.ErrUnsupported
}

func (t *TerminalPort) TTYStdin() io.Reader {
	if !t.ok() {
		return nil
	}
	var src *simTTYStdinSource
	t.withLock(func() {
		if t.ttyStdin == nil {
			t.ttyStdin = &simTTYStdinSource{port: t}
		}
		src = t.ttyStdin
	})
	return src
}

//xops:syncclosure
func (t *TerminalPort) WrapCancelableStdin(ctx context.Context, src io.Reader, fn func(stdin io.Reader) error) error {
	if err := t.checkFn(ctx, fn != nil, "term.cancelable_stdin"); err != nil {
		return err
	}
	if src == nil {
		return fn(nil)
	}
	var interactive bool
	var bound *simTTYStdinSource
	var inSnap []byte
	var blockInput bool
	t.withLock(func() {
		interactive, bound = t.interactive, t.ttyStdin
		if interactive && bound != nil {
			inSnap, blockInput = bytes.Clone(t.inData), t.blockInput
		}
	})
	ttySrc, isBound := src.(*simTTYStdinSource)
	if !interactive || !isBound || bound == nil || ttySrc != bound {
		return fn(src)
	}
	wrapped := &cancelableStdinReader{
		scopeDone:  ctx.Done(),
		inR:        bytes.NewReader(inSnap),
		blockInput: blockInput,
		stopCh:     make(chan struct{}),
	}
	defer wrapped.close()
	return fn(wrapped)
}

type simTTYStdinSource struct {
	port *TerminalPort
}

func (s *simTTYStdinSource) Read(_ []byte) (int, error) { return 0, io.EOF }

type cancelableStdinReader struct {
	scopeDone  <-chan struct{}
	mu         sync.Mutex
	inR        *bytes.Reader
	blockInput bool
	stopCh     chan struct{}
	closeOnce  sync.Once
	closed     atomic.Bool
}

func (r *cancelableStdinReader) close() {
	r.closed.Store(true)
	r.closeOnce.Do(func() { close(r.stopCh) })
}

func (r *cancelableStdinReader) Read(p []byte) (int, error) {
	return r.readWithDone(nil, nil, p)
}

func (r *cancelableStdinReader) ReadContext(ctx context.Context, p []byte) (int, error) {
	if ctx == nil {
		return 0, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return r.readWithDone(ctx.Done(), ctx.Err, p)
}

func (r *cancelableStdinReader) readWithDone(reqDone <-chan struct{}, reqErr func() error, p []byte) (int, error) {
	if r == nil || r.closed.Load() {
		return 0, io.EOF
	}
	r.mu.Lock()
	n, err := r.inR.Read(p)
	r.mu.Unlock()
	if n > 0 || err != io.EOF || !r.blockInput {
		return n, err
	}
	select {
	case <-reqDone:
		return 0, reqErr()
	case <-r.scopeDone:
		return 0, io.EOF
	case <-r.stopCh:
		return 0, io.EOF
	}
}

type terminalHandle struct {
	port    *TerminalPort
	inner   *memtree.TerminalHandle
	expired atomic.Bool
}

func (h *terminalHandle) Read(p []byte) (int, error)              { return h.inner.Read(p) }
func (h *terminalHandle) Write(p []byte) (int, error)             { return h.inner.Write(p) }
func (h *terminalHandle) Size() (ports.TerminalSize, error)       { return h.inner.Size() }
func (h *terminalHandle) ResizeEvents() <-chan ports.TerminalSize { return h.inner.ResizeEvents() }

//xops:syncclosure
func (h *terminalHandle) Relay(ctx context.Context, remoteIn io.Writer, remoteOut io.Reader, onResize func(ctx context.Context, size ports.TerminalSize) error) error {
	return h.inner.Relay(ctx, remoteIn, remoteOut, onResize)
}

func (h *terminalHandle) Suspend() error {
	if h == nil || h.port == nil || h.expired.Load() {
		return ports.ErrHandleExpired
	}
	v, err := h.port.CanSuspendProcessGroup()
	if err != nil {
		return err
	}
	if !v.Allowed() {
		return ports.ErrPermissionDenied
	}
	if sErr := withLockRet(&h.port.simBase, nil, func() error { return h.port.suspendHandleErr }); sErr != nil {
		return sErr
	}
	h.port.suspendCount.Add(1)
	return nil
}
