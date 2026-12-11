package sys

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
)

type terminalHandle struct {
	owner     *Terminal
	resizeCh  <-chan ports.TerminalSize
	ctrl      rawModeController
	inputOnly bool
	writeMu   sync.Mutex
	active    atomic.Bool
}

var _ ports.SuspendableTerminalHandle = (*terminalHandle)(nil)

func (t *Terminal) newHandle(resizeCh <-chan ports.TerminalSize) *terminalHandle {
	return t.newHandleWithController(resizeCh, nil)
}

func (t *Terminal) newHandleWithController(resizeCh <-chan ports.TerminalSize, ctrl rawModeController) *terminalHandle {
	h := &terminalHandle{owner: t, resizeCh: resizeCh, ctrl: ctrl}
	h.active.Store(true)
	return h
}

func (h *terminalHandle) expire() {
	if h != nil {
		h.active.Store(false)
	}
}

func (h *terminalHandle) isActive() bool {
	return h != nil && h.owner != nil && h.active.Load()
}

func (h *terminalHandle) Read(p []byte) (int, error) {
	if !h.isActive() {
		return 0, ports.ErrHandleExpired
	}
	if h.owner.isFileMode {
		return h.owner.inFile.Read(p)
	}
	return h.owner.streamIn.Read(p)
}

func (h *terminalHandle) Write(p []byte) (int, error) {
	if !h.isActive() {
		return 0, ports.ErrHandleExpired
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if !h.isActive() {
		return 0, ports.ErrHandleExpired
	}
	if h.owner.isFileMode {
		return h.owner.outFile.Write(p)
	}
	return h.owner.streamOut.Write(p)
}

func (h *terminalHandle) Suspend() error {
	if !h.isActive() {
		return ports.ErrHandleExpired
	}
	if h.ctrl == nil {
		return ports.ErrUnsupported
	}
	return h.ctrl.suspend()
}

func (h *terminalHandle) Size() (ports.TerminalSize, error) {
	if !h.isActive() {
		return algebraic.Zero[ports.TerminalSize](), ports.ErrHandleExpired
	}
	if h.inputOnly {
		return h.owner.InputSize()
	}
	return h.owner.Size()
}

func (h *terminalHandle) ResizeEvents() <-chan ports.TerminalSize {
	if !h.isActive() {
		return nil
	}
	return h.resizeCh
}

//xops:syncclosure
func (h *terminalHandle) Relay(
	ctx context.Context,
	remoteIn io.Writer,
	remoteOut io.Reader,
	onResize func(ctx context.Context, size ports.TerminalSize) error,
) error {
	if err := h.checkRelayArgs(ctx, remoteIn, remoteOut); err != nil {
		return err
	}
	localIn, unblock, closeReader, err := h.openCancelableInput()
	if err != nil {
		return err
	}
	defer closeReader()

	var unblockOnce sync.Once
	triggerUnblock := func() {
		unblockOnce.Do(unblock)
	}
	stopParent := watchAfterCancel(ctx, triggerUnblock)
	defer stopParent()

	remoteDone := make(chan struct{})
	var closeRemoteDoneOnce sync.Once
	markRemoteDone := func() {
		closeRemoteDoneOnce.Do(func() { close(remoteDone) })
	}
	return conc.RunScoped(ctx, func(scopeCtx context.Context, n *conc.Nursery) error {
		stopScope := watchAfterCancel(scopeCtx, triggerUnblock)
		defer stopScope()
		defer func() {
			markRemoteDone()
			triggerUnblock()
		}()

		if err := n.Go(func(c context.Context) error {
			return pumpLocalInput(c, ctx, localIn, remoteIn, remoteDone)
		}); err != nil {
			return err
		}
		if onResize != nil {
			if err := n.Go(func(c context.Context) error {
				return pumpResizeLoop(c, ctx, h.resizeCh, remoteDone, onResize)
			}); err != nil {
				return err
			}
		}
		return copyRemoteOutput(scopeCtx, h, remoteOut)
	})
}

func (h *terminalHandle) checkRelayArgs(ctx context.Context, remoteIn io.Writer, remoteOut io.Reader) error {
	if !h.isActive() {
		return ports.ErrHandleExpired
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	if remoteIn == nil || remoteOut == nil {
		return ports.ErrInvalidArgument
	}
	return ctx.Err()
}

func (h *terminalHandle) openCancelableInput() (r io.Reader, unblock, cleanup func(), err error) {
	if h.owner.isFileMode {
		return newCancelableFileReaderOS(h.owner.inFile)
	}
	unblock = func() {}
	if h.owner.unblockFn != nil {
		unblock = h.owner.unblockFn
	}
	return h.owner.streamIn, unblock, func() {}, nil
}

func pumpLocalInput(scopeCtx, parentCtx context.Context, localIn io.Reader, remoteIn io.Writer, remoteDone <-chan struct{}) error {
	buf := make([]byte, 4096)
	for {
		if err := parentCtx.Err(); err != nil {
			return err
		}
		n, rErr := localIn.Read(buf)
		if n > 0 {
			if _, wErr := remoteIn.Write(buf[:n]); wErr != nil {
				return wErr
			}
		}
		if rErr != nil {
			return handleLocalInputEnd(scopeCtx, parentCtx, rErr, remoteIn, remoteDone)
		}
	}
}

func handleLocalInputEnd(scopeCtx, parentCtx context.Context, rErr error, remoteIn io.Writer, remoteDone <-chan struct{}) error {
	if errors.Is(rErr, errInputCanceled) {
		if err := parentCtx.Err(); err != nil {
			return err
		}
		if isClosedChan(remoteDone) {
			return nil
		}
		return scopeCtx.Err()
	}
	if errors.Is(rErr, io.EOF) {
		if parentCtx.Err() == nil && !isClosedChan(remoteDone) {
			if cl, ok := remoteIn.(io.Closer); ok {
				_ = cl.Close()
			}
		}
		return parentCtx.Err()
	}
	return rErr
}

func copyRemoteOutput(scopeCtx context.Context, dst io.Writer, remoteOut io.Reader) error {
	buf := make([]byte, 4096)
	for {
		if err := scopeCtx.Err(); err != nil {
			return err
		}
		n, rErr := remoteOut.Read(buf)
		if n > 0 {
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				return wErr
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) || (scopeCtx.Err() != nil && errors.Is(rErr, io.ErrClosedPipe)) {
				return scopeCtx.Err()
			}
			return rErr
		}
	}
}

func pumpResizeLoop(scopeCtx, parentCtx context.Context, ch <-chan ports.TerminalSize, remoteDone <-chan struct{}, onResize func(context.Context, ports.TerminalSize) error) error {
	for {
		sz, ok, done, err := nextResizeOrDone(scopeCtx, parentCtx, ch, remoteDone, onResize)
		if err != nil || done || !ok {
			return err
		}
		if err := onResize(parentCtx, sz); err != nil {
			return err
		}
	}
}

func nextResizeOrDone(
	scopeCtx, parentCtx context.Context,
	ch <-chan ports.TerminalSize,
	remoteDone <-chan struct{},
	onResize func(context.Context, ports.TerminalSize) error,
) (ports.TerminalSize, bool, bool, error) {
	select {
	case sz, ok := <-ch:
		return sz, ok, !ok, nil
	default:
	}
	select {
	case sz, ok := <-ch:
		return sz, ok, !ok, nil
	case <-remoteDone:
		return finishResizeOnStop(parentCtx, parentCtx.Err(), ch, onResize)
	case <-scopeCtx.Done():
		return finishResizeOnStop(parentCtx, scopeCtx.Err(), ch, onResize)
	}
}

func finishResizeOnStop(
	parentCtx context.Context,
	stopErr error,
	ch <-chan ports.TerminalSize,
	onResize func(context.Context, ports.TerminalSize) error,
) (ports.TerminalSize, bool, bool, error) {
	var zero ports.TerminalSize
	if parentCtx.Err() == nil {
		if err := drainBufferedResizes(parentCtx, ch, onResize); err != nil {
			return zero, false, true, err
		}
	}
	return zero, false, true, stopErr
}

func drainBufferedResizes(parentCtx context.Context, ch <-chan ports.TerminalSize, onResize func(context.Context, ports.TerminalSize) error) error {
	for {
		select {
		case sz, ok := <-ch:
			if !ok {
				return nil
			}
			if err := onResize(parentCtx, sz); err != nil {
				return err
			}
		default:
			return nil
		}
	}
}

func isClosedChan(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
