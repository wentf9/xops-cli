package forward

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/tunframe"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

type waitDoneProvider interface{ WaitDone() <-chan struct{} }

type connLimiter struct {
	slots    chan struct{}
	onReject func(context.Context)
}

func newConnLimiter(maxConns int, onReject func(context.Context)) *connLimiter {
	if maxConns <= 0 {
		return nil
	}
	return &connLimiter{
		slots:    make(chan struct{}, maxConns),
		onReject: onReject,
	}
}

func (l *connLimiter) tryAcquire() bool {
	if l == nil {
		return true
	}
	select {
	case l.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l *connLimiter) release() {
	if l == nil {
		return
	}
	<-l.slots
}

//xops:opaque
//xops:failclosed
type Handle struct {
	spec      ports.ForwardSpec
	boundAddr string
	nursery   *conc.Nursery
	doneCh    chan struct{}

	errMu    sync.Mutex
	firstErr error

	onStopOnce sync.Once
	onStop     func()

	activeConns atomic.Int64
	closed      atomic.Bool
	closeOnce   sync.Once
	valid       bool
}

func (h *Handle) IsValid() bool { return h != nil && h.valid && !h.closed.Load() }

func (h *Handle) Spec() ports.ForwardSpec {
	if h == nil || !h.valid {
		return algebraic.Zero[ports.ForwardSpec]()
	}
	return h.spec
}

func (h *Handle) BoundAddr() string {
	if h == nil || !h.valid {
		return ""
	}
	return h.boundAddr
}

func (h *Handle) ActiveConns() uint32 {
	if h == nil || !h.valid {
		return 0
	}
	n := h.activeConns.Load()
	if n <= 0 {
		return 0
	}
	return uint32(min(n, int64(math.MaxUint32)))
}

func (h *Handle) Done() <-chan struct{} {
	if h == nil || !h.valid {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return h.doneCh
}

func (h *Handle) Err() error {
	if h == nil || !h.valid {
		return ports.ErrClosed
	}
	h.errMu.Lock()
	defer h.errMu.Unlock()
	return h.firstErr
}

func (h *Handle) Close() error {
	if h == nil || !h.valid {
		return nil
	}
	h.closeOnce.Do(func() {
		h.closed.Store(true)
		h.cancelAndStop()
		_ = h.nursery.Close()
		<-h.doneCh
	})
	return nil
}

func (h *Handle) cancelAndStop() {
	tunframe.CancelThenClose(func() { h.nursery.Cancel(ports.ErrClosed) }, h.triggerStop)
}

func (h *Handle) recordErr(err error) {
	if err == nil || isBenignCloseErr(err) {
		return
	}
	h.errMu.Lock()
	if h.firstErr == nil {
		h.firstErr = err
	}
	h.errMu.Unlock()
}

func (h *Handle) triggerStop() {
	h.onStopOnce.Do(func() {
		if h.onStop != nil {
			h.onStop()
		}
	})
}

func (f *Forwarder) startListenerHandle(
	ctx context.Context,
	transport ports.TunnelTransport,
	spec ports.ForwardSpec,
	ln net.Listener,
	lim *connLimiter,
	scope string,
	handleConn connHandlerFunc,
) (*Handle, error) {
	n, err := conc.NewNursery(context.WithoutCancel(ctx))
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	bound := ""
	if ln.Addr() != nil {
		bound = ln.Addr().String()
	}
	if bound == "" {
		bound = spec.BindAddr()
	}
	traceOpt := extractTraceOpt(ctx)
	h := &Handle{
		spec:      spec,
		boundAddr: bound,
		nursery:   n,
		doneCh:    make(chan struct{}),
		onStop:    func() { _ = ln.Close() },
		valid:     true,
	}
	if err := n.Go(func(runCtx context.Context) error {
		defer close(h.doneCh)
		defer h.closed.Store(true)
		defer func() {
			h.triggerStop()
			f.emitStopDiag(traceOpt, scope, fmt.Sprintf("forward stopped direction=%s bound=%s", spec.Direction(), bound))
		}()
		err := runWithUpstreamWatch(runCtx, transport, h, func(wCtx context.Context) error {
			return f.serveBorrowedListener(wCtx, ln, lim, &h.activeConns, scope, handleConn)
		})
		h.recordErr(err)
		return nil
	}); err != nil {
		_ = ln.Close()
		close(h.doneCh)
		_ = n.Close()
		return nil, err
	}
	out, err := finishStartupHandle(ctx, h)
	if err != nil {
		return nil, err
	}
	f.emitDiag(ctx, ports.DiagnosticLevelMin, scope, fmt.Sprintf("forward started direction=%s bound=%s", spec.Direction(), bound))
	return out, nil
}

func finishStartupHandle(ctx context.Context, h *Handle) (*Handle, error) {
	if err := ctx.Err(); err != nil {
		_ = h.Close()
		return nil, err
	}
	return h, nil
}

func runWithUpstreamWatch(runCtx context.Context, transport ports.TunnelTransport, h *Handle, body func(context.Context) error) error {
	wp, ok := transport.(waitDoneProvider)
	if !ok {
		return body(runCtx)
	}
	done := wp.WaitDone()
	return conc.RunScoped(runCtx, func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			select {
			case <-done:
				h.cancelAndStop()
			case <-c.Done():
			}
			return nil
		}); err != nil {
			return err
		}
		return body(wCtx)
	})
}

func (f *Forwarder) serveBorrowedListener(
	ctx context.Context,
	//xops:borrowed
	ln net.Listener,
	lim *connLimiter,
	active *atomic.Int64,
	scope string,
	handleConn connHandlerFunc,
) error {
	return conc.RunWait(ctx, func(wCtx context.Context, connNursery *conc.Nursery) error {
		defer connNursery.Cancel(ports.ErrClosed)
		return chanconn.RunWithAbortWatchdog(wCtx, func() { _ = ln.Close() }, func() error {
			return f.acceptIntoNursery(wCtx, connNursery, ln, lim, active, scope, handleConn)
		})
	})
}

func (f *Forwarder) acceptIntoNursery(
	ctx context.Context,
	connNursery *conc.Nursery,
	//xops:borrowed
	ln net.Listener,
	lim *connLimiter,
	active *atomic.Int64,
	scope string,
	handleConn connHandlerFunc,
) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			cont, retErr := f.classifyAcceptErr(ctx, err, scope)
			if cont {
				continue
			}
			return retErr
		}
		if !lim.tryAcquire() {
			rejectLimitedConn(ctx, conn, lim)
			continue
		}
		if err := spawnConnWorker(connNursery, conn, lim, active, handleConn); err != nil {
			return nil
		}
	}
}

func (f *Forwarder) classifyAcceptErr(ctx context.Context, err error, scope string) (cont bool, retErr error) {
	if errors.Is(err, osfs.ErrUnauthorizedPeer) && ctx.Err() == nil {
		f.emitDiag(ctx, ports.DiagnosticLevelMax, scope, "rejected unauthorized local unix peer connection")
		return true, nil
	}
	if ctx.Err() != nil || isBenignCloseErr(err) {
		return false, nil
	}
	return false, err
}

func rejectLimitedConn(ctx context.Context, conn net.Conn, lim *connLimiter) {
	_ = conn.Close()
	if lim != nil && lim.onReject != nil {
		lim.onReject(ctx)
	}
}

func spawnConnWorker(n *conc.Nursery, conn net.Conn, lim *connLimiter, active *atomic.Int64, handleConn connHandlerFunc) error {
	if active != nil {
		active.Add(1)
	}
	if err := n.Go(func(cCtx context.Context) error {
		if active != nil {
			defer active.Add(-1)
		}
		defer lim.release()
		defer func() { _ = conn.Close() }()
		_ = handleConn(cCtx, conn)
		return nil
	}); err != nil {
		if active != nil {
			active.Add(-1)
		}
		lim.release()
		_ = conn.Close()
		return err
	}
	return nil
}
