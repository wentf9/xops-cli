package memtree

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type ForwardHandle struct {
	initialized bool
	spec        ports.ForwardSpec
	boundAddr   string
	transport   ports.TunnelTransport
	closer      io.Closer
	doneCh      chan struct{}
	closeOnce   sync.Once
	closed      atomic.Bool
	closeErr    error
}

func NewForwardHandle(spec ports.ForwardSpec, boundAddr string, transport ports.TunnelTransport, closer io.Closer) *ForwardHandle {
	return &ForwardHandle{
		initialized: true, spec: spec, boundAddr: boundAddr,
		transport: transport, closer: closer, doneCh: make(chan struct{}),
	}
}

func (h *ForwardHandle) IsValid() bool           { return h != nil && h.initialized && !h.closed.Load() }
func (h *ForwardHandle) Spec() ports.ForwardSpec { return h.spec }
func (h *ForwardHandle) BoundAddr() string       { return h.boundAddr }
func (h *ForwardHandle) Done() <-chan struct{}   { return h.doneCh }
func (h *ForwardHandle) Err() error              { return h.closeErr }

func (h *ForwardHandle) OpenChannel(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !h.IsValid() || h.transport == nil {
		return ports.ErrClosed
	}
	if h.spec.Direction() == ports.ForwardDynamic {
		hp, err := netaddr.ParseHostPort("127.0.0.1:80")
		if err != nil {
			return err
		}
		c, err := h.transport.DialTCP(ctx, hp)
		if err == nil && c != nil {
			_ = c.Close()
		}
		return err
	}
	_, c, err := OpenSimForwardChannel(ctx, h.transport, h.spec)
	if err == nil && c != nil {
		_ = c.Close()
	}
	return err
}

func (h *ForwardHandle) Close() error {
	if h == nil || !h.initialized {
		return nil
	}
	h.closeOnce.Do(func() {
		h.closed.Store(true)
		if h.closer != nil {
			h.closeErr = h.closer.Close()
		}
		close(h.doneCh)
	})
	return h.closeErr
}
