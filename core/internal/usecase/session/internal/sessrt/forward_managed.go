package sessrt

import (
	"cmp"
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type ManagedForward struct {
	valid                            bool
	spec                             ports.ForwardSpec
	boundAddr                        string
	handle                           ports.ForwardHandle
	conn                             ports.TransportConn
	nursery                          *conc.Nursery
	doneCh                           chan struct{}
	closed                           atomic.Bool
	remaining                        atomic.Int32
	ioCloseOnce, doneOnce, closeOnce sync.Once
	err                              sessplan.FirstErr
}

func StartManagedForward(
	leaseCtx, revokeCtx context.Context,
	forwarder ports.ForwarderPort,
	conn ports.TransportConn,
	spec ports.ForwardSpec,
	bindOpts ports.ForwardBindOptions,
) (*ManagedForward, error) {
	if err := leaseCtx.Err(); err != nil {
		return nil, err
	}
	fh, err := forwarder.StartForward(revokeCtx, conn, spec, bindOpts)
	if err != nil {
		return nil, err
	}
	if leaseCtx.Err() != nil || fh == nil || !fh.IsValid() || fh.BoundAddr() == "" {
		_ = sessplan.CloseClosers(fh)
		return nil, cmp.Or(leaseCtx.Err(), domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForwardHandle")))
	}
	mf := &ManagedForward{valid: true, spec: spec, boundAddr: fh.BoundAddr(), handle: fh, conn: conn, doneCh: make(chan struct{})}
	return finishManagedForward(revokeCtx, mf, func(wCtx context.Context) error {
		return mf.watchHandle(wCtx, fh)
	})
}

func (f *ManagedForward) watchHandle(wCtx context.Context, fh ports.ForwardHandle) error {
	defer func() { _ = f.closeIO() }()
	if wCtx.Err() != nil {
		return nil
	}
	select {
	case <-wCtx.Done():
	case <-fh.Done():
		if wCtx.Err() == nil && !f.closed.Load() {
			if fErr := fh.Err(); fErr != nil {
				f.err.Record(fErr)
			} else if !f.conn.IsAlive() {
				f.err.Record(ports.ErrClosed)
			}
		}
	}
	return nil
}

func finishManagedForward(revokeCtx context.Context, mf *ManagedForward, workers ...func(context.Context) error) (*ManagedForward, error) {
	n, err := conc.NewNursery(revokeCtx)
	if err != nil {
		_ = mf.closeIO()
		mf.markDone()
		return nil, err
	}
	mf.nursery = n
	mf.remaining.Store(int32(len(workers)))
	for _, w := range workers {
		worker := w
		if err := n.Go(func(wCtx context.Context) error {
			defer func() {
				if mf.remaining.Add(-1) == 0 {
					_ = mf.closeIO()
					mf.markDone()
				}
			}()
			return worker(wCtx)
		}); err != nil {
			_ = mf.Close()
			return nil, err
		}
	}
	return mf, nil
}

func (f *ManagedForward) IsValid() bool { return f != nil && f.valid }

func (f *ManagedForward) IsActive() bool {
	return f != nil && f.valid && !f.closed.Load() && f.handle != nil && f.handle.IsValid()
}

func (f *ManagedForward) Spec() ports.ForwardSpec {
	if f == nil {
		return algebraic.Zero[ports.ForwardSpec]()
	}
	return f.spec
}

func (f *ManagedForward) BoundAddr() string {
	if f == nil {
		return ""
	}
	return f.boundAddr
}

func (f *ManagedForward) Done() <-chan struct{} {
	if f == nil {
		return nil
	}
	return f.doneCh
}

func (f *ManagedForward) Handle() ports.ForwardHandle {
	if f == nil {
		return nil
	}
	return f.handle
}

func (f *ManagedForward) Err() error {
	if f == nil || !f.valid {
		return ports.ErrClosed
	}
	if f.handle != nil {
		return cmp.Or(f.handle.Err(), f.err.Get())
	}
	return f.err.Get()
}

func (f *ManagedForward) closeIO() error {
	var err error
	f.ioCloseOnce.Do(func() {
		f.closed.Store(true)
		err = sessplan.CloseClosers(f.handle, f.conn)
		f.err.Record(err)
	})
	return err
}

func (f *ManagedForward) markDone() {
	f.doneOnce.Do(func() { close(f.doneCh) })
}

func (f *ManagedForward) Close() error {
	if f == nil || !f.valid {
		return nil
	}
	f.closeOnce.Do(func() {
		f.closed.Store(true)
		f.nursery.Cancel(ports.ErrClosed)
		f.err.Record(errors.Join(f.closeIO(), f.nursery.Close()))
		f.markDone()
	})
	return f.Err()
}
