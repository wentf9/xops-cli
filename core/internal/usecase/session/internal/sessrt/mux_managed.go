package sessrt

import (
	"cmp"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type muxActivityReq struct {
	delta int
	ack   chan struct{}
}

//xops:opaque
//xops:failclosed
type ManagedMuxMaster struct {
	valid, relClosed                        bool
	socketPath                              pathalg.LocalSourcePath
	effectiveMaster                         option.ControlMasterMode
	effectivePersist                        option.ControlPersistSpec
	conn                                    ports.TransportConn
	workNursery, reaperNursery              *conc.Nursery
	activityCh                              chan muxActivityReq
	doneCh, relReady                        chan struct{}
	closed                                  atomic.Bool
	connCloseOnce, workCloseOnce, closeOnce sync.Once
	serveErr                                sessplan.FirstErr
	relMu                                   sync.Mutex
	releaseFn                               func()
}

func StartManagedMuxMaster(
	leaseCtx, revokeCtx context.Context,
	conn ports.TransportConn,
	muxPort ports.MuxSocketPort,
	forwarder ports.ForwarderPort,
	clk ports.Clock,
	sockPath pathalg.LocalSourcePath,
	effMaster option.ControlMasterMode,
	effPersist option.ControlPersistSpec,
	serveOpts ports.MuxServeOptions,
) (*ManagedMuxMaster, error) {
	if err := leaseCtx.Err(); err != nil {
		return nil, err
	}
	if !serveOpts.IsValid() {
		serveOpts = ports.DefaultMuxServeOptions()
	}
	workN, err := conc.NewNursery(revokeCtx)
	if err != nil {
		return nil, err
	}
	reaperN, err := conc.NewNursery(revokeCtx)
	if err != nil {
		_ = workN.Close()
		return nil, err
	}
	mm := &ManagedMuxMaster{
		valid: true, socketPath: sockPath, effectiveMaster: effMaster, effectivePersist: effPersist,
		conn: conn, workNursery: workN, reaperNursery: reaperN,
		activityCh: make(chan muxActivityReq, 1), doneCh: make(chan struct{}), relReady: make(chan struct{}),
	}
	readyCh, startErrCh := make(chan struct{}), make(chan error, 1)
	if err := mm.launchMuxWorkers(muxPort, forwarder, clk, serveOpts, readyCh, startErrCh); err != nil {
		_ = mm.Close()
		return nil, err
	}
	select {
	case <-readyCh:
		return mm, nil
	case err = <-startErrCh:
	case <-leaseCtx.Done():
		err = leaseCtx.Err()
	case <-revokeCtx.Done():
		err = context.Cause(revokeCtx)
	}
	_ = mm.Close()
	return nil, err
}

func (m *ManagedMuxMaster) launchMuxWorkers(
	muxPort ports.MuxSocketPort,
	forwarder ports.ForwarderPort,
	clk ports.Clock,
	serveOpts ports.MuxServeOptions,
	readyCh chan struct{},
	startErrCh chan error,
) error {
	if err := m.reaperNursery.Go(m.runAutoRelease); err != nil {
		return err
	}
	if err := m.workNursery.Go(func(serveCtx context.Context) error {
		defer func() {
			m.closed.Store(true)
			_ = m.closeConnOnce()
			m.workNursery.Cancel(sessplan.ErrMuxMasterUnavailable)
			close(m.doneCh)
		}()
		bound := false
		err := muxPort.WithListener(serveCtx, m.socketPath, func(ln net.Listener) error {
			bound = true
			close(readyCh)
			return ports.ServeMuxWithOptions(serveCtx, muxPort, ln, m.conn, forwarder, serveOpts)
		})
		if !bound {
			startErrCh <- cmp.Or(err, sessplan.ErrMuxMasterUnavailable)
			return err
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			m.serveErr.Record(err)
		}
		return nil
	}); err != nil {
		return err
	}
	if timeout, ok := m.effectivePersist.Timeout(); ok {
		return m.workNursery.Go(func(pCtx context.Context) error { return m.runPersistTimer(pCtx, clk, timeout.Std()) })
	}
	return nil
}

func (m *ManagedMuxMaster) runPersistTimer(ctx context.Context, clk ports.Clock, idle time.Duration) error {
	tm := clk.NewTimer(idle)
	defer tm.Stop()
	activeClients := 0
	for {
		var fireCh <-chan time.Time
		if activeClients == 0 {
			fireCh = tm.C()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-m.doneCh:
			return nil
		case req := <-m.activityCh:
			if activeClients = max(0, activeClients+req.delta); activeClients > 0 {
				tm.Stop()
			} else {
				tm.Reset(idle)
			}
			close(req.ack)
		case <-fireCh:
			m.serveErr.Record(sessplan.ErrMuxPersistExpired)
			m.workNursery.Cancel(sessplan.ErrMuxPersistExpired)
			return nil
		}
	}
}

func (m *ManagedMuxMaster) runAutoRelease(rCtx context.Context) error {
	select {
	case <-rCtx.Done():
		return nil
	case <-m.doneCh:
	}
	m.closeWork(sessplan.ErrMuxMasterUnavailable)
	select {
	case <-rCtx.Done():
		return nil
	case <-m.relReady:
	}
	m.relMu.Lock()
	fn := m.releaseFn
	m.releaseFn = nil
	m.relMu.Unlock()
	if rCtx.Err() == nil && fn != nil {
		fn()
	}
	return nil
}

func (m *ManagedMuxMaster) BindAutoRelease(fn func()) {
	m.relMu.Lock()
	if !m.relClosed {
		m.releaseFn, m.relClosed = fn, true
		close(m.relReady)
	}
	m.relMu.Unlock()
}

func (m *ManagedMuxMaster) TouchDelta(ctx context.Context, delta int) {
	if m == nil || !m.valid || m.closed.Load() {
		return
	}
	if _, hasTimeout := m.effectivePersist.Timeout(); !hasTimeout {
		return
	}
	ack := make(chan struct{})
	select {
	case m.activityCh <- muxActivityReq{delta: delta, ack: ack}:
	case <-m.doneCh:
		return
	case <-ctx.Done():
		return
	}
	select {
	case <-ack:
	case <-m.doneCh:
	case <-ctx.Done():
	}
}

func (m *ManagedMuxMaster) closeConnOnce() error {
	var err error
	m.connCloseOnce.Do(func() { err = sessplan.CloseClosers(m.conn) })
	return err
}

func (m *ManagedMuxMaster) closeWork(cause error) {
	m.workCloseOnce.Do(func() {
		m.closed.Store(true)
		m.workNursery.Cancel(cause)
		m.serveErr.Record(errors.Join(m.workNursery.Close(), m.closeConnOnce()))
	})
}

func (m *ManagedMuxMaster) IsValid() bool {
	return m != nil && m.valid && !m.closed.Load() && m.conn != nil && m.conn.IsAlive()
}

func (m *ManagedMuxMaster) Done() <-chan struct{} { return m.doneCh }

func (m *ManagedMuxMaster) SocketPath() pathalg.LocalSourcePath         { return m.socketPath }
func (m *ManagedMuxMaster) EffectiveMaster() option.ControlMasterMode   { return m.effectiveMaster }
func (m *ManagedMuxMaster) EffectivePersist() option.ControlPersistSpec { return m.effectivePersist }
func (m *ManagedMuxMaster) ServeErr() error                             { return m.serveErr.Get() }

func (m *ManagedMuxMaster) WaitErr() error {
	if m == nil || !m.valid {
		return ports.ErrClosed
	}
	if err := m.serveErr.Get(); err != nil && !errors.Is(err, sessplan.ErrMuxPersistExpired) {
		return err
	}
	return nil
}

func (m *ManagedMuxMaster) Close() error {
	if m == nil || !m.valid {
		return nil
	}
	m.closeOnce.Do(func() {
		m.relMu.Lock()
		m.releaseFn, m.relClosed = nil, true
		m.relMu.Unlock()
		m.closeWork(ports.ErrClosed)
		m.reaperNursery.Cancel(ports.ErrClosed)
		_ = m.reaperNursery.Close()
	})
	return m.serveErr.Get()
}
