package memtree

import (
	"context"
	"sync"

	"github.com/wentf9/xops-cli/core/ports"
)

type MuxMasterEntry struct {
	PID       uint32
	StopCh    chan struct{}
	stopOnce  sync.Once
	Upstream  ports.TransportConn
	Forwarder ports.ForwarderPort
	ServeOpts ports.MuxServeOptions
	Forwards  map[string]ports.ForwardHandle
}

func (e *MuxMasterEntry) SignalStop() {
	if e != nil && e.StopCh != nil {
		e.stopOnce.Do(func() { close(e.StopCh) })
	}
}

func (e *MuxMasterEntry) CloseForwards() {
	if e == nil {
		return
	}
	for k, h := range e.Forwards {
		if h != nil {
			_ = h.Close()
		}
		delete(e.Forwards, k)
	}
}

type MuxRegistry struct {
	Masters map[string]*MuxMasterEntry
}

func NewMuxRegistry() *MuxRegistry {
	return &MuxRegistry{Masters: make(map[string]*MuxMasterEntry)}
}

func (r *MuxRegistry) RegisterLocked(addr string, pid uint32) {
	r.Masters[addr] = &MuxMasterEntry{PID: pid, StopCh: make(chan struct{}), Forwards: make(map[string]ports.ForwardHandle)}
}

func (r *MuxRegistry) AcquireListenLocked(addr string, pid uint32) bool {
	if r.Masters[addr] != nil {
		return false
	}
	r.RegisterLocked(addr, pid)
	return true
}

func (r *MuxRegistry) ReleaseListenLocked(addr string) {
	if e := r.Masters[addr]; e != nil {
		e.SignalStop()
		e.CloseForwards()
		delete(r.Masters, addr)
	}
}

func (r *MuxRegistry) AttachServerLocked(addr string, upstream ports.TransportConn, forwarder ports.ForwarderPort) <-chan struct{} {
	return r.AttachServerWithOptionsLocked(addr, upstream, forwarder, ports.DefaultMuxServeOptions())
}

func (r *MuxRegistry) AttachServerWithOptionsLocked(addr string, upstream ports.TransportConn, forwarder ports.ForwarderPort, opts ports.MuxServeOptions) <-chan struct{} {
	e := r.Masters[addr]
	if e == nil {
		return nil
	}
	e.Upstream, e.Forwarder, e.ServeOpts = upstream, forwarder, opts
	return e.StopCh
}

func (r *MuxRegistry) DetachServerLocked(addr string) {
	if e := r.Masters[addr]; e != nil {
		e.CloseForwards()
		var zeroOpts ports.MuxServeOptions
		e.Upstream, e.Forwarder, e.ServeOpts = nil, nil, zeroOpts
	}
}

func (r *MuxRegistry) ApplyControlLocked(req ports.MuxControlRequest) (pid uint32, up ports.TransportConn, fwd ports.ForwarderPort, cancelHandle ports.ForwardHandle, ok bool) {
	k := req.SocketPath().String()
	e := r.Masters[k]
	if e == nil || e.PID == 0 {
		return 0, nil, nil, nil, false
	}
	pid = e.PID
	switch req.Action() {
	case ports.MuxActionExit, ports.MuxActionStop:
		e.SignalStop()
		e.CloseForwards()
		delete(r.Masters, k)
	case ports.MuxActionForward:
		up, fwd = e.Upstream, e.Forwarder
	case ports.MuxActionCancel:
		if fs, has := req.Forward().Get(); has {
			fk := forwardKey(fs)
			cancelHandle = e.Forwards[fk]
			delete(e.Forwards, fk)
		}
	}
	return pid, up, fwd, cancelHandle, true
}

func (r *MuxRegistry) StoreForwardLocked(addr string, spec ports.ForwardSpec, h ports.ForwardHandle) bool {
	e := r.Masters[addr]
	if e == nil || e.Upstream == nil {
		return false
	}
	if e.Forwards == nil {
		e.Forwards = make(map[string]ports.ForwardHandle)
	}
	e.Forwards[forwardKey(spec)] = h
	return true
}

func forwardKey(s ports.ForwardSpec) string {
	return s.Direction().String() + ":" + s.BindKind().String() + ":" + s.BindAddr() + "->" + s.TargetKind().String() + ":" + s.TargetAddr()
}

func RunServeWait(ctx context.Context, stopCh <-chan struct{}) error {
	if stopCh == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-stopCh:
		return nil
	}
}
