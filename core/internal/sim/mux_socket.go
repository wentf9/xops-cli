package sim

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

// SimMuxSocket 实现 ports.MuxSocketPort 与具名可选接口 ports.MuxServeOptionsPort / ports.MuxInspectPort 的零 OS 套接字纯内存仿真器。
//
//xops:opaque
//xops:failclosed
type SimMuxSocket struct {
	simBase
	dialer *SimDialer
	reg    *memtree.MuxRegistry
	meta   map[string]*simMuxMeta
}

var _ ports.MuxServeOptionsPort = (*SimMuxSocket)(nil)

// NewSimMuxSocket 创建纯内存多路复用套接字仿真器（可选绑定 dialer 以纳入连接计数与虚拟时钟）。
func NewSimMuxSocket(dialer *SimDialer) *SimMuxSocket {
	return &SimMuxSocket{simBase: newSimBase(nil), dialer: dialer, reg: memtree.NewMuxRegistry(), meta: make(map[string]*simMuxMeta)}
}

// RegisterMaster 注册指定路径的仿真 ControlMaster 进程 PID。
func (m *SimMuxSocket) RegisterMaster(sockPath pathalg.LocalSourcePath, pid uint32) {
	if sockPath.IsValid() && pid > 0 {
		m.withLock(func() { m.reg.RegisterLocked(sockPath.String(), pid) })
	}
}
func (m *SimMuxSocket) Probe(ctx context.Context, sockPath pathalg.LocalSourcePath) (out ports.MuxControlResponse, err error) {
	if err = m.check(ctx, "mux.probe", sockPath.IsValid()); err != nil {
		return out, err
	}
	if pid := withLockRet(&m.simBase, uint32(0), func() uint32 {
		if e := m.reg.Masters[sockPath.String()]; e != nil {
			return e.PID
		}
		return 0
	}); pid != 0 {
		return ports.NewMuxControlResponse(true, pid, "alive")
	}
	return ports.NewMuxControlResponse(false, 0, "not running")
}
func (m *SimMuxSocket) Control(ctx context.Context, req ports.MuxControlRequest) (out ports.MuxControlResponse, err error) {
	if err = m.check(ctx, "mux.control", req.IsValid()); err != nil {
		return out, err
	}
	// 与真实 sshnet/mux.Control 保持一致：proxy 须走 OpenProxy，conninfo/channels 须走 MuxInspectPort；
	// 其余非控制动作（及未来未登记动作）一律失败关闭返回 ErrInvalidArgument。
	switch req.Action() {
	case ports.MuxActionCheck, ports.MuxActionExit, ports.MuxActionStop, ports.MuxActionForward, ports.MuxActionCancel:
	default:
		return out, ports.ErrInvalidArgument
	}
	var (
		pid      uint32
		up       ports.TransportConn
		fwd      ports.ForwarderPort
		cancelH  ports.ForwardHandle
		bindOpts ports.ForwardBindOptions
		ok       bool
	)
	m.withLock(func() {
		pid, up, fwd, cancelH, ok = m.reg.ApplyControlLocked(req)
		bindOpts = m.effectiveBindOptsLocked(req.SocketPath().String())
	})
	if !ok {
		return out, ports.ErrMuxUnavailable
	}
	if cancelH != nil {
		_ = cancelH.Close()
	}
	if err = m.startControlForward(ctx, req, up, fwd, bindOpts); err != nil {
		return out, err
	}
	return ports.NewMuxControlResponse(true, pid, req.Action().String())
}

func (m *SimMuxSocket) effectiveBindOptsLocked(sockPath string) ports.ForwardBindOptions {
	if e := m.reg.Masters[sockPath]; e != nil && e.ServeOpts.IsValid() {
		return e.ServeOpts.ForwardBindOptions().OrElse(ports.DefaultForwardBindOptions())
	}
	return ports.DefaultForwardBindOptions()
}

func (m *SimMuxSocket) startControlForward(
	ctx context.Context,
	req ports.MuxControlRequest,
	up ports.TransportConn,
	fwd ports.ForwarderPort,
	bindOpts ports.ForwardBindOptions,
) error {
	if req.Action() != ports.MuxActionForward || up == nil || fwd == nil {
		return nil
	}
	fs, has := req.Forward().Get()
	if !has {
		return nil
	}
	h, fErr := fwd.StartForward(ctx, up, fs, bindOpts)
	if fErr != nil {
		return fErr
	}
	if !withLockRet(&m.simBase, false, func() bool { return m.reg.StoreForwardLocked(req.SocketPath().String(), fs, h) }) {
		_ = h.Close()
	}
	return nil
}
func (m *SimMuxSocket) DialMux(ctx context.Context, sockPath pathalg.LocalSourcePath, hopDigest plan.HopDigest, endpoint netaddr.Endpoint) (ports.TransportConn, error) {
	if err := m.check(ctx, "mux.dial", sockPath.IsValid(), hopDigest.IsValid(), endpoint.IsValid()); err != nil {
		return nil, err
	}
	if !withLockRet(&m.simBase, false, func() bool { return m.reg.Masters[sockPath.String()] != nil }) {
		return nil, ports.ErrMuxUnavailable
	}
	return m.dialer.newConn(hopDigest, endpoint, nil, HopFaultProfile{}), nil
}
func (m *SimMuxSocket) OpenProxy(ctx context.Context, sockPath pathalg.LocalSourcePath) (net.Conn, error) {
	if err := m.check(ctx, "mux.proxy", sockPath.IsValid()); err != nil {
		return nil, err
	}
	if !withLockRet(&m.simBase, false, func() bool { return m.reg.Masters[sockPath.String()] != nil }) {
		return nil, ports.ErrMuxUnavailable
	}
	return memtree.NewEchoConn("mux-proxy:" + sockPath.String()), nil
}

// Serve 在 WithListener 借出的 ln 上以纯内存 PROTOCOL.mux v4 服务端模式响应控制面停止或动态转发请求。
func (m *SimMuxSocket) Serve(
	ctx context.Context,
	//xops:borrowed
	ln net.Listener,
	upstream ports.TransportConn,
	forwarder ports.ForwarderPort,
) error {
	return m.ServeWithOptions(ctx, ln, upstream, forwarder, ports.DefaultMuxServeOptions())
}

// ServeWithOptions 实现 ports.MuxServeOptionsPort，在 WithListener 借出的 ln 上记录单实例 MuxServeOptions 并响应控制面请求。
func (m *SimMuxSocket) ServeWithOptions(
	ctx context.Context,
	//xops:borrowed
	ln net.Listener,
	upstream ports.TransportConn,
	forwarder ports.ForwarderPort,
	opts ports.MuxServeOptions,
) error {
	if err := m.check(ctx, "mux.serve", ln != nil, upstream != nil, opts.IsValid()); err != nil {
		return err
	}
	if !upstream.IsAlive() {
		return ports.ErrClosed
	}
	addr := ""
	if ln.Addr() != nil {
		addr = ln.Addr().String()
	}
	stopCh := withLockRet(&m.simBase, (<-chan struct{})(nil), func() <-chan struct{} {
		return m.reg.AttachServerWithOptionsLocked(addr, upstream, forwarder, opts)
	})
	defer m.withLock(func() { m.reg.DetachServerLocked(addr) })
	return memtree.RunServeWait(ctx, stopCh)
}

// MasterServeOptions 返回指定路径上当前活跃仿真 ControlMaster 绑定的单实例 MuxServeOptions（供测试断言）。
func (m *SimMuxSocket) MasterServeOptions(sockPath pathalg.LocalSourcePath) (out ports.MuxServeOptions, ok bool) {
	if !sockPath.IsValid() || !m.ok() {
		return out, false
	}
	m.withLock(func() {
		if e := m.reg.Masters[sockPath.String()]; e != nil && e.ServeOpts.IsValid() {
			out, ok = e.ServeOpts, true
		}
	})
	return out, ok
}

// WithListener 在同步闭包内借出带失效哨兵的纯内存 net.Listener，退出时自动失效并注销（兼容含 ':' 路径）。
//
//xops:syncclosure
//xops:borrowed
func (m *SimMuxSocket) WithListener(ctx context.Context, socketPath pathalg.LocalSourcePath, fn func(ln net.Listener) error) error {
	if err := m.checkFn(ctx, fn != nil, "mux.listen", socketPath.IsValid()); err != nil {
		return err
	}
	addr := socketPath.String()
	if !withLockRet(&m.simBase, false, func() bool { return m.reg.AcquireListenLocked(addr, 4242) }) {
		return ports.ErrAlreadyExists
	}
	var expired atomic.Bool
	defer func() { expired.Store(true); m.withLock(func() { m.reg.ReleaseListenLocked(addr) }) }()
	return fn(memtree.NewMemListener(addr, &expired))
}
