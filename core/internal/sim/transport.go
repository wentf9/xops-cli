package sim

import (
	"context"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
)

// HopFaultProfile 定义单跳拨号与连接层的延迟、失败、保活与卡死关闭故障参数。
type HopFaultProfile struct {
	DialLatency, KeepaliveLatency   time.Duration
	DialErr, KeepaliveErr           error
	StuckClose                      bool // Close 阻塞直至父跳板关闭（INV-C3 90ms 升级）或 UnblockClose
	SessionOutput                   string
	SessionOutcome                  execution.ExecutionOutcome
	SessionStartErr, SessionWaitErr error
}

// SimDialer 实现 ports.DialerPort，支持多跳虚拟延迟、卡死关闭根升级与零泄漏连接追踪。
//
//xops:opaque
//xops:failclosed
type SimDialer struct {
	simBase
	clock       ports.Clock
	defaultProf HopFaultProfile
	byHopIdx    map[uint32]HopFaultProfile
	byDigest    map[plan.HopDigest]HopFaultProfile
	conns       []*SimTransportConn
	dialCount   atomic.Uint64
	openCount   atomic.Int64
}

// NewSimDialer 创建确定性拨号仿真器。
func NewSimDialer(clk ports.Clock, rng *SeededRand) *SimDialer {
	if clk == nil {
		clk = NewSimClock(DefaultBaseTime())
	}
	return &SimDialer{simBase: newSimBase(rng), clock: clk, byHopIdx: make(map[uint32]HopFaultProfile), byDigest: make(map[plan.HopDigest]HopFaultProfile)}
}

// SetDefaultProfile / SetHopIndexProfile / SetDigestProfile / DialCount / OpenConns / ConnsSnapshot / UnblockAll。
func (d *SimDialer) SetDefaultProfile(p HopFaultProfile) { d.withLock(func() { d.defaultProf = p }) }
func (d *SimDialer) SetHopIndexProfile(idx uint32, p HopFaultProfile) {
	d.withLock(func() { d.byHopIdx[idx] = p })
}
func (d *SimDialer) SetDigestProfile(dig plan.HopDigest, p HopFaultProfile) {
	if dig.IsValid() {
		d.withLock(func() { d.byDigest[dig] = p })
	}
}
func (d *SimDialer) DialCount() uint64 { return d.dialCount.Load() }
func (d *SimDialer) OpenConns() int64  { return d.openCount.Load() }
func (d *SimDialer) ConnsSnapshot() []*SimTransportConn {
	return withLockRet(&d.simBase, nil, func() []*SimTransportConn { return slices.Clone(d.conns) })
}
func (d *SimDialer) UnblockAll() {
	for _, c := range d.ConnsSnapshot() {
		c.UnblockClose()
	}
}

// DialHop 建立单跳或多跳仿真传输连接。
func (d *SimDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	if err := d.check(ctx, "", hop.IsValid(), dig.IsValid()); err != nil {
		return nil, err
	}
	d.dialCount.Add(1)
	prof := withLockRet(&d.simBase, HopFaultProfile{}, func() HopFaultProfile {
		if p, ok := d.byDigest[dig]; ok {
			return p
		}
		if p, ok := d.byHopIdx[hop.HopIndex()]; ok {
			return p
		}
		return d.defaultProf
	})
	if prof.DialLatency > 0 {
		if err := d.clock.Sleep(ctx, prof.DialLatency); err != nil {
			return nil, err
		}
	}
	if parent != nil && !parent.IsAlive() {
		return nil, fmt.Errorf("%w: 上游父跳板已断开", ports.ErrDialFailed)
	}
	if err := firstErr(prof.DialErr, d.faults.Check("dial.hop")); err != nil {
		return nil, err
	}
	simParent, _ := parent.(*SimTransportConn)
	return d.newConn(dig, hop.Endpoint(), simParent, prof), nil
}
func (d *SimDialer) newConn(dig plan.HopDigest, ep netaddr.Endpoint, parent *SimTransportConn, prof HopFaultProfile) *SimTransportConn {
	c := &SimTransportConn{
		dialer: d, digest: dig, endpoint: ep, parent: parent, prof: prof,
		closedCh: make(chan struct{}), unblockClose: make(chan struct{}), initialized: true,
	}
	c.alive.Store(true)
	if d != nil {
		d.openCount.Add(1)
		d.withLock(func() { d.conns = append(d.conns, c) })
	}
	return c
}

// SimTransportConn 实现 ports.TransportConn 与具名可选接口 ports.ActiveChannelSnapshotProvider，支持外部断连 Drop、保活与卡死关闭升级。
//
//xops:opaque
//xops:failclosed
type SimTransportConn struct {
	dialer                 *SimDialer
	digest                 plan.HopDigest
	endpoint               netaddr.Endpoint
	parent                 *SimTransportConn
	prof                   HopFaultProfile
	initialized            bool
	alive, closed          atomic.Bool
	closeOnce, unblockOnce sync.Once
	closedCh, unblockClose chan struct{}
	keepalives             atomic.Uint64
	activeSessions         atomic.Int64
	forwardsMu             sync.Mutex
	activeForwards         []ports.ActiveForwardSnapshot
}

func (c *SimTransportConn) HopDigest() plan.HopDigest  { return c.digest }
func (c *SimTransportConn) Endpoint() netaddr.Endpoint { return c.endpoint }
func (c *SimTransportConn) IsAlive() bool {
	return c != nil && c.initialized && c.alive.Load() && (c.parent == nil || c.parent.IsAlive())
}
func (c *SimTransportConn) IsClosed() bool         { return c == nil || !c.initialized || c.closed.Load() }
func (c *SimTransportConn) KeepaliveCount() uint64 { return c.keepalives.Load() }

// Drop 模拟底层连接静默断连（不关闭 closedCh）；UnblockClose 解除 StuckClose 阻塞。
func (c *SimTransportConn) Drop() {
	if c != nil && c.initialized {
		c.alive.Store(false)
	}
}
func (c *SimTransportConn) UnblockClose() {
	if c != nil && c.initialized {
		c.unblockOnce.Do(func() { close(c.unblockClose) })
	}
}
func (c *SimTransportConn) Close() error {
	if c == nil || !c.initialized {
		return nil
	}
	c.alive.Store(false)
	c.closeOnce.Do(func() {
		if c.prof.StuckClose {
			var pCh <-chan struct{}
			if c.parent != nil {
				pCh = c.parent.closedCh
			}
			select {
			case <-pCh:
			case <-c.unblockClose:
			}
		}
		c.closed.Store(true)
		close(c.closedCh)
		if c.dialer != nil {
			c.dialer.openCount.Add(-1)
		}
	})
	return nil
}
func (c *SimTransportConn) SendKeepalive(ctx context.Context) error {
	if err := c.checkAliveOp(ctx, ""); err != nil {
		return err
	}
	c.keepalives.Add(1)
	if c.prof.KeepaliveLatency > 0 && c.dialer != nil {
		if err := c.dialer.clock.Sleep(ctx, c.prof.KeepaliveLatency); err != nil {
			return err
		}
	}
	if c.prof.KeepaliveErr != nil || c.dialer == nil {
		return c.prof.KeepaliveErr
	}
	return c.dialer.faults.Check("conn.keepalive")
}
func (c *SimTransportConn) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	if err := c.checkAliveOp(ctx, "conn.session"); err != nil {
		return nil, err
	}
	c.activeSessions.Add(1)
	return simports.NewRemoteSession(c.IsAlive, memtree.SessionFaultConfig{
		Output: c.prof.SessionOutput, Outcome: c.prof.SessionOutcome,
		StartErr: c.prof.SessionStartErr, WaitErr: c.prof.SessionWaitErr,
	}, func() { c.activeSessions.Add(-1) }), nil
}
func (c *SimTransportConn) DialTCP(ctx context.Context, target netaddr.HostPort) (net.Conn, error) {
	if err := c.checkAliveOp(ctx, ""); err != nil || !target.IsValid() {
		return nil, firstErr(err, ports.ErrInvalidArgument)
	}
	return memtree.NewEchoConn(target.String()), nil
}
func (c *SimTransportConn) ListenTCP(ctx context.Context, bindAddr string) (net.Listener, error) {
	if err := c.checkAliveOp(ctx, ""); err != nil || bindAddr == "" {
		return nil, firstErr(err, ports.ErrInvalidArgument)
	}
	return memtree.NewMemListener(bindAddr, nil), nil
}
func (c *SimTransportConn) DialStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Conn, error) {
	if err := c.checkAliveOp(ctx, "conn.streamlocal"); err != nil || !remoteSocket.IsValid() {
		return nil, firstErr(err, ports.ErrInvalidArgument)
	}
	return memtree.NewEchoConn("unix:" + remoteSocket.String()), nil
}
func (c *SimTransportConn) ListenStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Listener, error) {
	if err := c.checkAliveOp(ctx, "conn.streamlocal"); err != nil || !remoteSocket.IsValid() {
		return nil, firstErr(err, ports.ErrInvalidArgument)
	}
	return memtree.NewMemListener("unix:"+remoteSocket.String(), nil), nil
}
func (c *SimTransportConn) OpenTUN(ctx context.Context, spec ports.TUNSpec) (io.ReadWriteCloser, error) {
	if err := c.checkAliveOp(ctx, "conn.tun"); err != nil || !spec.IsValid() {
		return nil, firstErr(err, ports.ErrInvalidArgument)
	}
	return memtree.NewEchoConn(fmt.Sprintf("tun:%s:%d:%d", spec.Mode(), spec.LocalUnit(), spec.RemoteUnit())), nil
}
func (c *SimTransportConn) OpenRemoteFS(ctx context.Context) (ports.RemoteFSPort, error) {
	if err := c.checkAliveOp(ctx, "conn.remotefs"); err != nil {
		return nil, err
	}
	if c.dialer != nil {
		return NewSimRemoteFS(c.dialer.clock), nil
	}
	return NewSimRemoteFS(nil), nil
}
func (c *SimTransportConn) checkAliveOp(ctx context.Context, faultOp string) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if !c.IsAlive() {
		return ports.ErrClosed
	}
	if faultOp != "" && c.dialer != nil {
		return c.dialer.faults.Check(faultOp)
	}
	return nil
}

// SimRemoteSession 是 simports.RemoteSession 的别名，实现 ports.RemoteSession 与 ports.SubsystemRemoteSession 及管道互斥校验。
type SimRemoteSession = simports.RemoteSession
