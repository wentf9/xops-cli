// Package dialconn 实现已认证 SSH 传输连接及其受监督通道、子系统与保活原语。
package dialconn

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/remotesess"
	"github.com/wentf9/xops-cli/core/ports"
)

type RemoteFSFactory func(ctx context.Context, conn *TransportConn) (ports.RemoteFSPort, error)

type DiagEmitFunc func(ctx context.Context, level uint8, scope, hostLabel, msg string)

type Config struct {
	SSHConn              ssh.Conn
	Chans                <-chan ssh.NewChannel
	Reqs                 <-chan *ssh.Request
	RawConn              net.Conn
	HopDigest            plan.HopDigest
	Endpoint             netaddr.Endpoint
	Clock                ports.Clock
	Entropy              ports.Entropy
	OpenRemoteFS         RemoteFSFactory
	Agent                ports.SSHAgentPort
	DisallowForwardAgent bool
	DefaultAgentSpec     algebraic.Option[inventory.AgentSpec]
	IdentityAgentDisable bool
	X11                  ports.X11ForwardPort
	DisallowForwardX11   bool
	AllowTrustedX11      bool
	OnDiag               DiagEmitFunc
}

type trackedForward struct {
	spec      ports.ForwardSpec
	boundAddr string
	conns     atomic.Int32
}

//xops:opaque
//xops:failclosed
type TransportConn struct {
	client       *ssh.Client
	rawConn      net.Conn
	hopDigest    plan.HopDigest
	endpoint     netaddr.Endpoint
	clock        ports.Clock
	openRemoteFS RemoteFSFactory
	onDiag       DiagEmitFunc
	agentRouter  *chanconn.AgentForwardRouter
	x11Router    *chanconn.X11ForwardRouter
	lifeNursery  *conc.Nursery
	waitDone     chan struct{}

	activeSessions atomic.Int32
	fwdMu          sync.Mutex
	nextFwdID      uint64
	activeForwards map[uint64]*trackedForward

	alive     atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
	valid     bool
}

var (
	_ ports.TransportConn                 = (*TransportConn)(nil)
	_ ports.ActiveChannelSnapshotProvider = (*TransportConn)(nil)
)

func New(cfg Config) (*TransportConn, error) {
	if cfg.SSHConn == nil {
		closeRawConnIfNonNil(cfg.RawConn)
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "SSHConn"))
	}
	lifeN, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = cfg.SSHConn.Close()
		closeRawConnIfNonNil(cfg.RawConn)
		return nil, err
	}
	client := ssh.NewClient(cfg.SSHConn, cfg.Chans, cfg.Reqs)
	hostLabel := cfg.Endpoint.String()
	router := chanconn.NewAgentForwardRouter(chanconn.AgentForwardRouterConfig{
		LifeNursery:  lifeN,
		Agent:        cfg.Agent,
		Disallow:     cfg.DisallowForwardAgent,
		DefaultSpec:  cfg.DefaultAgentSpec,
		IdentityNone: cfg.IdentityAgentDisable,
		OnDiag: func(dCtx context.Context, level uint8, msg string) {
			emitDiag(cfg.OnDiag, dCtx, level, "sshnet.dial.agent", hostLabel, msg)
		},
	})
	x11Router := chanconn.NewX11ForwardRouter(chanconn.X11ForwardRouterConfig{
		LifeNursery:  lifeN,
		X11:          cfg.X11,
		Clock:        cfg.Clock,
		Entropy:      cfg.Entropy,
		Disallow:     cfg.DisallowForwardX11,
		AllowTrusted: cfg.AllowTrustedX11,
		OnDiag: func(dCtx context.Context, level uint8, msg string) {
			emitDiag(cfg.OnDiag, dCtx, level, "sshnet.dial.x11", hostLabel, msg)
		},
	})
	tc := &TransportConn{
		client:         client,
		rawConn:        cfg.RawConn,
		hopDigest:      cfg.HopDigest,
		endpoint:       cfg.Endpoint,
		clock:          cfg.Clock,
		openRemoteFS:   cfg.OpenRemoteFS,
		onDiag:         cfg.OnDiag,
		agentRouter:    router,
		x11Router:      x11Router,
		lifeNursery:    lifeN,
		waitDone:       make(chan struct{}),
		activeForwards: make(map[uint64]*trackedForward),
		valid:          true,
	}
	tc.alive.Store(true)
	// 常驻排空 auth-agent@openssh.com 与 x11，防止未消费入站通道阻塞 -R 等其他通道。
	incomingAgent := client.HandleChannelOpen(chanconn.AgentForwardChannelType)
	if err := router.StartDrain(incomingAgent); err != nil {
		close(tc.waitDone)
		_ = tc.Close()
		return nil, err
	}
	incomingX11 := client.HandleChannelOpen(chanconn.X11ChannelType)
	if err := x11Router.StartDrain(incomingX11); err != nil {
		close(tc.waitDone)
		_ = tc.Close()
		return nil, err
	}
	if err := tc.lifeNursery.Go(func(context.Context) error {
		defer close(tc.waitDone)
		defer tc.alive.Store(false)
		_ = tc.client.Wait()
		return nil
	}); err != nil {
		close(tc.waitDone)
		_ = tc.Close()
		return nil, err
	}
	return tc, nil
}

func closeRawConnIfNonNil(raw net.Conn) {
	if raw != nil {
		_ = raw.Close()
	}
}

func emitDiag(onDiag DiagEmitFunc, ctx context.Context, level uint8, scope, hostLabel, msg string) {
	if onDiag == nil || msg == "" {
		return
	}
	onDiag(ctx, level, scope, hostLabel, msg)
}

func (c *TransportConn) HopDigest() plan.HopDigest {
	if c == nil || !c.valid {
		var zero plan.HopDigest
		return zero
	}
	return c.hopDigest
}

func (c *TransportConn) Endpoint() netaddr.Endpoint {
	if c == nil || !c.valid {
		var zero netaddr.Endpoint
		return zero
	}
	return c.endpoint
}

func (c *TransportConn) IsAlive() bool {
	return c != nil && c.valid && c.alive.Load() && !c.closed.Load()
}

func (c *TransportConn) WaitDone() <-chan struct{} {
	if c == nil || !c.valid {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return c.waitDone
}

func (c *TransportConn) SSHClient() *ssh.Client {
	if !c.IsAlive() {
		return nil
	}
	return c.client
}

func (c *TransportConn) Close() error {
	if c == nil || !c.valid {
		return nil
	}
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.alive.Store(false)
		c.lifeNursery.Cancel(ports.ErrClosed)
		cErr := c.client.Close()
		if errors.Is(cErr, net.ErrClosed) || errors.Is(cErr, io.EOF) {
			cErr = nil
		}
		var rErr error
		if c.rawConn != nil {
			if err := c.rawConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
				rErr = err
			}
		}
		<-c.waitDone
		nErr := c.lifeNursery.Close()
		var x11Err error
		if c.x11Router != nil {
			x11Err = c.x11Router.Close()
		}
		c.closeErr = errors.Join(cErr, rErr, nErr, x11Err)
	})
	return c.closeErr
}

func (c *TransportConn) checkAlive(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !c.IsAlive() {
		return ports.ErrClosed
	}
	return nil
}

func (c *TransportConn) SendGlobalRequest(ctx context.Context, name string, wantReply bool, payload []byte) (bool, []byte, error) {
	if err := c.checkAlive(ctx); err != nil {
		return false, nil, err
	}
	if name == "" {
		return false, nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "request_name"))
	}
	type reqResp struct {
		ok   bool
		data []byte
	}
	resp, err := chanconn.RunMultiplexedOp(ctx, c.lifeNursery, func() (reqResp, error) {
		ok, data, reqErr := c.client.SendRequest(name, wantReply, payload)
		return reqResp{ok: ok, data: data}, reqErr
	}, nil)
	return resp.ok, resp.data, err
}

// SendKeepalive 发送 keepalive@openssh.com；OpenSSH 惯例回 REQUEST_FAILURE（ok==false, err==nil），仅传输级 err!=nil 判失败。
func (c *TransportConn) SendKeepalive(ctx context.Context) error {
	_, _, err := c.SendGlobalRequest(ctx, "keepalive@openssh.com", true, nil)
	if err != nil && ctx.Err() == nil {
		c.alive.Store(false)
	}
	return err
}

func (c *TransportConn) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	ch, reqs, err := c.OpenChannel(ctx, "session", nil)
	if err != nil {
		return nil, err
	}
	var closedOnce sync.Once
	hooks := remotesess.SessionHooks{
		ActivateAgentForward: func(aCtx context.Context, spec inventory.AgentSpec) (func(), bool, error) {
			if c.agentRouter == nil {
				return nil, false, nil
			}
			return c.agentRouter.ActivateSession(aCtx, spec)
		},
		ActivateX11Forward: func(xCtx context.Context, spec ports.X11ForwardSpec) (chanconn.X11Activation, bool, error) {
			if c.x11Router == nil {
				return chanconn.X11Activation{}, false, ports.ErrClosed
			}
			return c.x11Router.ActivateSession(xCtx, spec)
		},
		OnClose: func() {
			closedOnce.Do(func() { c.activeSessions.Add(-1) })
		},
		OnDiag: func(dCtx context.Context, level uint8, msg string) {
			emitDiag(c.onDiag, dCtx, level, "sshnet.dial.session", c.endpoint.String(), msg)
		},
	}
	sess, err := remotesess.NewFromChannel(c.lifeNursery, c.IsAlive, ch, reqs, hooks)
	if err != nil {
		c.discardAbandonedChannel(openedChannelPair{ch: ch, reqs: reqs})
		return nil, err
	}
	c.activeSessions.Add(1)
	return sess, nil
}

func (c *TransportConn) ActiveChannels(ctx context.Context) (ports.ActiveChannelSnapshot, error) {
	var zero ports.ActiveChannelSnapshot
	if err := c.checkAlive(ctx); err != nil {
		return zero, err
	}
	activeSess := c.activeSessions.Load()
	if activeSess < 0 {
		activeSess = 0
	}
	type fwdCopy struct {
		id        uint64
		spec      ports.ForwardSpec
		boundAddr string
		conns     uint32
	}
	c.fwdMu.Lock()
	items := make([]fwdCopy, 0, len(c.activeForwards))
	for id, tf := range c.activeForwards {
		n := tf.conns.Load()
		if n < 0 {
			n = 0
		}
		items = append(items, fwdCopy{id: id, spec: tf.spec, boundAddr: tf.boundAddr, conns: uint32(n)})
	}
	c.fwdMu.Unlock()

	slices.SortFunc(items, func(a, b fwdCopy) int {
		if a.id < b.id {
			return -1
		}
		if a.id > b.id {
			return 1
		}
		return 0
	})
	fwds := make([]ports.ActiveForwardSnapshot, 0, len(items))
	for _, it := range items {
		snap, err := ports.NewActiveForwardSnapshotFromSpec(it.spec, it.boundAddr, it.conns)
		if err != nil {
			continue
		}
		fwds = append(fwds, snap)
	}
	return ports.NewActiveChannelSnapshot(ports.ActiveChannelSnapshotSpec{
		ActiveSessions: uint32(activeSess),
		Forwards:       fwds,
	})
}

func (c *TransportConn) registerTrackedForward(spec ports.ForwardSpec, boundAddr string, initialConns int32) (*trackedForward, func()) {
	if c == nil || !c.valid || !spec.IsValid() || boundAddr == "" {
		return nil, func() {}
	}
	tf := &trackedForward{spec: spec, boundAddr: boundAddr}
	tf.conns.Store(initialConns)
	c.fwdMu.Lock()
	c.nextFwdID++
	id := c.nextFwdID
	c.activeForwards[id] = tf
	c.fwdMu.Unlock()
	var once sync.Once
	return tf, func() {
		once.Do(func() {
			c.fwdMu.Lock()
			delete(c.activeForwards, id)
			c.fwdMu.Unlock()
		})
	}
}
