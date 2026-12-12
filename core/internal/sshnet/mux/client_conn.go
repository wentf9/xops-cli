package mux

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/sftp"
	"github.com/wentf9/xops-cli/core/internal/sshnet/tunframe"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type MuxTransportConn struct {
	mux                  *MuxSocket
	ctrlPath             osfs.ControlSocketPath
	hopDigest            plan.HopDigest
	endpoint             netaddr.Endpoint
	caps                 muxstream.XOpsCaps
	supportsXOps         bool
	masterPID            uint32
	masterAgentPolicy    ForwardAgentPolicy
	hasMasterAgentPolicy bool
	masterX11Policy      ForwardX11Policy
	hasMasterX11Policy   bool
	masterX11PolicyErr   error
	peerDetail           string
	lifeNursery          *conc.Nursery

	alive     atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
	valid     bool
}

func newMuxTransportConn(
	mux *MuxSocket,
	ctrlPath osfs.ControlSocketPath,
	hopDigest plan.HopDigest,
	endpoint netaddr.Endpoint,
	caps muxstream.XOpsCaps,
	masterPID uint32,
	agentPolicy ForwardAgentPolicy,
	hasAgentPolicy bool,
	x11Policy ForwardX11Policy,
	hasX11Policy bool,
	x11PolicyErr error,
	peerDetail string,
) (*MuxTransportConn, error) {
	lifeN, err := conc.NewNursery(context.Background())
	if err != nil {
		return nil, err
	}
	c := &MuxTransportConn{
		mux:                  mux,
		ctrlPath:             ctrlPath,
		hopDigest:            hopDigest,
		endpoint:             endpoint,
		caps:                 caps,
		supportsXOps:         caps.Has(muxstream.CapXOpsStreamMux),
		masterPID:            masterPID,
		masterAgentPolicy:    agentPolicy,
		hasMasterAgentPolicy: hasAgentPolicy,
		masterX11Policy:      x11Policy,
		hasMasterX11Policy:   hasX11Policy,
		masterX11PolicyErr:   x11PolicyErr,
		peerDetail:           peerDetail,
		lifeNursery:          lifeN,
		valid:                true,
	}
	c.alive.Store(true)
	return c, nil
}

func (c *MuxTransportConn) HopDigest() plan.HopDigest {
	if c == nil || !c.valid {
		return algebraic.Zero[plan.HopDigest]()
	}
	return c.hopDigest
}

func (c *MuxTransportConn) Endpoint() netaddr.Endpoint {
	if c == nil || !c.valid {
		return algebraic.Zero[netaddr.Endpoint]()
	}
	return c.endpoint
}

func (c *MuxTransportConn) PeerDetail() string {
	if c == nil || !c.valid {
		return ""
	}
	return c.peerDetail
}

func (c *MuxTransportConn) MasterPID() uint32 {
	if c == nil || !c.valid {
		return 0
	}
	return c.masterPID
}

func (c *MuxTransportConn) MasterForwardAgentPolicy() (ForwardAgentPolicy, bool) {
	if c == nil || !c.valid {
		return ForwardAgentPolicy{}, false
	}
	return c.masterAgentPolicy, c.hasMasterAgentPolicy
}

func (c *MuxTransportConn) CheckForwardAgentCompat(requested algebraic.Option[inventory.AgentSpec]) error {
	if c == nil || !c.valid {
		return ports.ErrClosed
	}
	reqSpec, wantsAgent := requested.Get()
	if !wantsAgent {
		return nil
	}
	if !reqSpec.IsValid() || muxstream.IsDisabledAgentSpec(reqSpec) {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_agent"))
	}
	if !c.supportsXOps {
		if muxstream.IsDefaultAgentSpec(reqSpec) {
			return nil
		}
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "forward_agent"))
	}
	if !c.caps.Has(muxstream.CapXOpsForwardAgent) || !c.hasMasterAgentPolicy {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "forward_agent"))
	}
	_, err := c.masterAgentPolicy.CheckPassenger(requested)
	return err
}

func (c *MuxTransportConn) MasterForwardX11Policy() (ForwardX11Policy, bool) {
	if c == nil || !c.valid {
		return ForwardX11Policy{}, false
	}
	return c.masterX11Policy, c.hasMasterX11Policy
}

func (c *MuxTransportConn) CheckForwardX11Compat(requested algebraic.Option[ports.X11ForwardSpec]) error {
	if c == nil || !c.valid {
		return ports.ErrClosed
	}
	reqSpec, wantsX11 := requested.Get()
	if !wantsX11 {
		return nil
	}
	if !reqSpec.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_x11"))
	}
	if !c.supportsXOps {
		// 原生 OpenSSH ControlMaster 仅支持布尔 want_x11_forwarding，无法传递自定义 XAuthLocation。
		if reqSpec.XAuthLocation().IsSome() {
			return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "forward_x11"))
		}
		return nil
	}
	if errors.Is(c.masterX11PolicyErr, ports.ErrCorruptData) {
		return c.masterX11PolicyErr
	}
	if !c.caps.Has(muxstream.CapXOpsForwardX11) || !c.hasMasterX11Policy {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "forward_x11"))
	}
	_, err := c.masterX11Policy.CheckPassenger(requested)
	return err
}

func (c *MuxTransportConn) ActiveChannels(ctx context.Context) (ports.ActiveChannelSnapshot, error) {
	if err := c.checkAlive(ctx); err != nil {
		return algebraic.Zero[ports.ActiveChannelSnapshot](), err
	}
	if !c.caps.Has(muxstream.CapXOpsInspect) {
		return algebraic.Zero[ports.ActiveChannelSnapshot](), domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "inspect"))
	}
	return c.mux.queryChannelsByCtrlPath(ctx, c.ctrlPath)
}

func (c *MuxTransportConn) IsAlive() bool {
	return c != nil && c.valid && c.alive.Load() && !c.closed.Load()
}

func (c *MuxTransportConn) Close() error {
	if c == nil || !c.valid {
		return nil
	}
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.alive.Store(false)
		c.closeErr = c.lifeNursery.Close()
	})
	return c.closeErr
}

func (c *MuxTransportConn) checkAlive(ctx context.Context) error {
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

func (c *MuxTransportConn) dialXOpsStream(ctx context.Context, msgType uint32, body []byte) (*net.UnixConn, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if !c.supportsXOps {
		return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxExtNotNegotiated)
	}
	conn, _, err := c.mux.dialVerified(ctx, c.ctrlPath)
	if err != nil {
		if ctx.Err() == nil {
			c.alive.Store(false)
		}
		return nil, err
	}
	if err := chanconn.RunWithAbortWatchdog(ctx, func() { _ = conn.Close() }, func() error {
		if _, hErr := muxstream.ExchangeClientHello(conn); hErr != nil {
			return domi18n.WrapSentinel(ports.ErrMuxUnavailable, hErr)
		}
		return roundTripStreamOK(ctx, conn, msgType, body, 1)
	}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func roundTripStreamOK(ctx context.Context, conn *net.UnixConn, msgType uint32, body []byte, reqID uint32) error {
	if err := muxstream.WritePacket(conn, msgType, body); err != nil {
		return err
	}
	// 写出请求头后切至 ctx 读截止时间，避免陈旧握手超时误杀慢速上游打开。
	applyContextReadDeadline(ctx, conn)
	respType, respBody, err := muxstream.ReadPacket(conn)
	if err != nil {
		return err
	}
	if respType != muxstream.SOK {
		return muxstream.DecodeServerError(respType, respBody)
	}
	rd := muxstream.NewReader(respBody)
	gotID, err := rd.ReadUint32()
	if err != nil || gotID != reqID {
		return ports.ErrCorruptData
	}
	return nil
}

func applyContextReadDeadline(ctx context.Context, conn *net.UnixConn) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(dl)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
}

func (c *MuxTransportConn) SendKeepalive(ctx context.Context) error {
	if err := c.checkAlive(ctx); err != nil {
		return err
	}
	conn, _, err := c.mux.dialVerified(ctx, c.ctrlPath)
	if err != nil {
		if ctx.Err() == nil {
			c.alive.Store(false)
		}
		return err
	}
	defer func() { _ = conn.Close() }()
	err = chanconn.RunWithAbortWatchdog(ctx, func() { _ = conn.Close() }, func() error {
		if _, hErr := muxstream.ExchangeClientHello(conn); hErr != nil {
			return domi18n.WrapSentinel(ports.ErrMuxUnavailable, hErr)
		}
		_, aErr := muxstream.SendAliveCheck(conn, 1)
		return aErr
	})
	if err != nil {
		if ctx.Err() == nil {
			c.alive.Store(false)
		}
		return err
	}
	return nil
}

func (c *MuxTransportConn) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if !c.supportsXOps {
		return c.openNativeSession(ctx)
	}
	conn, err := c.dialXOpsStream(ctx, muxstream.XOpsCOpenSession, muxstream.AppendU32(nil, 1))
	if err != nil {
		return nil, err
	}
	return muxstream.NewRemoteSessionWithCaps(c.lifeNursery, c.IsAlive, conn, c.caps)
}

func (c *MuxTransportConn) OpenRemoteFS(ctx context.Context) (ports.RemoteFSPort, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if !c.supportsXOps {
		return c.openNativeRemoteFS(ctx)
	}
	conn, err := c.dialXOpsStream(ctx, muxstream.XOpsCOpenSFTP, muxstream.AppendU32(nil, 1))
	if err != nil {
		return nil, err
	}
	rfs, err := sftp.OpenStream(ctx, conn, sftp.Config{})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return rfs, nil
}

func (c *MuxTransportConn) OpenStdioForward(ctx context.Context, target netaddr.HostPort) (net.Conn, error) {
	return c.DialTCP(ctx, target)
}

func (c *MuxTransportConn) DialTCP(ctx context.Context, target netaddr.HostPort) (net.Conn, error) {
	if !target.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tcp_target"))
	}
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if !c.supportsXOps {
		return c.openNativeStdioForward(ctx, target)
	}
	body := muxstream.AppendU32(muxstream.AppendStr(muxstream.AppendU32(nil, 1), target.Host().String()), uint32(target.Port()))
	return c.dialXOpsStream(ctx, muxstream.XOpsCDialTCP, body)
}

func (c *MuxTransportConn) DialStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Conn, error) {
	if !remoteSocket.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "unix_path"))
	}
	return c.dialXOpsStream(ctx, muxstream.XOpsCDialStreamLocal, muxstream.AppendStr(muxstream.AppendU32(nil, 1), remoteSocket.String()))
}

func (c *MuxTransportConn) OpenTUN(ctx context.Context, spec ports.TUNSpec) (io.ReadWriteCloser, error) {
	if !spec.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TUNSpec"))
	}
	if spec.Mode() != ports.TUNModePointToPoint {
		return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyForwardTUNL2Unsupported)
	}
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if !c.supportsXOps {
		return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxExtNotNegotiated)
	}
	if !c.caps.Has(muxstream.CapXOpsTUNFramed) {
		return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "tun_framed"))
	}
	body := muxstream.AppendU32(muxstream.AppendU32(muxstream.AppendU32(muxstream.AppendU32(nil, 1), uint32(spec.Mode())), spec.LocalUnit()), spec.RemoteUnit())
	conn, err := c.dialXOpsStream(ctx, muxstream.XOpsCOpenTUN, body)
	if err != nil {
		return nil, err
	}
	framed, err := tunframe.NewFramedConn(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return framed, nil
}

func (c *MuxTransportConn) ListenTCP(ctx context.Context, bindAddr string) (net.Listener, error) {
	if err := validateMuxListenTCPAddr(bindAddr); err != nil {
		return nil, err
	}
	return c.openRemoteMuxListener(ctx, muxstream.XOpsCListenTCP, "tcp", bindAddr)
}

func validateMuxListenTCPAddr(bindAddr string) error {
	host, portStr, err := net.SplitHostPort(bindAddr)
	if err != nil || portStr == "" || strings.HasPrefix(portStr, "+") || strings.HasPrefix(portStr, "-") {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyForwardBindAddrInvalid, domi18n.BoundStr("addr", bindAddr))
	}
	if _, err := strconv.ParseUint(portStr, 10, 16); err != nil {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyForwardBindPortInvalid, domi18n.BoundStr("port", portStr))
	}
	if host != "" && host != "*" {
		if _, err := netaddr.ParseCanonicalHost(host); err != nil {
			return domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardBindAddrInvalid, domi18n.BoundStr("addr", host))
		}
	}
	return nil
}

func (c *MuxTransportConn) ListenStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Listener, error) {
	if !remoteSocket.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "unix_listen_path"))
	}
	return c.openRemoteMuxListener(ctx, muxstream.XOpsCListenStreamLocal, "unix", remoteSocket.String())
}

func (c *MuxTransportConn) openRemoteMuxListener(ctx context.Context, msgType uint32, network, addr string) (net.Listener, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if !c.supportsXOps {
		return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxExtNotNegotiated)
	}
	conn, _, err := c.mux.dialVerified(ctx, c.ctrlPath)
	if err != nil {
		if ctx.Err() == nil {
			c.alive.Store(false)
		}
		return nil, err
	}
	var boundAddr string
	if err := chanconn.RunWithAbortWatchdog(ctx, func() { _ = conn.Close() }, func() error {
		b, hErr := handshakeRemoteListener(ctx, conn, msgType, addr)
		if hErr != nil {
			return hErr
		}
		boundAddr = b
		return nil
	}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return muxstream.NewRemoteListener(c.lifeNursery, conn, network, boundAddr)
}

func handshakeRemoteListener(ctx context.Context, conn *net.UnixConn, msgType uint32, addr string) (string, error) {
	if _, err := muxstream.ExchangeClientHello(conn); err != nil {
		return "", domi18n.WrapSentinel(ports.ErrMuxUnavailable, err)
	}
	if err := muxstream.WritePacket(conn, msgType, muxstream.AppendStr(muxstream.AppendU32(nil, 1), addr)); err != nil {
		return "", err
	}
	applyContextReadDeadline(ctx, conn)
	respType, respBody, err := muxstream.ReadPacket(conn)
	if err != nil {
		return "", err
	}
	if respType != muxstream.XOpsSBoundAddr {
		return "", muxstream.DecodeServerError(respType, respBody)
	}
	rd := muxstream.NewReader(respBody)
	gotID, e1 := rd.ReadUint32()
	boundAddr, e2 := rd.ReadString()
	if err := cmp.Or(e1, e2); err != nil || gotID != 1 {
		return "", ports.ErrCorruptData
	}
	return boundAddr, nil
}
