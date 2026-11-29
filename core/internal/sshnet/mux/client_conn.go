package mux

import (
	"context"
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

// MuxTransportConn 表示经 DialMux 附着至活跃 ControlMaster 的多路复用客户端传输连接，
// 实现 ports.TransportConn 与 ports.ActiveChannelSnapshotProvider 并精确绑定不可变 (HopDigest, Endpoint) 身份（INV-C4）；零值恒失败关闭。
//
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
		peerDetail:           peerDetail,
		lifeNursery:          lifeN,
		valid:                true,
	}
	c.alive.Store(true)
	return c, nil
}

// HopDigest 返回本复用连接绑定的不可变 Merkle 跳板摘要。
func (c *MuxTransportConn) HopDigest() plan.HopDigest {
	if c == nil || !c.valid {
		return muxstream.ZeroVal[plan.HopDigest]()
	}
	return c.hopDigest
}

// Endpoint 返回本复用连接绑定的不可变规范目标端点。
func (c *MuxTransportConn) Endpoint() netaddr.Endpoint {
	if c == nil || !c.valid {
		return muxstream.ZeroVal[netaddr.Endpoint]()
	}
	return c.endpoint
}

// PeerDetail 返回附着握手时记录的非敏感平台对端身份诊断标签。
func (c *MuxTransportConn) PeerDetail() string {
	if c == nil || !c.valid {
		return ""
	}
	return c.peerDetail
}

// MasterPID 返回附着握手时由 ControlMaster 通告的主进程 PID。
func (c *MuxTransportConn) MasterPID() uint32 {
	if c == nil || !c.valid {
		return 0
	}
	return c.masterPID
}

// MasterForwardAgentPolicy 返回 ControlMaster 在 HELLO 期间通告的 Agent 转发兼容策略与存在标记。
func (c *MuxTransportConn) MasterForwardAgentPolicy() (ForwardAgentPolicy, bool) {
	if c == nil || !c.valid {
		return ForwardAgentPolicy{}, false
	}
	return c.masterAgentPolicy, c.hasMasterAgentPolicy
}

// CheckForwardAgentCompat 校验乘客请求的 ForwardAgent 规格是否与所附着 ControlMaster 策略兼容（ADR-019 A2 5×4 矩阵）：
//   - 乘客关闭（None / -a）：一律放行；
//   - "none" 或无效规格：一律返回 ports.ErrInvalidArgument；
//   - 出站原生 OpenSSH Master（!supportsXOps）：允许默认（default/SSH_AUTH_SOCK/$SSH_AUTH_SOCK），自定义路径拒绝返回 ports.ErrUnsupported；
//   - 旧版 v1 XOps Master（!CapXOpsForwardAgent）：非空请求一律拒绝返回 ports.ErrUnsupported；
//   - XOps v2 Master：按 ForwardAgentPolicy.CheckPassenger 严格比对禁用/默认/绑定路径。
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

// ActiveChannels 实现 ports.ActiveChannelSnapshotProvider，经 ControlMaster 只读查询当前活跃会话与转发快照（-O channels / ~#）。
func (c *MuxTransportConn) ActiveChannels(ctx context.Context) (ports.ActiveChannelSnapshot, error) {
	if err := c.checkAlive(ctx); err != nil {
		return muxstream.ZeroVal[ports.ActiveChannelSnapshot](), err
	}
	if !c.caps.Has(muxstream.CapXOpsInspect) {
		return muxstream.ZeroVal[ports.ActiveChannelSnapshot](), domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "inspect"))
	}
	return c.mux.queryChannelsByCtrlPath(ctx, c.ctrlPath)
}

// IsAlive 报告当前复用连接是否已初始化且未关闭、未探测断连。
func (c *MuxTransportConn) IsAlive() bool {
	return c != nil && c.valid && c.alive.Load() && !c.closed.Load()
}

// Close 幂等关闭复用客户端连接并同步回收全部受监督子会话与监听器协程（零泄漏）。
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
	// 请求头写出后由调用方 ctx（与看门狗）控制慢速上游拨号/通道打开的应答等待，避免陈旧握手截止时间误杀。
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

// SendKeepalive 向 ControlMaster 发送 PROTOCOL.mux v4 MUX_C_ALIVE_CHECK 探活。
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

// OpenSession 通过 ControlMaster 打开隔离远端会话通道，返回完整 ports.RemoteSession（兼实现 ports.SubsystemRemoteSession）；
// 当对端未协商 xops-stream-mux@xops.dev 时，Unix 平台自动回落原生 OpenSSH PROTOCOL.mux v4 SCM_RIGHTS。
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

// OpenRemoteFS 通过 ControlMaster 打开上游 "sftp" 子系统流并构造纯 Go SFTP v3 客户端；
// 当对端未协商 xops-stream-mux@xops.dev 时，Unix 平台回落原生 MUX_C_NEW_SESSION(subsystem=sftp) + 3 枚管道 FD。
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

// OpenStdioForward 经 ControlMaster 打开面向目标 TCP 端点的双向流（-W）：
// 协商 xops-stream-mux 时走 XOpsCDialTCP，Unix 原生 OpenSSH Master 回落 MUX_C_NEW_STDIO_FWD + 2 枚 SCM_RIGHTS FD。
func (c *MuxTransportConn) OpenStdioForward(ctx context.Context, target netaddr.HostPort) (net.Conn, error) {
	return c.DialTCP(ctx, target)
}

// DialTCP 经 ControlMaster 发起远端 direct-tcpip 通道并返回原始双向流（原生 Unix Master 经 MUX_C_NEW_STDIO_FWD 互操作）。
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

// DialStreamLocal 经 ControlMaster 发起远端 direct-streamlocal@openssh.com 通道并返回原始双向流。
func (c *MuxTransportConn) DialStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Conn, error) {
	if !remoteSocket.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "unix_path"))
	}
	return c.dialXOpsStream(ctx, muxstream.XOpsCDialStreamLocal, muxstream.AppendStr(muxstream.AppendU32(nil, 1), remoteSocket.String()))
}

// OpenTUN 经 ControlMaster 打开远端 L3 tun@openssh.com 通道并返回严格保持 [4B AF][IP pkt] 单包边界的帧流连接；
// L2 以太网模式（TUNModeEthernet）显式失败关闭返回 ports.ErrUnsupported。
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

// ListenTCP 经 ControlMaster 在远端 SSH 服务端发起 tcpip-forward 监听并返回多路复用 net.Listener。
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

// ListenStreamLocal 经 ControlMaster 在远端发起 streamlocal-forward@openssh.com 监听并返回 net.Listener。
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
	if err := muxstream.FirstErr(e1, e2); err != nil || gotID != 1 {
		return "", ports.ErrCorruptData
	}
	return boundAddr, nil
}
