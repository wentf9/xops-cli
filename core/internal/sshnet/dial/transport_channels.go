package dial

import (
	"context"
	"io"
	"net"
	"sync"

	"golang.org/x/crypto/ssh"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

type openedChannelPair struct {
	ch   ssh.Channel
	reqs <-chan *ssh.Request
}

// OpenChannel 在 lifeNursery 监督下打开任意 RFC 4254 SSH 通道（取消时异步关闭并排空孤立请求，零泄漏）。
// 供 Wave 2 sshnet/{sftp,forward,mux} 打开受控底层通道使用。
func (c *TransportConn) OpenChannel(ctx context.Context, chanType string, extraData []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, nil, err
	}
	if chanType == "" {
		return nil, nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "channel_type"))
	}
	pair, err := chanconn.RunMultiplexedOp(ctx, c.lifeNursery, func() (openedChannelPair, error) {
		ch, reqs, oErr := c.client.OpenChannel(chanType, extraData)
		return openedChannelPair{ch: ch, reqs: reqs}, oErr
	}, func(p openedChannelPair) {
		c.discardAbandonedChannel(p)
	})
	if err != nil {
		return nil, nil, err
	}
	return pair.ch, pair.reqs, nil
}

// OpenWatchedChannel 打开 SSH 通道并强制封装为带 ADR-015 O(1) 截止/黑洞看门狗的 *chanconn.WatchedConn，
// 直接暴露 CloseWrite() 与完整 net.Conn 能力（零额外类型断言）。
func (c *TransportConn) OpenWatchedChannel(ctx context.Context, chanType string, extraData []byte, remoteAddr net.Addr) (*chanconn.WatchedConn, error) {
	ch, reqs, err := c.OpenChannel(ctx, chanType, extraData)
	if err != nil {
		return nil, err
	}
	if remoteAddr == nil {
		remoteAddr = chanconn.NewAddr(chanType, c.endpoint.String())
	}
	localAddr := chanconn.NewAddr(remoteAddr.Network(), c.endpoint.String())
	return chanconn.WrapChannel(c.lifeNursery, ch, reqs, localAddr, remoteAddr, c.clock)
}

type subsystemReqMsg struct {
	Subsystem string
}

// OpenSubsystemStream 以纯标准库 io.ReadWriteCloser 签名暴露受看门狗保护的命名 SSH 子系统流，
// 供 pool.pinnedTransportConn 与 sshnet/mux 在零额外跨包依赖下透明透传 SFTP 子系统。
func (c *TransportConn) OpenSubsystemStream(ctx context.Context, subsystem string) (io.ReadWriteCloser, error) {
	return c.OpenSubsystem(ctx, subsystem)
}

// OpenSubsystem 在 "session" 通道上请求启动命名 SSH 子系统（如 "sftp"），
// 全程受 lifeNursery 取消看门狗监督并返回带截止看门狗与 CloseWrite() 的 *chanconn.WatchedConn（供 P4-T2 sshnet/sftp 复用）。
func (c *TransportConn) OpenSubsystem(ctx context.Context, subsystem string) (*chanconn.WatchedConn, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if subsystem == "" {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "subsystem"))
	}
	ch, reqs, err := c.OpenChannel(ctx, "session", nil)
	if err != nil {
		return nil, err
	}
	payload := ssh.Marshal(&subsystemReqMsg{Subsystem: subsystem})
	ok, rErr := chanconn.RunMultiplexedOp(ctx, c.lifeNursery, func() (bool, error) {
		return ch.SendRequest("subsystem", true, payload)
	}, nil)
	if rErr != nil || !ok {
		c.discardAbandonedChannel(openedChannelPair{ch: ch, reqs: reqs})
		if rErr != nil {
			return nil, rErr
		}
		return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyDialSubsystemUnsupported, domi18n.BoundStr("subsystem", subsystem))
	}
	localAddr := chanconn.NewAddr("subsystem", c.endpoint.String())
	remoteAddr := chanconn.NewAddr("subsystem", subsystem+"@"+c.endpoint.String())
	return chanconn.WrapChannel(c.lifeNursery, ch, reqs, localAddr, remoteAddr, c.clock)
}

// directTCPIPMsg 对应 RFC 4254 Section 7.2 "direct-tcpip" 通道打开载荷。
type directTCPIPMsg struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

// DialTCP 经 "direct-tcpip" 打开上游 SSH 隧道并强制封装为 chanconn.WatchedConn（ADR-015）。
// 绝不调用 (*ssh.Client).DialContext（其在上游库内部存在取消后孤儿 goroutine 泄漏风险）。
func (c *TransportConn) DialTCP(ctx context.Context, target netaddr.HostPort) (net.Conn, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if !target.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tcp_target"))
	}
	payload := ssh.Marshal(&directTCPIPMsg{
		DestAddr:   target.Host().String(),
		DestPort:   uint32(target.Port()),
		OriginAddr: "127.0.0.1",
		OriginPort: 0,
	})
	wc, err := c.OpenWatchedChannel(ctx, "direct-tcpip", payload, chanconn.NewAddr("tcp", target.String()))
	if err != nil {
		return nil, err
	}
	if spec, sErr := ports.NewTypedForwardSpec(ports.ForwardLocal, ports.ForwardEndpointTCP, "127.0.0.1:0", ports.ForwardEndpointTCP, target.String()); sErr == nil {
		_, unregister := c.registerTrackedForward(spec, target.String(), 1)
		wc.SetOnClose(unregister)
	}
	return wc, nil
}

// ListenTCP 在远端 SSH 服务端发起 tcpip-forward 监听，并在 ActiveChannels 快照中追踪活跃监听器与入站连接。
func (c *TransportConn) ListenTCP(ctx context.Context, bindAddr string) (net.Listener, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if bindAddr == "" {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "bindAddr"))
	}
	ln, err := chanconn.RunMultiplexedOp(ctx, c.lifeNursery, func() (net.Listener, error) {
		return c.client.Listen("tcp", bindAddr)
	}, closeListenerIfNonNil)
	if err != nil {
		return nil, err
	}
	bound := bindAddr
	if ln.Addr() != nil && ln.Addr().String() != "" {
		bound = ln.Addr().String()
	}
	spec, sErr := ports.NewTypedForwardSpec(ports.ForwardRemote, ports.ForwardEndpointTCP, bindAddr, ports.ForwardEndpointInvalid, "")
	if sErr != nil {
		return ln, nil
	}
	tf, unregister := c.registerTrackedForward(spec, bound, 0)
	return &trackedListener{Listener: ln, tf: tf, unregister: unregister}, nil
}

// directStreamLocalMsg 对应 OpenSSH PROTOCOL 2.4 "direct-streamlocal@openssh.com" 载荷。
type directStreamLocalMsg struct {
	SocketPath string
	Reserved0  string
	Reserved1  uint32
}

// DialStreamLocal 经 "direct-streamlocal@openssh.com" 连接远端 Unix 域套接字并封装为 chanconn.WatchedConn。
func (c *TransportConn) DialStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Conn, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if !remoteSocket.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "unix_path"))
	}
	payload := ssh.Marshal(&directStreamLocalMsg{SocketPath: remoteSocket.String()})
	wc, err := c.OpenWatchedChannel(ctx, "direct-streamlocal@openssh.com", payload, chanconn.NewAddr("unix", remoteSocket.String()))
	if err != nil {
		return nil, err
	}
	if spec, sErr := ports.NewTypedForwardSpec(ports.ForwardLocal, ports.ForwardEndpointUnix, remoteSocket.String(), ports.ForwardEndpointUnix, remoteSocket.String()); sErr == nil {
		_, unregister := c.registerTrackedForward(spec, remoteSocket.String(), 1)
		wc.SetOnClose(unregister)
	}
	return wc, nil
}

// ListenStreamLocal 在远端 SSH 服务端发起 streamlocal-forward@openssh.com 监听。
func (c *TransportConn) ListenStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Listener, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if !remoteSocket.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "unix_listen_path"))
	}
	ln, err := chanconn.RunMultiplexedOp(ctx, c.lifeNursery, func() (net.Listener, error) {
		return c.client.ListenUnix(remoteSocket.String())
	}, closeListenerIfNonNil)
	if err != nil {
		return nil, err
	}
	spec, sErr := ports.NewTypedForwardSpec(ports.ForwardRemote, ports.ForwardEndpointUnix, remoteSocket.String(), ports.ForwardEndpointUnix, remoteSocket.String())
	if sErr != nil {
		return ln, nil
	}
	tf, unregister := c.registerTrackedForward(spec, remoteSocket.String(), 0)
	return &trackedListener{Listener: ln, tf: tf, unregister: unregister}, nil
}

// tunChannelMsg 对应 OpenSSH "tun@openssh.com" 通道打开载荷。
type tunChannelMsg struct {
	Mode uint32
	Unit uint32
}

// OpenTUN 经 OpenSSH "tun@openssh.com" 协议打开 L2/L3 隧道通道并封装为 chanconn.WatchedConn。
func (c *TransportConn) OpenTUN(ctx context.Context, spec ports.TUNSpec) (io.ReadWriteCloser, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if !spec.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TUNSpec"))
	}
	fwdSpec, err := ports.NewForwardTUNSpec(spec)
	if err != nil {
		return nil, err
	}
	mode := uint32(1)
	if spec.Mode() == ports.TUNModeEthernet {
		mode = 2
	}
	payload := ssh.Marshal(&tunChannelMsg{Mode: mode, Unit: spec.RemoteUnit()})
	addr := chanconn.NewAddr("tun", fwdSpec.TargetAddr())
	wc, err := c.OpenWatchedChannel(ctx, "tun@openssh.com", payload, addr)
	if err != nil {
		return nil, err
	}
	_, unregister := c.registerTrackedForward(fwdSpec, fwdSpec.BindAddr(), 1)
	wc.SetOnClose(unregister)
	return wc, nil
}

// OpenRemoteFS 若已注入 SFTP 子系统工厂则传入当前 *TransportConn 打开 RemoteFSPort，否则返回 ports.ErrUnsupported。
func (c *TransportConn) OpenRemoteFS(ctx context.Context) (ports.RemoteFSPort, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	if c.openRemoteFS == nil {
		return nil, ports.ErrUnsupported
	}
	return c.openRemoteFS(ctx, c)
}

func (c *TransportConn) discardAbandonedChannel(p openedChannelPair) {
	if p.ch != nil {
		_ = p.ch.Close()
	}
	// 严禁在调用方协程同步 DiscardRequests：半开黑洞对端不会关闭 p.reqs，须交由 lifeNursery 异步排空。
	if p.reqs != nil {
		_ = c.lifeNursery.Go(func(context.Context) error {
			ssh.DiscardRequests(p.reqs)
			return nil
		})
	}
}

func closeListenerIfNonNil(ln net.Listener) {
	if ln != nil {
		_ = ln.Close()
	}
}

type trackedListener struct {
	net.Listener
	tf         *trackedForward
	unregister func()
	closeOnce  sync.Once
}

func (l *trackedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.tf != nil {
		l.tf.conns.Add(1)
		return &trackedConn{Conn: conn, onClose: func() { l.tf.conns.Add(-1) }}, nil
	}
	return conn, nil
}

func (l *trackedListener) Close() error {
	err := l.Listener.Close()
	l.closeOnce.Do(func() {
		if l.unregister != nil {
			l.unregister()
		}
	})
	return err
}

type trackedConn struct {
	net.Conn
	onClose   func()
	closeOnce sync.Once
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

type halfWriteCloser interface{ CloseWrite() error }

func (c *trackedConn) CloseWrite() error {
	if hw, ok := c.Conn.(halfWriteCloser); ok {
		return hw.CloseWrite()
	}
	return c.Close()
}
