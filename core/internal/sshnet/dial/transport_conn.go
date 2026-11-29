package dial

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/remotesess"
	"github.com/wentf9/xops-cli/core/ports"
)

// TransportConn 封装已认证的 *ssh.Client 及其被动断连监督生命周期，实现 ports.TransportConn；零值恒失败关闭。
// 同时面向 Wave 2（sshnet/{sftp,forward,mux}）暴露受 lifeNursery 监督的通道、子系统与全局请求原语。
//
//xops:opaque
//xops:failclosed
type TransportConn struct {
	client       *ssh.Client
	rawConn      net.Conn
	hopDigest    plan.HopDigest
	endpoint     netaddr.Endpoint
	clock        ports.Clock
	openRemoteFS RemoteFSFactory
	lifeNursery  *conc.Nursery
	waitDone     chan struct{}

	alive     atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
	valid     bool
}

func newTransportConn(
	sshConn ssh.Conn,
	chans <-chan ssh.NewChannel,
	reqs <-chan *ssh.Request,
	rawConn net.Conn,
	hopDigest plan.HopDigest,
	endpoint netaddr.Endpoint,
	clk ports.Clock,
	openRemoteFS RemoteFSFactory,
) (*TransportConn, error) {
	lifeN, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = sshConn.Close()
		_ = rawConn.Close()
		return nil, err
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	tc := &TransportConn{
		client:       client,
		rawConn:      rawConn,
		hopDigest:    hopDigest,
		endpoint:     endpoint,
		clock:        clk,
		openRemoteFS: openRemoteFS,
		lifeNursery:  lifeN,
		waitDone:     make(chan struct{}),
		valid:        true,
	}
	tc.alive.Store(true)
	if err := tc.lifeNursery.Go(func(context.Context) error {
		defer close(tc.waitDone)
		defer tc.alive.Store(false)
		_ = tc.client.Wait()
		return nil
	}); err != nil {
		_ = tc.Close()
		return nil, err
	}
	return tc, nil
}

// HopDigest 返回当前传输连接绑定的不可变 Merkle 跳板摘要。
func (c *TransportConn) HopDigest() plan.HopDigest {
	if c == nil || !c.valid {
		var zero plan.HopDigest
		return zero
	}
	return c.hopDigest
}

// Endpoint 返回当前传输连接绑定的不可变规范化目标端点。
func (c *TransportConn) Endpoint() netaddr.Endpoint {
	if c == nil || !c.valid {
		var zero netaddr.Endpoint
		return zero
	}
	return c.endpoint
}

// IsAlive 报告底层 SSH 传输是否仍处于已初始化且未断连/未关闭的存活状态。
func (c *TransportConn) IsAlive() bool {
	return c != nil && c.valid && c.alive.Load() && !c.closed.Load()
}

// WaitDone 返回只读通道，当底层 SSH 传输断开或关闭完成后立即关闭；供 sshnet/{forward,mux} 零轮询感知断连。
func (c *TransportConn) WaitDone() <-chan struct{} {
	if c == nil || !c.valid {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return c.waitDone
}

// SSHClient 返回底层 *ssh.Client 仅供同仓 Wave 2（sshnet/sftp）在确需直连协议库时使用；
// 若连接未初始化或已关闭则返回 nil，优先推荐直接调用 OpenSubsystem / OpenWatchedChannel。
func (c *TransportConn) SSHClient() *ssh.Client {
	if !c.IsAlive() {
		return nil
	}
	return c.client
}

// Close 幂等关闭底层 SSH 传输连接、等待 client.Wait 退出并收敛所有看门狗协程（零泄漏）。
func (c *TransportConn) Close() error {
	if c == nil || !c.valid {
		return nil
	}
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.alive.Store(false)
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
		c.closeErr = errors.Join(cErr, rErr, nErr)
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

// SendGlobalRequest 在连接生命周期 Nursery 监督下发送 RFC 4254 全局请求，供 sshnet/{forward,mux} 复用。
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

// SendKeepalive 发送标准 OpenSSH "keepalive@openssh.com" 全局保活请求（受连接生命周期 Nursery 监督，单次取消不误杀父连接）。
// OpenSSH 服务端按惯例回复 REQUEST_FAILURE（ok==false, err==nil），仅传输级 err!=nil 视为探测失败。
func (c *TransportConn) SendKeepalive(ctx context.Context) error {
	_, _, err := c.SendGlobalRequest(ctx, "keepalive@openssh.com", true, nil)
	if err != nil && ctx.Err() == nil {
		c.alive.Store(false)
	}
	return err
}

// OpenSession 打开隔离的 SSH 会话通道，并立即预绑定 StdinPipe/StdoutPipe/StderrPipe（绝不赋值 Session.Stdin）。
func (c *TransportConn) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	if err := c.checkAlive(ctx); err != nil {
		return nil, err
	}
	sshSess, err := chanconn.RunMultiplexedOp(ctx, c.lifeNursery, func() (*ssh.Session, error) {
		return c.client.NewSession()
	}, func(s *ssh.Session) {
		if s != nil {
			_ = s.Close()
		}
	})
	if err != nil {
		return nil, err
	}
	return remotesess.New(c.lifeNursery, c.IsAlive, sshSess)
}
