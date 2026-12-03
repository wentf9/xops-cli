package forward

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"sync"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dialaddr"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	connDialFunc    func(ctx context.Context) (net.Conn, error)
	connHandlerFunc func(ctx context.Context, conn net.Conn) error
	halfWriteCloser interface{ CloseWrite() error }
)

func buildRemoteTargetDialer(transport ports.TunnelTransport, spec ports.ForwardSpec) (connDialFunc, error) {
	if spec.TargetKind() == ports.ForwardEndpointUnix {
		rp, err := pathalg.ParseRemotePath(spec.TargetAddr())
		if err != nil {
			return nil, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardTargetAddrInvalid)
		}
		return func(ctx context.Context) (net.Conn, error) {
			return transport.DialStreamLocal(ctx, rp)
		}, nil
	}
	hp, err := netaddr.ParseHostPort(spec.TargetAddr())
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardTargetAddrInvalid)
	}
	return func(ctx context.Context) (net.Conn, error) {
		return transport.DialTCP(ctx, hp)
	}, nil
}

func (f *Forwarder) buildLocalTargetDialer(spec ports.ForwardSpec, af option.AddressFamily) (connDialFunc, error) {
	if spec.TargetKind() == ports.ForwardEndpointUnix {
		return f.buildLocalUnixTargetDialer(spec.TargetAddr())
	}
	hp, err := netaddr.ParseHostPort(spec.TargetAddr())
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardTargetAddrInvalid)
	}
	network, err := dialaddr.TCPNetworkForFamily(af)
	if err != nil {
		return nil, err
	}
	port := hp.Port()
	if !f.hasCustomLocalDialer {
		if addr, isIP := hp.Host().Addr(); isIP {
			// 默认本机字面 IP 拨号统一经 dialaddr.NormalizeAndFilter 施加严格地址族过滤与 Unmap，
			// 彻底阻断 [::ffff:127.0.0.1]:port 在 -6/-4 下绕过约束或在 Any 下错绑 tcp6。
			literalAddrs := []netip.Addr{addr}
			return func(ctx context.Context) (net.Conn, error) {
				return f.dialResolvedReverseTarget(ctx, literalAddrs, port, af)
			}, nil
		}
		if f.dnsResolver != nil {
			hostStr := hp.Host().String()
			return func(ctx context.Context) (net.Conn, error) {
				res, rErr := f.dnsResolver.LookupIP(ctx, hostStr, af)
				if rErr != nil {
					return nil, rErr
				}
				return f.dialResolvedReverseTarget(ctx, res.Addrs(), port, af)
			}, nil
		}
	}
	// 自定义本机拨号回调或未注入 DNSResolver 的域名路径统一透传生效地址族网络（tcp4/tcp6/tcp）。
	target := hp.String()
	return func(ctx context.Context) (net.Conn, error) {
		return f.localDialer(ctx, network, target)
	}, nil
}

func (f *Forwarder) buildLocalUnixTargetDialer(targetAddr string) (connDialFunc, error) {
	sockPath, err := osfs.ValidateControlSocketPath(targetAddr)
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardTargetAddrInvalid)
	}
	if !f.hasCustomLocalDialer {
		// 默认本机 Unix 反向转发强制走 core/osfs.DialUnixVerified（核验对端用户凭证与安全属性）。
		return func(ctx context.Context) (net.Conn, error) {
			conn, _, dErr := osfs.DialUnixVerified(ctx, sockPath)
			return conn, dErr
		}, nil
	}
	native := sockPath.NativePath()
	return func(ctx context.Context) (net.Conn, error) {
		return f.localDialer(ctx, "unix", native)
	}, nil
}

func relayAcceptedToDial(ctx context.Context, inbound net.Conn, dialTarget connDialFunc) error {
	outbound, err := dialTarget(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = outbound.Close() }()
	return bridgeStreams(ctx, inbound, outbound)
}

// bridgeStreams 在 conc.RunScoped 监督下执行双工零泄漏数据中继：
//   - 任一方向自然到达 io.EOF 且对端支持并成功 CloseWrite() 时保留反方向排空；
//   - 若对端不支持 CloseWrite()、半关闭失败、源流异常关闭或 ctx 取消，立即同步关闭双端流杜绝僵尸隧道。
func bridgeStreams(ctx context.Context, left, right io.ReadWriteCloser) error {
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = left.Close()
			_ = right.Close()
		})
	}
	defer closeBoth()

	return conc.RunScoped(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			<-c.Done()
			closeBoth()
			return nil
		}); err != nil {
			return err
		}
		return runBidirectionalCopy(wCtx, left, right, closeBoth)
	})
}

func runBidirectionalCopy(ctx context.Context, left, right io.ReadWriteCloser, closeBoth func()) error {
	var errMu sync.Mutex
	var firstErr error
	record := func(e error) {
		if e == nil || isBenignCloseErr(e) {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = e
		}
		errMu.Unlock()
		closeBoth()
	}
	copyErr := conc.RunWait(ctx, func(_ context.Context, cn *conc.Nursery) error {
		if err := cn.Go(func(context.Context) error {
			record(copyHalfDuplex(right, left, closeBoth))
			return nil
		}); err != nil {
			return err
		}
		record(copyHalfDuplex(left, right, closeBoth))
		return nil
	})
	if firstErr != nil {
		return firstErr
	}
	return copyErr
}

func copyHalfDuplex(dst io.Writer, src io.Reader, closeBoth func()) error {
	buf := make([]byte, relayCopyBufferBytes)
	_, err := io.CopyBuffer(dst, src, buf)
	if err == nil {
		if hc, ok := dst.(halfWriteCloser); ok {
			if cwErr := hc.CloseWrite(); cwErr == nil {
				return nil
			}
		}
		closeBoth()
		return nil
	}
	closeBoth()
	if isBenignCloseErr(err) {
		return nil
	}
	return err
}

func isBenignCloseErr(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, fs.ErrClosed) ||
		errors.Is(err, ports.ErrClosed) ||
		errors.Is(err, context.Canceled)
}
