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
