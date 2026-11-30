package memtree

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

// OpenSimForwardChannel 按 ForwardSpec 方向与显式端点类型（TCP/Unix）演练 TunnelTransport，
// 同时覆盖本地 StreamLocal 拨号（DialStreamLocal）与远端 StreamLocal 监听（ListenStreamLocal）。
func OpenSimForwardChannel(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec) (string, io.Closer, error) {
	switch spec.Direction() {
	case ports.ForwardLocal:
		return openSimLocalForward(ctx, transport, spec)
	case ports.ForwardRemote:
		return openSimRemoteForward(ctx, transport, spec)
	case ports.ForwardDynamic:
		return spec.BindAddr(), nil, nil
	case ports.ForwardTUN:
		ts, ok := spec.TUN().Get()
		if !ok || !ts.IsValid() {
			return "", nil, ports.ErrInvalidArgument
		}
		c, err := transport.OpenTUN(ctx, ts)
		return spec.BindAddr(), c, err
	default:
		return "", nil, ports.ErrInvalidArgument
	}
}
func openSimLocalForward(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec) (string, io.Closer, error) {
	if spec.TargetKind() == ports.ForwardEndpointUnix {
		rp, err := pathalg.ParseRemotePath(spec.TargetAddr())
		if err != nil {
			return "", nil, fmt.Errorf("%w: %w", ports.ErrInvalidArgument, err)
		}
		c, err := transport.DialStreamLocal(ctx, rp)
		return spec.BindAddr(), c, err
	}
	hp, err := parseHostPort(spec.TargetAddr())
	if err != nil {
		return "", nil, err
	}
	c, err := transport.DialTCP(ctx, hp)
	return spec.BindAddr(), c, err
}
func openSimRemoteForward(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec) (string, io.Closer, error) {
	var ln net.Listener
	var err error
	if spec.BindKind() == ports.ForwardEndpointUnix {
		rp, pErr := pathalg.ParseRemotePath(spec.BindAddr())
		if pErr != nil {
			return "", nil, fmt.Errorf("%w: %w", ports.ErrInvalidArgument, pErr)
		}
		ln, err = transport.ListenStreamLocal(ctx, rp)
	} else {
		ln, err = transport.ListenTCP(ctx, spec.BindAddr())
	}
	if err != nil {
		return "", nil, err
	}
	return ln.Addr().String(), ln, nil
}

func parseHostPort(raw string) (netaddr.HostPort, error) {
	var zero netaddr.HostPort
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return zero, fmt.Errorf("%w: 非法转发目标地址 %q", ports.ErrInvalidArgument, raw)
	}
	portNum, pErr := strconv.ParseUint(portStr, 10, 16)
	ch, hErr := netaddr.ParseCanonicalHost(host)
	if pErr != nil || hErr != nil || portNum == 0 {
		return zero, fmt.Errorf("%w: 非法转发目标主机或端口 %q", ports.ErrInvalidArgument, raw)
	}
	return netaddr.NewHostPort(ch, uint16(portNum))
}
