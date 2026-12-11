package forward

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dialaddr"
	"github.com/wentf9/xops-cli/core/ports"
)

const diagScopeReverseSOCKS5 = "forward.reverse_socks5"

func (f *Forwarder) startReverseDynamicForward(
	ctx context.Context,
	transport ports.TunnelTransport,
	spec ports.ForwardSpec,
	eff effectiveForwardOptions,
) (*Handle, error) {
	ln, err := openRemoteListener(ctx, transport, spec)
	if err != nil {
		return nil, err
	}
	lim := newConnLimiter(f.reverseSOCKS5MaxConns, func(cCtx context.Context) {
		f.emitDiag(cCtx, 2, diagScopeReverseSOCKS5,
			fmt.Sprintf("reverse SOCKS5 connection rejected: concurrency limit %d reached", f.reverseSOCKS5MaxConns))
	})
	return f.startListenerHandle(ctx, transport, spec, ln, lim, diagScopeReverseSOCKS5, func(cCtx context.Context, c net.Conn) error {
		return f.serveReverseSOCKS5Conn(cCtx, c, eff.addressFamily)
	})
}

func (f *Forwarder) serveReverseSOCKS5Conn(ctx context.Context, client net.Conn, af option.AddressFamily) error {
	target, err := f.handshakeSOCKS5(ctx, client)
	if err != nil {
		return err
	}
	dialCtx, cancel := context.WithTimeout(ctx, f.socksTimeout)
	defer cancel()

	addrs, repCode, err := f.resolveReverseSOCKS5Addrs(dialCtx, target, af)
	if err != nil {
		if ctx.Err() == nil {
			_ = f.writeSOCKS5ReplyBounded(ctx, client, repCode)
		}
		return err
	}
	outbound, err := f.dialResolvedReverseTarget(dialCtx, addrs, target.Port(), af)
	if err != nil {
		if ctx.Err() == nil {
			_ = f.writeSOCKS5ReplyBounded(ctx, client, mapReverseDialErrToSOCKS5Rep(err))
		}
		return err
	}
	defer func() { _ = outbound.Close() }()

	if err := f.writeSOCKS5ReplyBounded(ctx, client, socks5RepSucceeded); err != nil {
		return err
	}
	return bridgeStreams(ctx, client, outbound)
}

func (f *Forwarder) resolveReverseSOCKS5Addrs(
	ctx context.Context,
	target netaddr.HostPort,
	af option.AddressFamily,
) ([]netip.Addr, byte, error) {
	if addr, isIP := target.Host().Addr(); isIP {
		return f.validateLiteralReverseIP(ctx, target, addr, af)
	}
	return f.resolveAndValidateReverseDNS(ctx, target, af)
}

func (f *Forwarder) validateLiteralReverseIP(
	ctx context.Context,
	target netaddr.HostPort,
	addr netip.Addr,
	af option.AddressFamily,
) ([]netip.Addr, byte, error) {
	if addr.Zone() != "" || isDeniedReverseSOCKS5IP(addr) {
		f.emitDiag(ctx, 2, diagScopeReverseSOCKS5, fmt.Sprintf("reverse SOCKS5 denied literal target %s", target.String()))
		return nil, socks5RepNotAllowed, domi18n.EF(
			ports.ErrPermissionDenied,
			domi18n.KeyForwardRevSOCKS5Denied,
			domi18n.BoundStr("target", target.String()),
		)
	}
	if !dialaddr.MatchesAddressFamily(addr, af) {
		f.emitDiag(ctx, 2, diagScopeReverseSOCKS5,
			fmt.Sprintf("reverse SOCKS5 target %s rejected by AddressFamily=%s", target.String(), af.String()))
		return nil, socks5RepAddrUnsupported, domi18n.EF(
			ports.ErrUnsupported,
			domi18n.KeyForwardRevSOCKS5AFMismatch,
			domi18n.BoundStr("target", target.String()),
			domi18n.Str("family", af.String()),
		)
	}
	return []netip.Addr{addr}, socks5RepSucceeded, nil
}

func (f *Forwarder) resolveAndValidateReverseDNS(
	ctx context.Context,
	target netaddr.HostPort,
	af option.AddressFamily,
) ([]netip.Addr, byte, error) {
	host := target.Host().String()
	if isDeniedReverseSOCKS5Hostname(host) {
		f.emitDiag(ctx, 2, diagScopeReverseSOCKS5, fmt.Sprintf("reverse SOCKS5 denied hostname %s", host))
		return nil, socks5RepNotAllowed, domi18n.EF(
			ports.ErrPermissionDenied,
			domi18n.KeyForwardRevSOCKS5Denied,
			domi18n.BoundStr("target", target.String()),
		)
	}
	resolved, err := f.lookupReverseIPs(ctx, host)
	if err != nil || len(resolved) == 0 {
		return nil, socks5RepHostUnreachable, wrapReverseResolveErr(target, err)
	}
	allowed := make([]netip.Addr, 0, len(resolved))
	for _, ip := range resolved {
		if isDeniedReverseSOCKS5IP(ip) {
			f.emitDiag(ctx, 2, diagScopeReverseSOCKS5, fmt.Sprintf("reverse SOCKS5 denied resolved IP for %s", host))
			return nil, socks5RepNotAllowed, domi18n.EF(
				ports.ErrPermissionDenied,
				domi18n.KeyForwardRevSOCKS5Denied,
				domi18n.BoundStr("target", target.String()),
			)
		}
		if dialaddr.MatchesAddressFamily(ip, af) {
			allowed = append(allowed, ip)
		}
	}
	if len(allowed) == 0 {
		f.emitDiag(ctx, 2, diagScopeReverseSOCKS5,
			fmt.Sprintf("reverse SOCKS5 resolved IPs for %s rejected by AddressFamily=%s", host, af.String()))
		return nil, socks5RepAddrUnsupported, domi18n.EF(
			ports.ErrUnsupported,
			domi18n.KeyForwardRevSOCKS5AFMismatch,
			domi18n.BoundStr("target", target.String()),
			domi18n.Str("family", af.String()),
		)
	}
	return allowed, socks5RepSucceeded, nil
}

func (f *Forwarder) lookupReverseIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if !f.hasCustomResolver && f.dnsResolver != nil {
		res, err := f.dnsResolver.LookupIP(ctx, host, option.AddressFamilyAny)
		if err != nil {
			return nil, err
		}
		return res.Addrs(), nil
	}
	return f.localResolver(ctx, "ip", host)
}

func (f *Forwarder) dialResolvedReverseTarget(ctx context.Context, addrs []netip.Addr, port uint16, af option.AddressFamily) (net.Conn, error) {
	targets, err := dialaddr.NormalizeAndFilter(addrs, af)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, target := range targets {
		conn, dErr := f.localDialer(ctx, target.Network(), target.JoinHostPort(port))
		if dErr == nil {
			return conn, nil
		}
		lastErr = dErr
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		return nil, ports.ErrDialFailed
	}
	return nil, lastErr
}

func isDeniedReverseSOCKS5IP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	u := addr.Unmap()
	if !u.IsValid() || u.Zone() != "" {
		return true
	}
	if u.Is4() && u.As4()[0] == 0 {
		return true
	}
	if u == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	return u.IsLoopback() ||
		u.IsUnspecified() ||
		u.IsLinkLocalUnicast() ||
		u.IsMulticast()
}

func isDeniedReverseSOCKS5Hostname(host string) bool {
	return host == "localhost" || host == "localhost.localdomain" || strings.HasSuffix(host, ".localhost")
}

func wrapReverseResolveErr(target netaddr.HostPort, err error) error {
	if err == nil {
		return domi18n.EF(ports.ErrDialFailed, domi18n.KeyForwardRevSOCKS5Resolve, domi18n.BoundStr("target", target.String()))
	}
	return domi18n.WrapS(ports.ErrDialFailed, err, domi18n.KeyForwardRevSOCKS5Resolve, domi18n.BoundStr("target", target.String()))
}

func mapReverseDialErrToSOCKS5Rep(err error) byte {
	if errors.Is(err, ports.ErrPermissionDenied) {
		return socks5RepNotAllowed
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return socks5RepHostUnreachable
	}
	return socks5RepConnRefused
}
