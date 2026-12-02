package forward

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

const diagScopeReverseSOCKS5 = "forward.reverse_socks5"

// startReverseDynamicForward 启动 -R [bind:]port 反向动态 SOCKS5 监听（ADR-019 §2.3 A3）：
// 远端 ListenTCP 接收到的连接在受单转发并发上限约束下复用 RFC 1928 SOCKS5 CONNECT 解析，
// 由客户端本机执行抗 DNS 重绑定解析与直连目标 IP，并严格执行默认拒绝 loopback/link-local 与 AddressFamily 约束。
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

// serveReverseSOCKS5Conn 处理单条反向动态 SOCKS5 入站连接：
// 1. 复用 socks5.go 完成 RFC 1928 方法协商与 CONNECT 目标解析（读毕立即清零握手截止时间）；
// 2. 校验字面目标与全部本机解析结果（拒绝带区段 IPv6、loopback、0.0.0.0/8、未指定、链路本地、多播与广播，严格遵循 AddressFamily）；
// 3. 仅以已校验解析 IP 直连本机出口（阻断 DNS 重绑定），在有界写超时与取消看门狗保护下回写应答并执行全双工中继。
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
	outbound, err := f.dialResolvedReverseTarget(dialCtx, addrs, target.Port())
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
	if !matchesAddressFamily(addr, af) {
		f.emitDiag(ctx, 2, diagScopeReverseSOCKS5,
			fmt.Sprintf("reverse SOCKS5 target %s rejected by AddressFamily=%s", target.String(), af.String()))
		return nil, socks5RepAddrUnsupported, domi18n.EF(
			ports.ErrUnsupported,
			domi18n.KeyForwardRevSOCKS5AFMismatch,
			domi18n.BoundStr("target", target.String()),
			domi18n.Str("family", af.String()),
		)
	}
	return []netip.Addr{addr.Unmap()}, socks5RepSucceeded, nil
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
		// 强制审查全部解析 IP：任一返回记录命中回环、未指定或链路本地均整体拒绝，彻底防御双记录 DNS 重绑定。
		if isDeniedReverseSOCKS5IP(ip) {
			f.emitDiag(ctx, 2, diagScopeReverseSOCKS5, fmt.Sprintf("reverse SOCKS5 denied resolved IP for %s", host))
			return nil, socks5RepNotAllowed, domi18n.EF(
				ports.ErrPermissionDenied,
				domi18n.KeyForwardRevSOCKS5Denied,
				domi18n.BoundStr("target", target.String()),
			)
		}
		if matchesAddressFamily(ip, af) {
			allowed = append(allowed, ip.Unmap())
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
	// 无论经 DNSResolver 还是回退本地解析器，均强制查询全地址族（AddressFamilyAny / "ip"）：
	// 先全量过 SSRF 筛查（杜绝双记录跨族 DNS 重绑定），再按目标 af 过滤，
	// 确保仅另一地址族存在记录时统一返回 SOCKS5 0x08（AddressTypeNotSupported）。
	if !f.hasCustomResolver && f.dnsResolver != nil {
		res, err := f.dnsResolver.LookupIP(ctx, host, option.AddressFamilyAny)
		if err != nil {
			return nil, err
		}
		return res.Addrs(), nil
	}
	return f.localResolver(ctx, "ip", host)
}

func (f *Forwarder) dialResolvedReverseTarget(ctx context.Context, addrs []netip.Addr, port uint16) (net.Conn, error) {
	portStr := strconv.Itoa(int(port))
	var lastErr error
	for _, ip := range addrs {
		network := "tcp6"
		if ip.Is4() {
			network = "tcp4"
		}
		// 仅使用已通过 SSRF 校验的解析 IP 直连，严禁把域名再次传给拨号器引发二次 DNS 解析重绑定。
		dialAddr := net.JoinHostPort(ip.String(), portStr)
		conn, err := f.localDialer(ctx, network, dialAddr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		return nil, ports.ErrDialFailed
	}
	return nil, lastErr
}

// isDeniedReverseSOCKS5IP 执行反向动态 SOCKS5 默认拒绝策略（ADR-019 §2.3 A3）：
// 拒绝无效地址、带区段 IPv6（%zone，阻断借 ATYP=0x03 探测本机网卡名）、loopback（127.0.0.0/8, ::1, ::ffff:127.0.0.0/104）、
// 本网络与未指定地址（RFC 1122/6890 0.0.0.0/8, ::, ::ffff:0.0.0.0/104）、链路本地单播（169.254.0.0/16, fe80::/10）、
// 全域多播地址（224.0.0.0/4, ff00::/8）以及有限广播地址（255.255.255.255）。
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
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

func matchesAddressFamily(addr netip.Addr, af option.AddressFamily) bool {
	if !addr.IsValid() {
		return false
	}
	switch af {
	case option.AddressFamilyInet:
		return addr.Is4()
	case option.AddressFamilyInet6:
		return addr.Is6() && !addr.Is4In6()
	case option.AddressFamilyAny, option.AddressFamilyUnset:
		return true
	default:
		return false
	}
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
