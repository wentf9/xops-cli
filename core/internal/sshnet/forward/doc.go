// Package forward 实现 XOps v2 真实 SSH 端口转发（-L/-R/-D）、双向/混合 TCP↔Unix StreamLocal
// 转发、-R 反向动态 SOCKS5、-D 本地 Unix Socket SOCKS5 与 L3 OpenSSH tun@openssh.com 隧道帧引擎
// （ports.ForwarderPort / ports.ForwardHandle，ADR-009 / ADR-015 / ADR-019）。
//
// 核心安全、并发与边界不变量：
//   - 全包 0 裸 go 语句，全部监听循环、连接中继与 TUN 桥接均受 core/conc.Nursery 监督，关闭零协程泄漏；
//   - 本地 AF_UNIX StreamLocal 监听（-L Unix 与 -D Unix）严格委托 core/osfs.WithSocketSlot，按有效掩码选择
//     osfs.SocketPeerPolicy（默认 0177->0600 守 SocketPeerOwnerOnly，显式放宽非属主位切 SocketPeerFilesystemPerm），
//     并在 Accept 循环对单连接 osfs.ErrUnauthorizedPeer 实施故障隔离，杜绝单包本地 DoS 杀掉监听器；
//   - 默认遵循 OpenSSH GatewayPorts=no 失败关闭策略，绑定前后双阶段核验仅允许回环地址，
//     单次绑定策略经强类型 ports.ForwardBindOptions 传入（零值 fail-closed 拒绝），-R 通配 "*:port" 规范化为 ":port"；
//   - StartForward 的 ctx 仅约束同步建链/绑定阶段，返回后的长生命周期 Handle 独立运行并在上游传输
//     WaitDone 断开时自动收敛关闭；
//   - 纯 Go RFC 1928 SOCKS5 服务端（-D）仅允许 CONNECT（拒绝 BIND 与 UDP ASSOCIATE 防旁路泄露），
//     对 ATYP=DOMAINNAME 零本机 DNS 解析，原样透传域名交由远端 direct-tcpip 通道解析（彻底阻断 DNS 泄露）；
//   - -R 反向动态 SOCKS5 在客户端本机解析并直连经校验 IP（防 DNS 重绑定），默认拒绝带区段 IPv6（%zone）、
//     loopback、RFC 1122/6890 0.0.0.0/8、未指定、链路本地单播、全域多播与 255.255.255.255 广播（含 IPv4-mapped），
//     强制单转发并发连接上限并严格遵守 AddressFamily（-4/-6）；
//   - L3 tun@openssh.com 委托共享零特权叶包 core/internal/sshnet/tunframe 实现 4B 大端 OpenBSD AF 帧头
//     （AF_INET=2 / AF_INET6=24）与 IPv4/IPv6 包长校验（拒绝 IPv6 jumbogram 及超 32768B 帧，RX 失步即 fail-closed 拆隧道，
//     正常停机先取消上下文再关闭设备防误报）；L2 TUNModeEthernet 显式返回 ErrUnsupported；
//   - Handle.ActiveConns() 原子维护各类转发的实时活跃连接/通道数（TUN 运行期为 1），供 -O channels 与 ~# 上报；
//   - 可选 DiagnosticSink 仅在锁外发射脱敏 1..3 级诊断记录（零明文凭据）；全包 0 行内 lint 豁免，零值恒失败关闭。
package forward

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultSOCKSHandshakeTimeout = 10 * time.Second
	defaultReverseSOCKS5MaxConns = 64
	relayCopyBufferBytes         = 32 * 1024
	diagStopEmitTimeout          = 50 * time.Millisecond
	maxDiagMessageBytes          = 256
)

// DialLocalFunc 定义反向转发（-R）连接本机 TCP 或 Unix 目标的拨号函数签名（为空时 TCP 走 net.Dialer，Unix 走 osfs.DialUnixVerified）。
type DialLocalFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// LookupIPFunc 定义反向动态 SOCKS5（-R）客户端本机域名解析函数签名（network 为 "ip"/"ip4"/"ip6"）；
// 为空时默认使用 net.DefaultResolver.LookupNetIP。
type LookupIPFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

// Config 描述 Forwarder 的显式出站依赖与安全边界配置（零值即安全失败关闭默认配置）。
type Config struct {
	// TUNDevice 可选注入本机 TUN/TAP 虚拟网卡端口；未配置时 ForwardTUN 返回 ports.ErrUnsupported。
	TUNDevice ports.TUNDevicePort
	// GatewayPorts 指定本地 -L/-D TCP 转发的 OpenSSH GatewayPorts 策略（no / yes / clientspecified）；
	// 未设置（Unset）时回退兼容 AllowGatewayPorts（true 等价 yes，false 等价 no）。
	GatewayPorts option.GatewayPortsMode
	// AllowGatewayPorts 允许本地 -L/-D TCP 转发绑定非回环或通配地址（默认 false，遵循 OpenSSH GatewayPorts=no）。
	AllowGatewayPorts bool
	// StreamLocalBindUnlink 允许本地 -L/-D Unix StreamLocal 监听在目录锁确证过期套接字后安全接管（绝不抢占活套接字）；
	// 与兼容字段 ReplaceStaleUnix 取逻辑或生效。
	StreamLocalBindUnlink bool
	// ReplaceStaleUnix 为 StreamLocalBindUnlink 的向后兼容开关。
	ReplaceStaleUnix bool
	// StreamLocalBindMask 可选指定本地 -L/-D Unix StreamLocal 套接字八进制掩码（0000..0777）；
	// 在 Unix 上按 0o777 &^ mask 经 osfs.SocketSlotOptions.FilePerm 施加（严禁调用进程全局 syscall.Umask）；
	// 未设置时默认 0o600（等价 0177），Windows 维持 Owner-Only DACL。
	StreamLocalBindMask algebraic.Option[option.StreamLocalBindMask]
	// ConfineUnixRoot 可选指定本地 -L/-D Unix 套接字绑定的内核沙箱根目录上限（ADR-019 v2.2 S3-Q4b）；
	// 非空时作为不可削弱上限强制透传至 osfs.SocketSlotOptions.ConfineRoot（请求侧仅可收窄至其子目录）。
	ConfineUnixRoot algebraic.Option[pathalg.LocalDir]
	// AddressFamily 可选指定默认地址族约束（any/inet/inet6），供 -R 反向动态 SOCKS5 在单次 ForwardBindOptions 未覆写时继承；
	// 未设置（Unset）时默认 AddressFamilyAny。
	AddressFamily option.AddressFamily
	// LocalDialer 可选覆盖反向转发（-R）与反向动态 SOCKS5 的本机目标拨号器。
	LocalDialer DialLocalFunc
	// DNSResolver 可选注入全仓统一网络 DNS 解析端口（供 -R 反向动态 SOCKS5 与静态 -R 域名目标遵循自定义 DNS → 系统 DNS）。
	DNSResolver ports.DNSResolverPort
	// LocalResolver 可选覆盖反向动态 SOCKS5（-R）的客户端本机 DNS 解析器（优先于 DNSResolver，供单测注入）。
	LocalResolver LookupIPFunc
	// ReverseSOCKS5MaxConns 限制单条 -R 反向动态 SOCKS5 转发的最大并发连接数（<= 0 默认 64），超限连接立即拒绝关闭。
	ReverseSOCKS5MaxConns int
	// SOCKSHandshakeTimeout 限制单条 -D/-R SOCKS5 客户端握手超时（默认 10s），防御慢速连接耗尽协程。
	SOCKSHandshakeTimeout time.Duration
	// DiagnosticSink 可选注入脱敏诊断输出通道（ADR-019 C3）；为 nil 时零开销静默忽略，严禁在持锁期间调用。
	DiagnosticSink ports.DiagnosticSink
	// Clock 保留用于配置注入兼容；真实 OS 套接字 SetDeadline 严格使用系统墙钟避免虚拟时钟触发虚假超时。
	Clock ports.Clock
}

// Forwarder 实现 ports.ForwarderPort，支持 -L/-R/-D、TCP↔Unix 双向/混合转发、-R 反向动态 SOCKS5 与 L3 TUN 桥接；零值恒失败关闭。
//
//xops:opaque
//xops:failclosed
type Forwarder struct {
	tunDevice             ports.TUNDevicePort
	gatewayPorts          option.GatewayPortsMode
	streamLocalBindUnlink bool
	streamLocalBindMask   algebraic.Option[option.StreamLocalBindMask]
	confineUnixRoot       algebraic.Option[pathalg.LocalDir]
	addressFamily         option.AddressFamily
	localDialer           DialLocalFunc
	hasCustomLocalDialer  bool
	dnsResolver           ports.DNSResolverPort
	localResolver         LookupIPFunc
	hasCustomResolver     bool
	reverseSOCKS5MaxConns int
	socksTimeout          time.Duration
	diagSink              ports.DiagnosticSink
	valid                 bool
}

// NewForwarder 构造不可变 Forwarder 适配器。
func NewForwarder(cfg Config) *Forwarder {
	dialer := cfg.LocalDialer
	hasCustom := dialer != nil
	if dialer == nil {
		dialer = (&net.Dialer{}).DialContext
	}
	resolver := cfg.LocalResolver
	hasCustomRes := resolver != nil
	if resolver == nil {
		resolver = net.DefaultResolver.LookupNetIP
	}
	maxConns := cfg.ReverseSOCKS5MaxConns
	if maxConns <= 0 {
		maxConns = defaultReverseSOCKS5MaxConns
	}
	timeout := cfg.SOCKSHandshakeTimeout
	if timeout <= 0 {
		timeout = defaultSOCKSHandshakeTimeout
	}
	gw := cfg.GatewayPorts
	if gw == option.GatewayPortsUnset {
		if cfg.AllowGatewayPorts {
			gw = option.GatewayPortsYes
		} else {
			gw = option.GatewayPortsNo
		}
	}
	af := cfg.AddressFamily
	if af == option.AddressFamilyUnset {
		af = option.AddressFamilyAny
	}
	return &Forwarder{
		tunDevice:             cfg.TUNDevice,
		gatewayPorts:          gw,
		streamLocalBindUnlink: cfg.StreamLocalBindUnlink || cfg.ReplaceStaleUnix,
		streamLocalBindMask:   cfg.StreamLocalBindMask,
		confineUnixRoot:       cfg.ConfineUnixRoot,
		addressFamily:         af,
		localDialer:           dialer,
		hasCustomLocalDialer:  hasCustom,
		dnsResolver:           cfg.DNSResolver,
		localResolver:         resolver,
		hasCustomResolver:     hasCustomRes,
		reverseSOCKS5MaxConns: maxConns,
		socksTimeout:          timeout,
		diagSink:              cfg.DiagnosticSink,
		valid:                 true,
	}
}

func (f *Forwarder) emitDiag(ctx context.Context, level uint8, scope, msg string) {
	if f == nil || f.diagSink == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	f.emitDiagWithTrace(ctx, extractTraceOpt(ctx), level, scope, msg)
}

func (f *Forwarder) emitStopDiag(traceOpt algebraic.Option[security.TraceID], scope, msg string) {
	if f == nil || f.diagSink == nil {
		return
	}
	stopCtx, cancel := context.WithTimeout(context.Background(), diagStopEmitTimeout)
	defer cancel()
	f.emitDiagWithTrace(stopCtx, traceOpt, ports.DiagnosticLevelMin, scope, msg)
}

func (f *Forwarder) emitDiagWithTrace(ctx context.Context, traceOpt algebraic.Option[security.TraceID], level uint8, scope, msg string) {
	clean := sanitizeDiagMessage(msg)
	if clean == "" {
		return
	}
	rec, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level:   level,
		Scope:   scope,
		TraceID: traceOpt,
		Message: clean,
	})
	if err != nil {
		return
	}
	f.diagSink.Emit(ctx, rec)
}

func extractTraceOpt(ctx context.Context) algebraic.Option[security.TraceID] {
	if tid, ok := trace.TraceIDFromContext(ctx); ok {
		return algebraic.Some(tid)
	}
	return algebraic.None[security.TraceID]()
}

func sanitizeDiagMessage(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), maxDiagMessageBytes))
	for _, r := range raw {
		if b.Len() >= maxDiagMessageBytes {
			break
		}
		if r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' || !utf8.ValidRune(r) {
			b.WriteByte('?')
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxDiagMessageBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func zeroVal[T any]() (z T) { return z }
