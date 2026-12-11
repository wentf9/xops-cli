// Package forward 实现 SSH 本地/远端/动态端口转发、TCP↔Unix 转发、反向 SOCKS5 与 L3 TUN 桥接。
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

type DialLocalFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type LookupIPFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

type Config struct {
	TUNDevice             ports.TUNDevicePort
	GatewayPorts          option.GatewayPortsMode
	AllowGatewayPorts     bool
	StreamLocalBindUnlink bool
	ReplaceStaleUnix      bool
	StreamLocalBindMask   algebraic.Option[option.StreamLocalBindMask]
	ConfineUnixRoot       algebraic.Option[pathalg.LocalDir]
	AddressFamily         option.AddressFamily
	LocalDialer           DialLocalFunc
	DNSResolver           ports.DNSResolverPort
	LocalResolver         LookupIPFunc
	ReverseSOCKS5MaxConns int
	SOCKSHandshakeTimeout time.Duration
	DiagnosticSink        ports.DiagnosticSink
	// Clock 仅作兼容保留；真实套接字 SetDeadline 恒用系统墙钟，防虚拟时钟误超时。
	Clock ports.Clock
}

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
