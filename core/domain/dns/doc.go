// Package dns 定义 XOps v2 统一抽象 DNS 与目标解析溯源层（本地托管 → 临时规则 AdHocRule → 自定义 DNS → 系统 DNS）
// 的纯数学领域值对象：服务器协议规格（UDP/TCP/DoT/DoH）、按域分流路由、DNS 配置、解析来源层级与溯源轨迹。
//
// 本包恪守 core/domain/** 纯数学边界（零 I/O、零 net/net/url 依赖、零并发原语），全部值对象字段私有且零值恒失败关闭。
package dns

import (
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// DNS 配置与解析溯源领域哨兵错误。
var (
	// ErrInvalidServer 表示 DNS 服务器地址、协议、端口、SNI 或 DoH 路径规格无效。
	ErrInvalidServer = domi18n.Sentinel(domi18n.KeyDNSInvalidServer)
	// ErrInvalidRoute 表示按域名后缀分流的自定义 DNS 路由规则无效。
	ErrInvalidRoute = domi18n.Sentinel(domi18n.KeyDNSInvalidRoute)
	// ErrInvalidConfig 表示 DNS 配置（服务器、路由、搜索域、超时或标志组合）无效。
	ErrInvalidConfig = domi18n.Sentinel(domi18n.KeyDNSInvalidConfig)
	// ErrInvalidTrace 表示解析溯源轨迹或步骤无效。
	ErrInvalidTrace = domi18n.Sentinel(domi18n.KeyDNSInvalidTrace)
	// ErrNilReceiver 表示文本反序列化接收者为 nil。
	ErrNilReceiver = domi18n.Sentinel(domi18n.KeyDNSNilReceiver)
)

const (
	// DefaultPortUDPOrTCP 是标准 UDP/TCP DNS 默认端口。
	DefaultPortUDPOrTCP uint16 = 53
	// DefaultPortDoT 是 RFC 7858 DNS-over-TLS（tls://）默认端口。
	DefaultPortDoT uint16 = 853
	// DefaultPortDoH 是 RFC 8484 DNS-over-HTTPS（https://）默认端口。
	DefaultPortDoH uint16 = 443
	// DefaultDoHPath 是 RFC 8484 DoH 默认查询路径。
	DefaultDoHPath = "/dns-query"

	// DefaultQueryTimeout 是单次 DNS 尝试默认超时（3 秒）。
	DefaultQueryTimeout = 3 * time.Second
	// MaxQueryTimeout 是单次 DNS 尝试允许的最大超时（30 秒）。
	MaxQueryTimeout = 30 * time.Second
	// MinQueryTimeout 是单次 DNS 尝试允许的最小超时（100 毫秒）。
	MinQueryTimeout = 100 * time.Millisecond

	// MaxConfiguredServers 是单个服务器列表允许的最大自定义 DNS 服务器数。
	MaxConfiguredServers = 16
	// MaxConfiguredRoutes 是允许配置的最大按域分流路由规则数。
	MaxConfiguredRoutes = 128
	// MaxRouteDomains 是单条分流规则允许的最大域名后缀数。
	MaxRouteDomains = 64
	// MaxSearchDomains 是允许配置的最大自定义搜索域数。
	MaxSearchDomains = 16
	// MaxTraceSteps 是单次解析溯源轨迹允许记录的最大步数。
	MaxTraceSteps = 64
)

// DefaultQueryTimeoutDuration 返回默认单次 DNS 超时的强类型 algebraic.Duration。
func DefaultQueryTimeoutDuration() algebraic.Duration {
	return algebraic.FromStdDuration(DefaultQueryTimeout)
}

func pickIf[T any](cond bool, a, b T) T {
	if cond {
		return a
	}
	return b
}

func zeroVal[T any]() (z T) { return z }
