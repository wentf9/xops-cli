package dns

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

// RouteRuleSpec 是构造不可变按域分流规则 RouteRule 的显式入参。
type RouteRuleSpec struct {
	Domains []string
	Servers []ServerSpec
}

// RouteRule 表示按域名标签边界后缀匹配的权威自定义 DNS 分流规则；零值恒无效。
// 一旦查询域名命中某条 RouteRule，底层解析器仅查询该规则内的服务器且严格失败关闭，绝不回落至公网/系统 DNS。
//
//xops:opaque
//xops:failclosed
type RouteRule struct {
	domains []string     // 规范化小写无尾点域名后缀（字典序去重）
	servers []ServerSpec // 保序去重的权威上游服务器列表
	valid   bool
}

// NewRouteRule 校验并构造不可变 RouteRule。
func NewRouteRule(spec RouteRuleSpec) (RouteRule, error) {
	if len(spec.Domains) == 0 || len(spec.Domains) > MaxRouteDomains {
		return RouteRule{}, domi18n.EF(ErrInvalidRoute, domi18n.KeyCommonCountLimit, domi18n.Str("field", "dns.routes.domains"), domi18n.Int("count", len(spec.Domains)), domi18n.Int("limit", MaxRouteDomains))
	}
	domains, err := normalizeDomainList(spec.Domains, ErrInvalidRoute, "dns.routes.domains")
	if err != nil {
		return RouteRule{}, err
	}
	servers, err := validateAndDedupServers(spec.Servers, true, ErrInvalidRoute, "dns.routes.servers")
	if err != nil {
		return RouteRule{}, err
	}
	return RouteRule{domains: domains, servers: servers, valid: true}, nil
}

func (r RouteRule) IsValid() bool         { return r.valid && len(r.domains) > 0 && len(r.servers) > 0 }
func (r RouteRule) IsZero() bool          { return !r.IsValid() }
func (r RouteRule) Domains() []string     { return pickIf(r.IsValid(), slices.Clone(r.domains), nil) }
func (r RouteRule) Servers() []ServerSpec { return pickIf(r.IsValid(), slices.Clone(r.servers), nil) }

// MatchDomain 返回与规范主机名 host 按标签边界匹配的最长域名后缀及长度；未命中或 host 畸形返回 ("", 0)。
func (r RouteRule) MatchDomain(host string) (string, int) {
	if !r.IsValid() {
		return "", 0
	}
	h, ok := normalizeMatchDomain(host)
	if !ok {
		return "", 0
	}
	best := ""
	for _, dom := range r.domains {
		if (h == dom || strings.HasSuffix(h, "."+dom)) && len(dom) > len(best) {
			best = dom
		}
	}
	return best, len(best)
}

// Equal 执行值语义相等判定；任一无效恒返回 false。
func (r RouteRule) Equal(o RouteRule) bool {
	if !r.IsValid() || !o.IsValid() || !slices.Equal(r.domains, o.domains) || len(r.servers) != len(o.servers) {
		return false
	}
	for i := range r.servers {
		if !r.servers[i].Equal(o.servers[i]) {
			return false
		}
	}
	return true
}

// ConfigSpec 是构造不可变统一 DNS 配置 Config 的显式入参。
type ConfigSpec struct {
	Servers          []ServerSpec
	Routes           []RouteRule
	SearchDomains    []string
	Timeout          algebraic.Option[algebraic.Duration] // None 时默认 3s
	FallbackToSystem bool                                 // 是否在全局自定义 DNS 未命中或失败时回退系统 DNS
	TrustAD          bool                                 // 是否信任经 TLS 或环回通道返回的 DNSSEC AD=1 标记
}

// Config 表示 XOps v2 统一 DNS 解析层不可变权威配置；零值恒无效（须经 DefaultConfig 或 NewConfig 构造）。
//
//xops:opaque
//xops:failclosed
type Config struct {
	servers          []ServerSpec
	routes           []RouteRule
	searchDomains    []string
	timeout          algebraic.Duration
	fallbackToSystem bool
	trustAD          bool
	valid            bool
}

// DefaultConfig 返回默认安全配置（无自定义服务器、超时 3s、fallback_to_system=true、trust_ad=false）。
func DefaultConfig() Config {
	return Config{
		timeout:          DefaultQueryTimeoutDuration(),
		fallbackToSystem: true,
		trustAD:          false,
		valid:            true,
	}
}

// NewConfig 校验全部服务器、分流路由、搜索域、超时范围与路由域冲突并构造不可变 Config。
func NewConfig(spec ConfigSpec) (Config, error) {
	servers, err := validateAndDedupServers(spec.Servers, false, ErrInvalidConfig, "dns.servers")
	if err != nil {
		return Config{}, err
	}
	routes, err := validateRoutes(spec.Routes)
	if err != nil {
		return Config{}, err
	}
	searchDomains, err := validateSearchDomains(spec.SearchDomains)
	if err != nil {
		return Config{}, err
	}
	timeout, err := validateQueryTimeout(spec.Timeout)
	if err != nil {
		return Config{}, err
	}
	return Config{
		servers:          servers,
		routes:           routes,
		searchDomains:    searchDomains,
		timeout:          timeout,
		fallbackToSystem: spec.FallbackToSystem,
		trustAD:          spec.TrustAD,
		valid:            true,
	}, nil
}

func validateRoutes(in []RouteRule) ([]RouteRule, error) {
	if len(in) > MaxConfiguredRoutes {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonCountLimit, domi18n.Str("field", "dns.routes"), domi18n.Int("count", len(in)), domi18n.Int("limit", MaxConfiguredRoutes))
	}
	if len(in) == 0 {
		return nil, nil
	}
	seenDomains := make(map[string]bool, len(in)*2)
	out := make([]RouteRule, 0, len(in))
	for i, r := range in {
		if !r.IsValid() {
			return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "dns.routes"), domi18n.Int("index", i))
		}
		for _, dom := range r.domains {
			if seenDomains[dom] {
				return nil, domi18n.EF(ErrInvalidRoute, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "dns_route_domain"), domi18n.BoundStr("value", dom))
			}
			seenDomains[dom] = true
		}
		out = append(out, r)
	}
	return out, nil
}

func validateSearchDomains(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > MaxSearchDomains {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonCountLimit, domi18n.Str("field", "dns.search_domains"), domi18n.Int("count", len(in)), domi18n.Int("limit", MaxSearchDomains))
	}
	return normalizeDomainListPreserveOrder(in, ErrInvalidConfig, "dns.search_domains")
}

func validateQueryTimeout(opt algebraic.Option[algebraic.Duration]) (algebraic.Duration, error) {
	d, ok := opt.Get()
	if !ok {
		return DefaultQueryTimeoutDuration(), nil
	}
	if d.Std() < MinQueryTimeout || d.Std() > MaxQueryTimeout {
		return algebraic.ZeroDuration(), domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dns.timeout"))
	}
	return d, nil
}

func validateAndDedupServers(in []ServerSpec, requireNonEmpty bool, sentinel error, field string) ([]ServerSpec, error) {
	if (requireNonEmpty && len(in) == 0) || len(in) > MaxConfiguredServers {
		return nil, domi18n.EF(sentinel, domi18n.KeyCommonCountLimit, domi18n.Str("field", field), domi18n.Int("count", len(in)), domi18n.Int("limit", MaxConfiguredServers))
	}
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]ServerSpec, 0, len(in))
	for i, s := range in {
		if !s.IsValid() {
			return nil, domi18n.EF(sentinel, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", field), domi18n.Int("index", i))
		}
		key := s.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	return out, nil
}

func normalizeDomainList(raw []string, sentinel error, field string) ([]string, error) {
	list, err := normalizeDomainListPreserveOrder(raw, sentinel, field)
	if err != nil {
		return nil, err
	}
	slices.Sort(list)
	return list, nil
}

func normalizeDomainListPreserveOrder(raw []string, sentinel error, field string) ([]string, error) {
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		dom, err := normalizeDNSZoneName(item, sentinel, field)
		if err != nil {
			return nil, err
		}
		if seen[dom] {
			continue
		}
		seen[dom] = true
		out = append(out, dom)
	}
	return out, nil
}

const (
	maxMatchDomainLen = 253
	maxMatchLabelLen  = 63
)

func normalizeDNSZoneName(raw string, sentinel error, field string) (string, error) {
	if raw == "" || netaddr.HasForbiddenTextChar(raw) {
		return "", domi18n.EF(sentinel, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", field), domi18n.BoundStr("value", raw))
	}
	trimmed := strings.TrimSuffix(raw, ".")
	if trimmed == "" || strings.HasSuffix(trimmed, ".") {
		return "", domi18n.EF(sentinel, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", field), domi18n.BoundStr("value", raw))
	}
	ch, err := netaddr.ParseCanonicalHost(trimmed)
	if err != nil || !ch.IsDNS() {
		return "", domi18n.EF(sentinel, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", field), domi18n.BoundStr("value", raw))
	}
	return ch.String(), nil
}

// normalizeMatchDomain 以纯字符与标签扫描严格校验并规范化用于路由匹配的域名：
// 拒绝空串、非法文本字符（非 UTF-8/空白/控制/Cf/行分隔符）、前导 '.'、中间 '..'、多尾点、
// 空标签、超 63B 标签、超 253B 总长、首尾 '-' 及非法标签字符，并折叠为 ASCII 小写无尾点形式。
func normalizeMatchDomain(host string) (string, bool) {
	if host == "" || netaddr.HasForbiddenTextChar(host) {
		return "", false
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || len(trimmed) > maxMatchDomainLen || trimmed[0] == '.' || trimmed[len(trimmed)-1] == '.' {
		return "", false
	}
	buf := make([]byte, len(trimmed))
	start := 0
	for i := 0; i <= len(trimmed); i++ {
		if i < len(trimmed) && trimmed[i] != '.' {
			continue
		}
		if !writeNormalizedMatchLabel(buf[start:i], trimmed[start:i]) {
			return "", false
		}
		if i < len(trimmed) {
			buf[i] = '.'
		}
		start = i + 1
	}
	return string(buf), true
}

func writeNormalizedMatchLabel(dst []byte, label string) bool {
	if len(label) == 0 || len(label) > maxMatchLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		folded, ok := foldDNSLabelByte(label[i])
		if !ok {
			return false
		}
		dst[i] = folded
	}
	return true
}

func foldDNSLabelByte(c byte) (byte, bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return c + ('a' - 'A'), true
	case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-':
		return c, true
	default:
		return 0, false
	}
}

func (c Config) IsValid() bool {
	return c.valid && c.timeout.Std() >= MinQueryTimeout && c.timeout.Std() <= MaxQueryTimeout
}
func (c Config) IsZero() bool          { return !c.IsValid() }
func (c Config) Servers() []ServerSpec { return pickIf(c.IsValid(), slices.Clone(c.servers), nil) }
func (c Config) Routes() []RouteRule   { return pickIf(c.IsValid(), slices.Clone(c.routes), nil) }
func (c Config) SearchDomains() []string {
	return pickIf(c.IsValid(), slices.Clone(c.searchDomains), nil)
}
func (c Config) Timeout() algebraic.Duration {
	return pickIf(c.IsValid(), c.timeout, algebraic.ZeroDuration())
}
func (c Config) FallbackToSystem() bool { return c.IsValid() && c.fallbackToSystem }
func (c Config) TrustAD() bool          { return c.IsValid() && c.trustAD }
func (c Config) HasCustomDNS() bool     { return c.IsValid() && (len(c.servers) > 0 || len(c.routes) > 0) }

// EffectiveTrustADFor 实施 DNSSEC AD=1 传输安全门控：
// 仅当显式启用 trust_ad 且上游通道为 TLS（DoT/DoH）或本机环回 IP（127.0.0.0/8、::1）时才允许信任 AD 标志，
// 阻断明文非环回 UDP/TCP 路径上的伪造 AD=1 SSHFP MITM 攻击。
func (c Config) EffectiveTrustADFor(srv ServerSpec) bool {
	return c.IsValid() && c.trustAD && srv.IsValid() && (srv.IsTLS() || srv.IsLoopbackIP())
}

// RouteServersFor 对查询主机执行最长标签边界后缀匹配；命中返回对应权威分流服务器列表与匹配域后缀。
func (c Config) RouteServersFor(host string) ([]ServerSpec, string, bool) {
	if !c.IsValid() || len(c.routes) == 0 {
		return nil, "", false
	}
	bestLen := 0
	bestDom := ""
	bestIdx := -1
	for i, r := range c.routes {
		if dom, n := r.MatchDomain(host); n > bestLen {
			bestLen = n
			bestDom = dom
			bestIdx = i
		}
	}
	if bestIdx < 0 {
		return nil, "", false
	}
	return c.routes[bestIdx].Servers(), bestDom, true
}

// WithOverrideServers 以运行期 CLI（--dns-server）或环境变量（XOPS_DNS_SERVERS）服务器列表覆盖全局配置，
// 同时清空配置中的分流 Routes，确保显式覆盖对全部域名一致生效而不被静态路由静默拦截。
func (c Config) WithOverrideServers(rawSpecs []string) (Config, error) {
	base := c
	if !base.IsValid() {
		base = DefaultConfig()
	}
	if len(rawSpecs) == 0 {
		return base, nil
	}
	parsed := make([]ServerSpec, 0, len(rawSpecs))
	for _, raw := range rawSpecs {
		s, err := ParseServerSpec(raw)
		if err != nil {
			return Config{}, err
		}
		parsed = append(parsed, s)
	}
	return base.WithOverrideServerSpecs(parsed)
}

// Equal 执行值语义相等判定；任一无效恒返回 false。
func (c Config) Equal(o Config) bool {
	if !c.IsValid() || !o.IsValid() ||
		c.fallbackToSystem != o.fallbackToSystem ||
		c.trustAD != o.trustAD ||
		c.timeout.Std() != o.timeout.Std() ||
		!slices.Equal(c.searchDomains, o.searchDomains) ||
		len(c.servers) != len(o.servers) ||
		len(c.routes) != len(o.routes) {
		return false
	}
	for i := range c.servers {
		if !c.servers[i].Equal(o.servers[i]) {
			return false
		}
	}
	for i := range c.routes {
		if !c.routes[i].Equal(o.routes[i]) {
			return false
		}
	}
	return true
}
