package dns

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

type RouteRuleSpec struct {
	Domains []string
	Servers []ServerSpec
}

//xops:opaque
//xops:failclosed
type RouteRule struct {
	domains []string
	servers []ServerSpec
	valid   bool
}

func NewRouteRule(spec RouteRuleSpec) (RouteRule, error) {
	if len(spec.Domains) == 0 || len(spec.Domains) > MaxRouteDomains {
		return RouteRule{}, domi18n.EF(
			ErrInvalidRoute,
			domi18n.KeyCommonCountLimit,
			domi18n.Str("field", "dns.routes.domains"),
			domi18n.Int("count", len(spec.Domains)),
			domi18n.Int("limit", MaxRouteDomains),
		)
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

func (r RouteRule) IsValid() bool { return r.valid && len(r.domains) > 0 && len(r.servers) > 0 }
func (r RouteRule) IsZero() bool  { return !r.IsValid() }
func (r RouteRule) Domains() []string {
	if r.IsValid() {
		return slices.Clone(r.domains)
	}
	return nil
}
func (r RouteRule) Servers() []ServerSpec {
	if r.IsValid() {
		return slices.Clone(r.servers)
	}
	return nil
}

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

type ConfigSpec struct {
	Servers          []ServerSpec
	Routes           []RouteRule
	SearchDomains    []string
	Timeout          algebraic.Option[algebraic.Duration] // 3s when None
	FallbackToSystem bool
	TrustAD          bool
}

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

func DefaultConfig() Config {
	return Config{
		timeout:          DefaultQueryTimeoutDuration(),
		fallbackToSystem: true,
		trustAD:          false,
		valid:            true,
	}
}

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
func (c Config) IsZero() bool { return !c.IsValid() }
func (c Config) Servers() []ServerSpec {
	if c.IsValid() {
		return slices.Clone(c.servers)
	}
	return nil
}
func (c Config) Routes() []RouteRule {
	if c.IsValid() {
		return slices.Clone(c.routes)
	}
	return nil
}
func (c Config) SearchDomains() []string {
	if c.IsValid() {
		return slices.Clone(c.searchDomains)
	}
	return nil
}
func (c Config) Timeout() algebraic.Duration {
	return algebraic.OrZero(c.IsValid(), c.timeout)
}
func (c Config) FallbackToSystem() bool { return c.IsValid() && c.fallbackToSystem }
func (c Config) TrustAD() bool          { return c.IsValid() && c.trustAD }
func (c Config) HasCustomDNS() bool     { return c.IsValid() && (len(c.servers) > 0 || len(c.routes) > 0) }

func (c Config) EffectiveTrustADFor(srv ServerSpec) bool {
	return c.IsValid() && c.trustAD && srv.IsValid() && (srv.IsTLS() || srv.IsLoopbackIP())
}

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

// WithOverrideServers replaces global servers and clears static Routes so runtime overrides apply uniformly to all domains.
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
