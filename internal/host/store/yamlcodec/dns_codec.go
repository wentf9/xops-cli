package yamlcodec

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// DNSConfigDTO 与 DNSRouteDTO 定义 config.yaml 顶层 dns: 配置节的 YAML vNext 序列化模型。
type (
	//xops:dto
	DNSConfigDTO struct {
		Servers          []string            `yaml:"servers,omitempty"`
		Routes           []DNSRouteDTO       `yaml:"routes,omitempty"`
		SearchDomains    []string            `yaml:"search_domains,omitempty"`
		Timeout          *algebraic.Duration `yaml:"timeout,omitempty"`
		FallbackToSystem *bool               `yaml:"fallback_to_system,omitempty"` // 缺省 nil 等价于默认 true
		TrustAD          bool                `yaml:"trust_ad,omitempty"`
	}
	//xops:dto
	DNSRouteDTO struct {
		Domains []string `yaml:"domains"`
		Servers []string `yaml:"servers"`
	}
)

// DecodeDNSConfigDTO 将可选 YAML DNSConfigDTO 校验并解码为不可变 core/domain/dns.Config；
// dto == nil 时返回安全的 domdns.DefaultConfig()（fallback_to_system=true, timeout=3s, trust_ad=false）。
func DecodeDNSConfigDTO(dto *DNSConfigDTO) (domdns.Config, error) {
	if dto == nil {
		return domdns.DefaultConfig(), nil
	}
	servers := make([]domdns.ServerSpec, 0, len(dto.Servers))
	for _, raw := range dto.Servers {
		s, err := domdns.ParseServerSpec(raw)
		if err != nil {
			return zeroVal[domdns.Config](), wrapYAMLField("dns.servers", err)
		}
		servers = append(servers, s)
	}
	routes := make([]domdns.RouteRule, 0, len(dto.Routes))
	for _, rDTO := range dto.Routes {
		rSrvs := make([]domdns.ServerSpec, 0, len(rDTO.Servers))
		for _, raw := range rDTO.Servers {
			s, err := domdns.ParseServerSpec(raw)
			if err != nil {
				return zeroVal[domdns.Config](), wrapYAMLField("dns.routes.servers", err)
			}
			rSrvs = append(rSrvs, s)
		}
		rule, err := domdns.NewRouteRule(domdns.RouteRuleSpec{Domains: rDTO.Domains, Servers: rSrvs})
		if err != nil {
			return zeroVal[domdns.Config](), wrapYAMLField("dns.routes", err)
		}
		routes = append(routes, rule)
	}
	fallback := true
	if dto.FallbackToSystem != nil {
		fallback = *dto.FallbackToSystem
	}
	timeoutOpt := algebraic.None[algebraic.Duration]()
	if dto.Timeout != nil {
		timeoutOpt = algebraic.Some(*dto.Timeout)
	}
	cfg, err := domdns.NewConfig(domdns.ConfigSpec{
		Servers:          servers,
		Routes:           routes,
		SearchDomains:    dto.SearchDomains,
		Timeout:          timeoutOpt,
		FallbackToSystem: fallback,
		TrustAD:          dto.TrustAD,
	})
	if err != nil {
		return zeroVal[domdns.Config](), wrapYAMLField("dns", err)
	}
	return cfg, nil
}

// EncodeDNSConfigDTO 将不可变 core/domain/dns.Config 无损编码为 YAML DNSConfigDTO。
func EncodeDNSConfigDTO(cfg domdns.Config) (*DNSConfigDTO, error) {
	if !cfg.IsValid() {
		return nil, domdns.ErrInvalidConfig
	}
	if cfg.Equal(domdns.DefaultConfig()) {
		return nil, nil
	}
	dto := &DNSConfigDTO{
		SearchDomains: cfg.SearchDomains(),
		TrustAD:       cfg.TrustAD(),
	}
	for _, s := range cfg.Servers() {
		dto.Servers = append(dto.Servers, s.String())
	}
	for _, r := range cfg.Routes() {
		rSrvs := make([]string, 0, len(r.Servers()))
		for _, s := range r.Servers() {
			rSrvs = append(rSrvs, s.String())
		}
		dto.Routes = append(dto.Routes, DNSRouteDTO{Domains: r.Domains(), Servers: rSrvs})
	}
	if cfg.Timeout().Std() != domdns.DefaultQueryTimeout {
		t := cfg.Timeout()
		dto.Timeout = &t
	}
	if !cfg.FallbackToSystem() {
		fb := false
		dto.FallbackToSystem = &fb
	}
	return dto, nil
}

func wrapYAMLField(section string, err error) error {
	return i18n.Wrap(err, i18n.KeyHostYAMLSectionKey, i18n.Str("section", section))
}
