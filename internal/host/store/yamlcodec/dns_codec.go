package yamlcodec

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
)

type (
	//xops:dto
	DNSConfigDTO struct {
		Servers          []string            `yaml:"servers,omitempty"`
		Routes           []DNSRouteDTO       `yaml:"routes,omitempty"`
		SearchDomains    []string            `yaml:"search_domains,omitempty"`
		Timeout          *algebraic.Duration `yaml:"timeout,omitempty"`
		FallbackToSystem *bool               `yaml:"fallback_to_system,omitempty"`
		TrustAD          bool                `yaml:"trust_ad,omitempty"`
	}
	//xops:dto
	DNSRouteDTO struct {
		Domains []string `yaml:"domains"`
		Servers []string `yaml:"servers"`
	}
)

func DecodeDNSConfigDTO(dto *DNSConfigDTO) (domdns.Config, error) {
	if dto == nil {
		return domdns.DefaultConfig(), nil
	}
	servers := make([]domdns.ServerSpec, 0, len(dto.Servers))
	for _, raw := range dto.Servers {
		s, err := domdns.ParseServerSpec(raw)
		if err != nil {
			return algebraic.Zero[domdns.Config](), wrapSectionError("dns.servers", err)
		}
		servers = append(servers, s)
	}
	routes := make([]domdns.RouteRule, 0, len(dto.Routes))
	for _, rDTO := range dto.Routes {
		rSrvs := make([]domdns.ServerSpec, 0, len(rDTO.Servers))
		for _, raw := range rDTO.Servers {
			s, err := domdns.ParseServerSpec(raw)
			if err != nil {
				return algebraic.Zero[domdns.Config](), wrapSectionError("dns.routes.servers", err)
			}
			rSrvs = append(rSrvs, s)
		}
		rule, err := domdns.NewRouteRule(domdns.RouteRuleSpec{Domains: rDTO.Domains, Servers: rSrvs})
		if err != nil {
			return algebraic.Zero[domdns.Config](), wrapSectionError("dns.routes", err)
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
		return algebraic.Zero[domdns.Config](), wrapSectionError("dns", err)
	}
	return cfg, nil
}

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
