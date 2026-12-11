package dns

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func SplitServerSpecsCSV(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, invalidServerErr(raw)
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			return nil, invalidServerErr(raw)
		}
		out = append(out, s)
	}
	return out, nil
}

func ParseServerSpecsCSV(raw string) ([]ServerSpec, error) {
	items, err := SplitServerSpecsCSV(raw)
	if err != nil {
		return nil, err
	}
	specs := make([]ServerSpec, 0, len(items))
	for _, item := range items {
		spec, err := ParseServerSpec(item)
		if err != nil {
			return nil, err
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

func ParseServerSpecList(rawItems []string) ([]ServerSpec, error) {
	if len(rawItems) == 0 {
		return nil, domi18n.WrapSentinel(ErrInvalidConfig, invalidServerErr(""))
	}
	specs := make([]ServerSpec, 0, len(rawItems))
	for _, raw := range rawItems {
		parsed, err := ParseServerSpecsCSV(raw)
		if err != nil {
			return nil, domi18n.WrapSentinel(ErrInvalidConfig, err)
		}
		specs = append(specs, parsed...)
	}
	return specs, nil
}

// WithOverrideServerSpecs replaces global servers and clears static Routes so runtime overrides apply uniformly to all domains.
func (c Config) WithOverrideServerSpecs(specs []ServerSpec) (Config, error) {
	if !c.IsValid() {
		return Config{}, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dns_config"))
	}
	validSpecs, err := validateAndDedupServers(specs, true, ErrInvalidConfig, "dns.servers")
	if err != nil {
		return Config{}, err
	}
	return NewConfig(ConfigSpec{
		Servers:          validSpecs,
		Routes:           nil,
		SearchDomains:    c.SearchDomains(),
		Timeout:          algebraic.Some(c.Timeout()),
		FallbackToSystem: c.FallbackToSystem(),
		TrustAD:          c.TrustAD(),
	})
}
