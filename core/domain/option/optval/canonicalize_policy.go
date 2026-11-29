package optval

import (
	"encoding/json/jsontext"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

const (
	// DefaultCanonicalizeMaxDots 为 OpenSSH 默认 CanonicalizeMaxDots（1）。
	DefaultCanonicalizeMaxDots = optparse.DefaultCanonicalizeMaxDots
	// MaxCanonicalizeMaxDots 为兼容旧配置的 CanonicalizeMaxDots 宽松上限（64）。
	MaxCanonicalizeMaxDots = optparse.MaxCanonicalizeMaxDots
)

// CanonicalizeMode 表示 OpenSSH CanonicalizeHostname 封闭枚举（零值 CanonicalizeUnset 具有 No 语义）。
//
//xops:failclosed
type CanonicalizeMode uint8

const (
	CanonicalizeUnset  CanonicalizeMode = CanonicalizeMode(optparse.CanonicalizeUnset)
	CanonicalizeNo     CanonicalizeMode = CanonicalizeMode(optparse.CanonicalizeNo)
	CanonicalizeYes    CanonicalizeMode = CanonicalizeMode(optparse.CanonicalizeYes)
	CanonicalizeAlways CanonicalizeMode = CanonicalizeMode(optparse.CanonicalizeAlways)
)

// ParseCanonicalizeMode 解析 CanonicalizeHostname（no/false/yes/true/always）。
func ParseCanonicalizeMode(raw string) (CanonicalizeMode, error) {
	c, err := optparse.ParseCanonicalizeModeCode(raw, ErrInvalidOption)
	return CanonicalizeMode(c), err
}
func (m CanonicalizeMode) IsSet() bool     { return m >= CanonicalizeNo && m <= CanonicalizeAlways }
func (m CanonicalizeMode) IsEnabled() bool { return m == CanonicalizeYes || m == CanonicalizeAlways }
func (m CanonicalizeMode) String() string  { return optparse.EnumName(uint8(m), "no", "yes", "always") }
func (m CanonicalizeMode) AppendText(b []byte) ([]byte, error) {
	return optparse.AppendValidText(b, m.String(), m.IsSet(), ErrInvalidOption)
}
func (m CanonicalizeMode) MarshalText() ([]byte, error)  { return m.AppendText(nil) }
func (m *CanonicalizeMode) UnmarshalText(t []byte) error { return um(m, t, ParseCanonicalizeMode) }

// CanonicalDomains 表示 OpenSSH CanonicalDomains 的不可变三态 FirstWins 幺半群（Unset / Disabled("none") / Set）。
//
//xops:opaque
//xops:failclosed
type CanonicalDomains struct {
	state   uint8
	domains []string
}

// UnsetCanonicalDomains、DisabledCanonicalDomains、NewCanonicalDomains、ParseCanonicalDomains 与 FoldCanonicalDomains 构造及复合域名后缀列表。
func UnsetCanonicalDomains() CanonicalDomains { return CanonicalDomains{} }
func DisabledCanonicalDomains() CanonicalDomains {
	return CanonicalDomains{state: optparse.PathListDisabled}
}
func NewCanonicalDomains(domains ...string) (CanonicalDomains, error) {
	if len(domains) == 0 {
		return UnsetCanonicalDomains(), nil
	}
	norm, err := validateCanonicalDomainsSlice(domains)
	if err != nil {
		return UnsetCanonicalDomains(), err
	}
	return CanonicalDomains{state: optparse.PathListSet, domains: norm}, nil
}
func ParseCanonicalDomains(tokens []string) (CanonicalDomains, error) {
	st, norm, err := parseCanonicalDomainsTokens(tokens)
	return CanonicalDomains{state: st, domains: norm}, err
}
func FoldCanonicalDomains(ls ...CanonicalDomains) CanonicalDomains {
	return optparse.FoldMonoid(UnsetCanonicalDomains(), CanonicalDomains.Compose, ls)
}
func (d CanonicalDomains) IsUnset() bool    { return d.state == optparse.PathListUnset }
func (d CanonicalDomains) IsZero() bool     { return d.state == optparse.PathListUnset }
func (d CanonicalDomains) IsDisabled() bool { return d.state == optparse.PathListDisabled }
func (d CanonicalDomains) IsSet() bool      { return d.state == optparse.PathListSet && len(d.domains) > 0 }
func (d CanonicalDomains) IsValid() bool {
	switch d.state {
	case optparse.PathListUnset, optparse.PathListDisabled:
		return len(d.domains) == 0
	case optparse.PathListSet:
		return len(d.domains) > 0 && len(d.domains) <= maxCanonicalDomains
	default:
		return false
	}
}
func (d CanonicalDomains) Items() []string { return slices.Clone(d.domains) }
func (d CanonicalDomains) Clone() CanonicalDomains {
	return CanonicalDomains{state: d.state, domains: slices.Clone(d.domains)}
}
func (d CanonicalDomains) Equal(o CanonicalDomains) bool {
	return d.state == o.state && slices.Equal(d.domains, o.domains)
}
func (d CanonicalDomains) Compose(lo CanonicalDomains) CanonicalDomains {
	return pickIf(d.state == optparse.PathListUnset, lo.Clone(), d.Clone())
}
func (d CanonicalDomains) String() string {
	switch d.state {
	case optparse.PathListDisabled:
		return "none"
	case optparse.PathListSet:
		return strings.Join(d.domains, " ")
	default:
		return ""
	}
}

// MarshalJSONTo 与 UnmarshalJSONFrom 实现 CanonicalDomains 的 json/v2 确定性编解码。
func (d CanonicalDomains) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, d.IsUnset(), d.IsValid(), ErrInvalidOption,
		canonicalListWire{State: pickIf(d.IsDisabled(), "disabled", "set"), Items: d.domains})
}
func (d *CanonicalDomains) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unJSON(d, dec, UnsetCanonicalDomains, decCanonicalDomainsWire)
}
func decCanonicalDomainsWire(w canonicalListWire) (CanonicalDomains, error) {
	st, err := optparse.DecodePathStateCode(w.State, len(w.Items), false, false, ErrInvalidOption)
	if err != nil || st != optparse.PathListSet {
		return CanonicalDomains{state: st}, err
	}
	norm, err := validateCanonicalDomainsSlice(w.Items)
	return CanonicalDomains{state: optparse.PathListSet, domains: norm}, err
}

// CNAMEPermittedRule 表示单条经校验的 CanonicalizePermittedCNAMEs 规则（source_pattern_list:target_pattern_list）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type CNAMEPermittedRule struct {
	sources []string
	targets []string
	valid   bool
}

// ParseCNAMEPermittedRule 与 NewCNAMEPermittedRule 构造不可变 CNAME 放行规则。
func ParseCNAMEPermittedRule(raw string) (CNAMEPermittedRule, error) {
	return parseCNAMEPermittedRuleRaw(raw)
}
func NewCNAMEPermittedRule(sources, targets []string) (CNAMEPermittedRule, error) {
	srcs, err := validateCNAMEPatternList(sources)
	if err != nil {
		return CNAMEPermittedRule{}, err
	}
	dsts, err := validateCNAMEPatternList(targets)
	if err != nil {
		return CNAMEPermittedRule{}, err
	}
	return CNAMEPermittedRule{srcs, dsts, true}, nil
}
func (r CNAMEPermittedRule) IsValid() bool {
	return r.valid && len(r.sources) > 0 && len(r.targets) > 0
}
func (r CNAMEPermittedRule) IsZero() bool      { return !r.IsValid() }
func (r CNAMEPermittedRule) Sources() []string { return slices.Clone(r.sources) }
func (r CNAMEPermittedRule) Targets() []string { return slices.Clone(r.targets) }
func (r CNAMEPermittedRule) Clone() CNAMEPermittedRule {
	if !r.IsValid() {
		return CNAMEPermittedRule{}
	}
	return CNAMEPermittedRule{slices.Clone(r.sources), slices.Clone(r.targets), true}
}

// Matches 报告由 sourceHost 指向 targetHost 的 CNAME 是否命中本放行规则。
func (r CNAMEPermittedRule) Matches(sourceHost, targetHost string) bool {
	return r.IsValid() &&
		matchDomainPatternList(sourceHost, r.sources) &&
		matchDomainPatternList(targetHost, r.targets)
}
func (r CNAMEPermittedRule) String() string {
	if !r.IsValid() {
		return ""
	}
	return strings.Join(r.sources, ",") + ":" + strings.Join(r.targets, ",")
}
func (r CNAMEPermittedRule) Equal(o CNAMEPermittedRule) bool {
	return r.IsValid() && o.IsValid() && slices.Equal(r.sources, o.sources) && slices.Equal(r.targets, o.targets)
}
func (r CNAMEPermittedRule) AppendText(b []byte) ([]byte, error) { return appVal(b, r) }
func (r CNAMEPermittedRule) MarshalText() ([]byte, error)        { return r.AppendText(nil) }
func (r *CNAMEPermittedRule) UnmarshalText(t []byte) error       { return um(r, t, ParseCNAMEPermittedRule) }

// CanonicalizePermittedCNAMEs 表示 OpenSSH CanonicalizePermittedCNAMEs 的不可变三态 FirstWins 幺半群（Unset / Disabled("none") / Set）。
//
//xops:opaque
//xops:failclosed
type CanonicalizePermittedCNAMEs struct {
	state uint8
	rules []CNAMEPermittedRule
}

// UnsetCanonicalizePermittedCNAMEs..FoldCanonicalizePermittedCNAMEs 构造及复合 CNAME 放行规则集。
func UnsetCanonicalizePermittedCNAMEs() CanonicalizePermittedCNAMEs {
	return CanonicalizePermittedCNAMEs{}
}
func DisabledCanonicalizePermittedCNAMEs() CanonicalizePermittedCNAMEs {
	return CanonicalizePermittedCNAMEs{state: optparse.PathListDisabled}
}
func NewCanonicalizePermittedCNAMEs(rules ...CNAMEPermittedRule) (CanonicalizePermittedCNAMEs, error) {
	if len(rules) == 0 {
		return UnsetCanonicalizePermittedCNAMEs(), nil
	}
	dedup, err := optparse.BuildDedupSlice(rules, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "canonicalize_permitted_cnames")))
	if err != nil {
		return UnsetCanonicalizePermittedCNAMEs(), err
	}
	if len(dedup) > maxCanonicalCNAMEs {
		return UnsetCanonicalizePermittedCNAMEs(), domi18n.EF(ErrInvalidOption, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "canonicalize_permitted_cnames"), domi18n.Int("count", len(dedup)), domi18n.Int("limit", maxCanonicalCNAMEs))
	}
	cloned := make([]CNAMEPermittedRule, len(dedup))
	for i, r := range dedup {
		cloned[i] = r.Clone()
	}
	return CanonicalizePermittedCNAMEs{state: optparse.PathListSet, rules: cloned}, nil
}
func ParseCanonicalizePermittedCNAMEs(tokens []string) (CanonicalizePermittedCNAMEs, error) {
	if len(tokens) == 0 {
		return UnsetCanonicalizePermittedCNAMEs(), domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "canonicalize_permitted_cnames"))
	}
	if len(tokens) == 1 && optparse.IsNoneKeyword(tokens[0]) {
		return DisabledCanonicalizePermittedCNAMEs(), nil
	}
	rules, err := parseCNAMERuleStrings(tokens)
	if err != nil {
		return UnsetCanonicalizePermittedCNAMEs(), err
	}
	return CanonicalizePermittedCNAMEs{state: optparse.PathListSet, rules: rules}, nil
}
func FoldCanonicalizePermittedCNAMEs(ls ...CanonicalizePermittedCNAMEs) CanonicalizePermittedCNAMEs {
	return optparse.FoldMonoid(UnsetCanonicalizePermittedCNAMEs(), CanonicalizePermittedCNAMEs.Compose, ls)
}
func (c CanonicalizePermittedCNAMEs) IsUnset() bool    { return c.state == optparse.PathListUnset }
func (c CanonicalizePermittedCNAMEs) IsZero() bool     { return c.state == optparse.PathListUnset }
func (c CanonicalizePermittedCNAMEs) IsDisabled() bool { return c.state == optparse.PathListDisabled }
func (c CanonicalizePermittedCNAMEs) IsSet() bool {
	return c.state == optparse.PathListSet && len(c.rules) > 0
}
func (c CanonicalizePermittedCNAMEs) IsValid() bool {
	switch c.state {
	case optparse.PathListUnset, optparse.PathListDisabled:
		return len(c.rules) == 0
	case optparse.PathListSet:
		return len(c.rules) > 0 && len(c.rules) <= maxCanonicalCNAMEs &&
			!slices.ContainsFunc(c.rules, func(r CNAMEPermittedRule) bool { return !r.IsValid() })
	default:
		return false
	}
}
func (c CanonicalizePermittedCNAMEs) Rules() []CNAMEPermittedRule {
	if len(c.rules) == 0 {
		return nil
	}
	out := make([]CNAMEPermittedRule, len(c.rules))
	for i, r := range c.rules {
		out[i] = r.Clone()
	}
	return out
}
func (c CanonicalizePermittedCNAMEs) RawItems() []string { return optparse.FormatDedupSlice(c.rules) }
func (c CanonicalizePermittedCNAMEs) Permits(sourceHost, targetHost string) bool {
	if !c.IsSet() {
		return false
	}
	return slices.ContainsFunc(c.rules, func(r CNAMEPermittedRule) bool { return r.Matches(sourceHost, targetHost) })
}
func (c CanonicalizePermittedCNAMEs) Clone() CanonicalizePermittedCNAMEs {
	return CanonicalizePermittedCNAMEs{state: c.state, rules: c.Rules()}
}
func (c CanonicalizePermittedCNAMEs) Equal(o CanonicalizePermittedCNAMEs) bool {
	return c.state == o.state && slices.EqualFunc(c.rules, o.rules, CNAMEPermittedRule.Equal)
}
func (c CanonicalizePermittedCNAMEs) Compose(lo CanonicalizePermittedCNAMEs) CanonicalizePermittedCNAMEs {
	return pickIf(c.state == optparse.PathListUnset, lo.Clone(), c.Clone())
}
func (c CanonicalizePermittedCNAMEs) String() string {
	switch c.state {
	case optparse.PathListDisabled:
		return "none"
	case optparse.PathListSet:
		return strings.Join(c.RawItems(), " ")
	default:
		return ""
	}
}

// MarshalJSONTo 与 UnmarshalJSONFrom 实现 CanonicalizePermittedCNAMEs 的 json/v2 确定性编解码。
func (c CanonicalizePermittedCNAMEs) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, c.IsUnset(), c.IsValid(), ErrInvalidOption,
		canonicalListWire{State: pickIf(c.IsDisabled(), "disabled", "set"), Items: c.RawItems()})
}
func (c *CanonicalizePermittedCNAMEs) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unJSON(c, dec, UnsetCanonicalizePermittedCNAMEs, decPermittedCNAMEsWire)
}
func decPermittedCNAMEsWire(w canonicalListWire) (CanonicalizePermittedCNAMEs, error) {
	st, err := optparse.DecodePathStateCode(w.State, len(w.Items), false, false, ErrInvalidOption)
	if err != nil || st != optparse.PathListSet {
		return CanonicalizePermittedCNAMEs{state: st}, err
	}
	rules, err := parseCNAMERuleStrings(w.Items)
	if err != nil {
		return UnsetCanonicalizePermittedCNAMEs(), err
	}
	return CanonicalizePermittedCNAMEs{state: optparse.PathListSet, rules: rules}, nil
}
