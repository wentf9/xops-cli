package inventory

import (
	"encoding/json/jsontext"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

const (
	MaxAdHocRules       = 256
	MaxAdHocRuleCIDRs   = 64
	MaxAdHocRuleDomains = 64
)

type AdHocRuleSpec struct {
	Name    string
	CIDRs   []netaddr.IPPrefix
	Domains []string
	Profile ProfileID
}

//xops:opaque
//xops:failclosed
type AdHocRule struct {
	name    string
	cidrs   []netaddr.IPPrefix
	domains []string
	profile ProfileID
	valid   bool
}

func NewAdHocRule(spec AdHocRuleSpec) (AdHocRule, error) {
	if err := validateAssetIdent(spec.Name, false, ErrInvalidID); err != nil {
		return AdHocRule{}, domi18n.EF(ErrInvalidAdHocRule, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "name"), domi18n.BoundStr("value", spec.Name))
	}
	if !spec.Profile.IsValid() {
		return AdHocRule{}, domi18n.EF(ErrInvalidAdHocRule, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "profile"))
	}
	if len(spec.CIDRs) == 0 && len(spec.Domains) == 0 {
		return AdHocRule{}, domi18n.EF(ErrInvalidAdHocRule, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "cidrs, domains"))
	}
	cidrs, err := canonicalizeRuleCIDRs(spec.CIDRs)
	if err != nil {
		return AdHocRule{}, err
	}
	domains, err := canonicalizeRuleDomains(spec.Domains)
	if err != nil {
		return AdHocRule{}, err
	}
	return AdHocRule{name: spec.Name, cidrs: cidrs, domains: domains, profile: spec.Profile, valid: true}, nil
}

func canonicalizeRuleCIDRs(raw []netaddr.IPPrefix) ([]netaddr.IPPrefix, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > MaxAdHocRuleCIDRs {
		return nil, domi18n.EF(ErrInvalidAdHocRule, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "cidrs"), domi18n.Int("count", len(raw)), domi18n.Int("limit", MaxAdHocRuleCIDRs))
	}
	out := slices.Clone(raw)
	for i, p := range out {
		if !p.IsValid() {
			return nil, domi18n.EF(ErrInvalidAdHocRule, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "cidrs"), domi18n.Int("index", i))
		}
	}
	slices.SortFunc(out, netaddr.IPPrefix.Compare)
	return slices.CompactFunc(out, netaddr.IPPrefix.Equal), nil
}

func canonicalizeRuleDomains(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > MaxAdHocRuleDomains {
		return nil, domi18n.EF(ErrInvalidAdHocRule, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "domains"), domi18n.Int("count", len(raw)), domi18n.Int("limit", MaxAdHocRuleDomains))
	}
	out := make([]string, len(raw))
	for i, item := range raw {
		norm, err := normalizeAdHocDomainSuffix(item)
		if err != nil {
			return nil, err
		}
		out[i] = norm
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func normalizeAdHocDomainSuffix(raw string) (string, error) {
	if raw == "" || hasSpaceOrForbidden(raw) {
		return "", domi18n.EF(ErrInvalidAdHocRule, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "domain"), domi18n.BoundStr("value", raw))
	}
	trimmed := strings.TrimSuffix(raw, ".")
	if trimmed == "" || strings.HasSuffix(trimmed, ".") {
		return "", domi18n.EF(ErrInvalidAdHocRule, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "domain"), domi18n.BoundStr("value", raw))
	}
	ch, err := netaddr.ParseCanonicalHost(trimmed)
	if err != nil || !ch.IsDNS() {
		return "", domi18n.EF(ErrInvalidAdHocRule, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "domain"), domi18n.BoundStr("value", raw))
	}
	return ch.String(), nil
}

func (r AdHocRule) IsValid() bool {
	return r.valid && r.name != "" && r.profile.IsValid() && (len(r.cidrs) > 0 || len(r.domains) > 0)
}
func (r AdHocRule) IsZero() bool { return !r.IsValid() }
func (r AdHocRule) Name() string { return algebraic.OrZero(r.IsValid(), r.name) }
func (r AdHocRule) CIDRs() []netaddr.IPPrefix {
	if r.IsValid() {
		return slices.Clone(r.cidrs)
	}
	return nil
}
func (r AdHocRule) Domains() []string {
	if r.IsValid() {
		return slices.Clone(r.domains)
	}
	return nil
}
func (r AdHocRule) Profile() ProfileID {
	if r.IsValid() {
		return r.profile
	}
	return ProfileID{}
}

func (r AdHocRule) Equal(o AdHocRule) bool {
	return r.IsValid() && o.IsValid() && r.name == o.name && r.profile.Equal(o.profile) &&
		slices.EqualFunc(r.cidrs, o.cidrs, netaddr.IPPrefix.Equal) && slices.Equal(r.domains, o.domains)
}

func (r AdHocRule) bestCIDRBits(host netaddr.CanonicalHost) int {
	best := -1
	for _, p := range r.cidrs {
		if p.ContainsHost(host) {
			best = max(best, p.Bits())
		}
	}
	return best
}

func (r AdHocRule) bestDomainLen(hostName string) int {
	best := 0
	for _, dom := range r.domains {
		if (hostName == dom || strings.HasSuffix(hostName, "."+dom)) && len(dom) > best {
			best = len(dom)
		}
	}
	return best
}

type adHocRuleWire struct {
	Name    string             `json:"name"`
	CIDRs   []netaddr.IPPrefix `json:"cidrs,omitzero"`
	Domains []string           `json:"domains,omitzero"`
	Profile ProfileID          `json:"profile"`
}

func (r AdHocRule) MarshalJSONTo(e *jsontext.Encoder) error {
	return marshalValidWire(e, r.IsValid(), ErrInvalidAdHocRule, adHocRuleWire{r.name, r.cidrs, r.domains, r.profile})
}
func (r *AdHocRule) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unmarshalJSONStrict(r, d, ErrInvalidAdHocRule, func(w adHocRuleWire) (AdHocRule, error) { return NewAdHocRule(AdHocRuleSpec(w)) })
}

//xops:opaque
//xops:failclosed
type AdHocRuleSet struct {
	rules []AdHocRule
	valid bool
}

func EmptyAdHocRuleSet() AdHocRuleSet { return AdHocRuleSet{valid: true} }

func NewAdHocRuleSet(rules []AdHocRule) (AdHocRuleSet, error) {
	if len(rules) > MaxAdHocRules {
		return AdHocRuleSet{}, domi18n.EF(ErrInvalidAdHocRule, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "adhoc_rules"), domi18n.Int("count", len(rules)), domi18n.Int("limit", MaxAdHocRules))
	}
	if len(rules) == 0 {
		return EmptyAdHocRuleSet(), nil
	}
	out := make([]AdHocRule, len(rules))
	seen := make(map[string]bool, len(rules))
	for i, r := range rules {
		if !r.IsValid() {
			return AdHocRuleSet{}, domi18n.EF(ErrInvalidAdHocRule, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "adhoc_rules"), domi18n.Int("index", i))
		}
		if seen[r.name] {
			return AdHocRuleSet{}, domi18n.EF(ErrInvalidAdHocRule, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "adhoc_rule"), domi18n.BoundStr("value", r.name))
		}
		seen[r.name], out[i] = true, r
	}
	return AdHocRuleSet{rules: out, valid: true}, nil
}

func (s AdHocRuleSet) IsValid() bool { return s.valid }
func (s AdHocRuleSet) IsZero() bool  { return !s.IsValid() }
func (s AdHocRuleSet) Len() int      { return algebraic.OrZero(s.IsValid(), len(s.rules)) }
func (s AdHocRuleSet) Rules() []AdHocRule {
	if s.IsValid() {
		return slices.Clone(s.rules)
	}
	return nil
}

// Equal is order-sensitive because Match tie-breaking depends on declaration order; invalid returns false.
func (s AdHocRuleSet) Equal(o AdHocRuleSet) bool {
	return s.IsValid() && o.IsValid() && slices.EqualFunc(s.rules, o.rules, AdHocRule.Equal)
}

func (s AdHocRuleSet) matchBest(score func(AdHocRule) int, floor int) (AdHocRule, bool) {
	best, bestIdx := floor, -1
	for i, r := range s.rules {
		if sc := score(r); sc > best {
			best, bestIdx = sc, i
		}
	}
	if bestIdx < 0 {
		return AdHocRule{}, false
	}
	return s.rules[bestIdx], true
}

// Match picks highest CIDR Bits() for IPs (strict address-family isolation) or longest label-boundary suffix for DNS; first-declared breaks ties.
func (s AdHocRuleSet) Match(host netaddr.CanonicalHost) (AdHocRule, bool) {
	if !s.IsValid() || !host.IsValid() || len(s.rules) == 0 {
		return AdHocRule{}, false
	}
	if host.IsIP() {
		return s.matchBest(func(r AdHocRule) int { return r.bestCIDRBits(host) }, -1)
	}
	if host.IsDNS() {
		name := host.String()
		return s.matchBest(func(r AdHocRule) int { return r.bestDomainLen(name) }, 0)
	}
	return AdHocRule{}, false
}

func (s AdHocRuleSet) ReferencesProfile(id ProfileID) []string {
	if !s.IsValid() || !id.IsValid() {
		return nil
	}
	var out []string
	for _, r := range s.rules {
		if r.profile.Equal(id) {
			out = append(out, r.name)
		}
	}
	return out
}

func (s AdHocRuleSet) MarshalJSONTo(e *jsontext.Encoder) error {
	rules := s.rules
	if rules == nil {
		rules = []AdHocRule{}
	}
	return marshalValidWire(e, s.IsValid(), ErrInvalidAdHocRule, rules)
}
func (s *AdHocRuleSet) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unmarshalJSON(s, d, ErrInvalidAdHocRule, NewAdHocRuleSet)
}
