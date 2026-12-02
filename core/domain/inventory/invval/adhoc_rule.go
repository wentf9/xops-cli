package invval

import (
	"encoding/json/jsontext"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

const (
	// MaxAdHocRules 表示顶层 adhoc_rules 允许配置的最大规则条目数。
	MaxAdHocRules = invgraph.MaxAdHocRules
	// MaxAdHocRuleCIDRs 表示单条 AdHocRule 允许声明的最大 CIDR 前缀数量。
	MaxAdHocRuleCIDRs = invgraph.MaxAdHocRuleCIDRs
	// MaxAdHocRuleDomains 表示单条 AdHocRule 允许声明的最大域名后缀数量。
	MaxAdHocRuleDomains = invgraph.MaxAdHocRuleDomains
)

// AdHocRuleSpec 是构造不可变顶层只读临时主机匹配规则 AdHocRule 的显式入参规格。
// 严格遵守 ADR-021 R-B3：严禁包含 AllowMCP 字段（MCP 路径物理恒禁用 AdHocRules）。
type AdHocRuleSpec struct {
	Name    string
	CIDRs   []netaddr.IPPrefix
	Domains []string
	Profile ProfileID
}

// AdHocRule 表示仅对 CLI 末跳 OriginAdHoc 生效的纯数学 CIDR / 标签边界域名后缀匹配规则；零值恒无效并失败关闭。
//
// 关键安全不变量（ADR-021 R-B1 / R-B3 / R-M2）：
//   - 不含 AllowMCP 字段，MCP 沙箱物理不可触发；
//   - 不导入 core/domain/dns，域名后缀以纯字符串 RFC 1123 规范化与标签边界校验实现；
//   - CIDR 仅匹配字面 IP（严格 IPv4/IPv6 地址族隔离，绝不 Unmap），域名仅匹配输入主机名（零隐式 DNS 反查）。
//
//xops:opaque
//xops:failclosed
type AdHocRule struct {
	name    string
	cidrs   []netaddr.IPPrefix
	domains []string
	profile ProfileID
	valid   bool
}

// NewAdHocRule 校验规则名（严禁首尾空白与控制字符）、关联 ProfileID 及非空 CIDR/域名后缀列表并构造不可变 AdHocRule。
func NewAdHocRule(spec AdHocRuleSpec) (AdHocRule, error) {
	if err := invgraph.ValidateAssetIdent(spec.Name, false, ErrInvalidID); err != nil {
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

// normalizeAdHocDomainSuffix 以纯字符串 + netaddr RFC 1123 校验归一化域名后缀（严禁导入 core/domain/dns）。
func normalizeAdHocDomainSuffix(raw string) (string, error) {
	if raw == "" || invgraph.HasSpaceOrForbidden(raw) {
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
func (r AdHocRule) IsZero() bool              { return !r.IsValid() }
func (r AdHocRule) Name() string              { return pickIf(r.IsValid(), r.name, "") }
func (r AdHocRule) CIDRs() []netaddr.IPPrefix { return pickIf(r.IsValid(), slices.Clone(r.cidrs), nil) }
func (r AdHocRule) Domains() []string         { return pickIf(r.IsValid(), slices.Clone(r.domains), nil) }
func (r AdHocRule) Profile() ProfileID        { return pickIf(r.IsValid(), r.profile, ProfileID{}) }

// Equal 执行值语义等价判定；任一无效恒返回 false。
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

// MarshalJSONTo 与 UnmarshalJSONFrom 为 AdHocRule 提供 Go 1.27 JSON/v2 严格编解码（拒绝未知字段如 allow_mcp）。
func (r AdHocRule) MarshalJSONTo(e *jsontext.Encoder) error {
	return invgraph.MarshalValidWire(e, r.IsValid(), ErrInvalidAdHocRule, adHocRuleWire{r.name, r.cidrs, r.domains, r.profile})
}
func (r *AdHocRule) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unmarshalJSONStrict(r, d, ErrInvalidAdHocRule, func(w adHocRuleWire) (AdHocRule, error) { return NewAdHocRule(AdHocRuleSpec(w)) })
}

// AdHocRuleSet 表示保留声明顺序的不可变顶层只读 adhoc_rules 规则集；零值恒无效并失败关闭（须经 EmptyAdHocRuleSet 或 NewAdHocRuleSet 构造）。
//
//xops:opaque
//xops:failclosed
type AdHocRuleSet struct {
	rules []AdHocRule
	valid bool
}

// EmptyAdHocRuleSet 返回合法的空临时主机规则集。
func EmptyAdHocRuleSet() AdHocRuleSet { return AdHocRuleSet{valid: true} }

// NewAdHocRuleSet 校验全部规则合法性、上限与规则名唯一性，按原始声明顺序构造不可变 AdHocRuleSet（平局时先声明者胜出）。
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

func (s AdHocRuleSet) IsValid() bool      { return s.valid }
func (s AdHocRuleSet) IsZero() bool       { return !s.IsValid() }
func (s AdHocRuleSet) Len() int           { return pickIf(s.IsValid(), len(s.rules), 0) }
func (s AdHocRuleSet) Rules() []AdHocRule { return pickIf(s.IsValid(), slices.Clone(s.rules), nil) }

// Equal 执行值语义等价判定（顺序敏感，因平局裁决依赖声明顺序）；任一无效恒返回 false。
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

// Match 对规范主机 host 执行 100% 纯内存确定性匹配（ADR-021 §5.3(4)）：
//   - host.IsIP()：在所有规则 CIDR 中选择 ContainsHost(host) 为真且 Bits() 最大者（严格地址族隔离，平局取声明序首条）；
//   - host.IsDNS()：在所有规则域名后缀中选择标签边界匹配且后缀最长者（平局取声明序首条）；
//   - 无效规则集、无效主机或无匹配均失败关闭返回 (AdHocRule{}, false)。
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

// ReferencesProfile 返回引用指定 ProfileID 的全部规则名称列表（保留声明顺序）；无效规则集或无效 ID 返回 nil。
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

// MarshalJSONTo 与 UnmarshalJSONFrom 为 AdHocRuleSet 提供 Go 1.27 JSON/v2 确定性数组编解码（零值与 null 失败关闭）。
func (s AdHocRuleSet) MarshalJSONTo(e *jsontext.Encoder) error {
	return invgraph.MarshalValidWire(e, s.IsValid(), ErrInvalidAdHocRule, pickIf(s.rules != nil, s.rules, []AdHocRule{}))
}
func (s *AdHocRuleSet) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unmarshalJSON(s, d, ErrInvalidAdHocRule, NewAdHocRuleSet)
}
