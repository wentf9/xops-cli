package pathalg

import (
	"cmp"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"golang.org/x/text/unicode/norm"
)

//xops:failclosed
type MatchKind uint8

const (
	MatchNone MatchKind = iota
	MatchDirect
	MatchAncestorContainsProtected
)

func (k MatchKind) String() string {
	switch k {
	case MatchDirect:
		return "direct"
	case MatchAncestorContainsProtected:
		return "ancestor_contains_protected"
	default:
		return "none"
	}
}

// ProtectedRule pairs a protected pattern with a zone Class (defaults to canonical rule) so ApprovalFSM detects Protected-A -> Protected-B redirect escalations.
//
//xops:opaque
//xops:failclosed
type ProtectedRule struct {
	canonical string
	class     string
	compiled  compiledProtectedRule
	valid     bool
}

func ParseProtectedRule(pattern string) (ProtectedRule, error) {
	return NewProtectedRule(pattern, "")
}

func NewProtectedRule(pattern, class string) (ProtectedRule, error) {
	if pattern == "" {
		return ProtectedRule{}, domi18n.EF(ErrInvalidProtectedRule, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "pattern"))
	}
	if len(pattern) > MaxRemotePathBytes {
		return ProtectedRule{}, domi18n.EF(
			ErrInvalidProtectedRule,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "pattern"),
			domi18n.Int("size", len(pattern)),
			domi18n.Int("limit", MaxRemotePathBytes),
		)
	}
	if hasForbiddenPathText(pattern) {
		return ProtectedRule{}, domi18n.EF(ErrInvalidProtectedRule, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "pattern"))
	}
	if class != "" && hasForbiddenPathText(class) {
		return ProtectedRule{}, domi18n.EF(ErrInvalidProtectedRule, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "class"))
	}
	compiled, canonical, err := compileProtectedRule(norm.NFC.String(pattern))
	if err != nil {
		return ProtectedRule{}, err
	}
	effectiveClass := canonical
	if class != "" {
		effectiveClass = norm.NFC.String(class)
	}
	compiled.canonical = canonical
	compiled.class = effectiveClass
	return ProtectedRule{
		canonical: canonical,
		class:     effectiveClass,
		compiled:  compiled,
		valid:     true,
	}, nil
}

func (r ProtectedRule) IsValid() bool { return r.valid }

func (r ProtectedRule) Canonical() string { return r.canonical }

func (r ProtectedRule) Class() string { return r.class }

//xops:opaque
//xops:failclosed
type ProtectedRuleMatch struct {
	canonicalRule string
	class         string
	kind          MatchKind
}

func (m ProtectedRuleMatch) IsValid() bool {
	return m.kind != MatchNone && m.canonicalRule != ""
}

func (m ProtectedRuleMatch) CanonicalRule() string { return m.canonicalRule }

func (m ProtectedRuleMatch) Class() string { return m.class }

func (m ProtectedRuleMatch) Kind() MatchKind { return m.kind }

//xops:opaque
//xops:failclosed
type ProtectedMatch struct {
	valid   bool
	matches []ProtectedRuleMatch
}

func (m ProtectedMatch) IsValid() bool { return m.valid }

func (m ProtectedMatch) Matched() bool { return m.valid && len(m.matches) > 0 }

func (m ProtectedMatch) Rules() []ProtectedRuleMatch {
	if !m.valid || len(m.matches) == 0 {
		return nil
	}
	return slices.Clone(m.matches)
}

func (m ProtectedMatch) PrimaryRule() (ProtectedRuleMatch, bool) {
	if !m.Matched() {
		return ProtectedRuleMatch{}, false
	}
	for _, r := range m.matches {
		if r.kind == MatchDirect {
			return r, true
		}
	}
	return m.matches[0], true
}

func (m ProtectedMatch) Zones() []string {
	if !m.Matched() {
		return nil
	}
	zones := make([]string, 0, len(m.matches))
	for _, r := range m.matches {
		if len(zones) == 0 || zones[len(zones)-1] != r.class {
			zones = append(zones, r.class)
		}
	}
	return zones
}

func (m ProtectedMatch) SameZones(other ProtectedMatch) bool {
	if !m.valid || !other.valid {
		return false
	}
	return equalStringSlice(m.Zones(), other.Zones())
}

func (m ProtectedMatch) IntroducesNewZoneOver(before ProtectedMatch) bool {
	if !m.valid || !before.valid {
		return true
	}
	prevZones := before.Zones()
	for _, z := range m.Zones() {
		if !slices.Contains(prevZones, z) {
			return true
		}
	}
	return false
}

//xops:opaque
//xops:failclosed
type ProtectedPathMatcher struct {
	valid bool
	rules []compiledProtectedRule
}

func NewProtectedPathMatcher(patterns []string) (ProtectedPathMatcher, error) {
	rules := make([]ProtectedRule, 0, len(patterns))
	for _, p := range patterns {
		r, err := ParseProtectedRule(p)
		if err != nil {
			return ProtectedPathMatcher{}, err
		}
		rules = append(rules, r)
	}
	return NewClassifiedProtectedPathMatcher(rules)
}

func NewClassifiedProtectedPathMatcher(rules []ProtectedRule) (ProtectedPathMatcher, error) {
	compiled := make([]compiledProtectedRule, 0, len(rules))
	for _, r := range rules {
		if !r.IsValid() {
			return ProtectedPathMatcher{}, domi18n.EF(ErrInvalidProtectedRule, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "protected_rule"))
		}
		compiled = append(compiled, r.compiled)
	}
	slices.SortFunc(compiled, compareCompiledRule)
	compiled = deduplicateCompiledRules(compiled)
	return ProtectedPathMatcher{valid: true, rules: compiled}, nil
}

func (m ProtectedPathMatcher) IsValid() bool { return m.valid }

func (m ProtectedPathMatcher) IsZero() bool { return !m.valid }

func (m ProtectedPathMatcher) RuleCount() int {
	if !m.valid {
		return 0
	}
	return len(m.rules)
}

func (m ProtectedPathMatcher) Match(target string) (ProtectedMatch, error) {
	return m.evaluate(target, false)
}

func (m ProtectedPathMatcher) MatchRemotePath(p RemotePath) (ProtectedMatch, error) {
	if !p.IsValid() {
		return ProtectedMatch{}, domi18n.EF(ErrInvalidRemotePath, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_path"))
	}
	return m.evaluate(p.clean, false)
}

func (m ProtectedPathMatcher) MatchRecursive(dir string) (ProtectedMatch, error) {
	return m.evaluate(dir, true)
}

func (m ProtectedPathMatcher) evaluate(target string, includeAncestors bool) (ProtectedMatch, error) {
	if !m.valid {
		return ProtectedMatch{}, domi18n.EF(ErrInvalidProtectedRule, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "protected_path_matcher"))
	}
	if target == "" || len(target) > MaxLocalPathBytes || hasForbiddenPathText(target) {
		return ProtectedMatch{}, domi18n.EF(ErrInvalidProtectedRule, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "target"), domi18n.BoundStr("value", target))
	}
	cands := extractMatchCandidates(norm.NFC.String(target))
	var hits []ProtectedRuleMatch
	for _, rule := range m.rules {
		best := bestRuleMatchKind(rule, cands, includeAncestors)
		if best != MatchNone {
			hits = append(hits, ProtectedRuleMatch{
				canonicalRule: rule.canonical,
				class:         rule.class,
				kind:          best,
			})
		}
	}
	slices.SortFunc(hits, compareRuleMatch)
	return ProtectedMatch{valid: true, matches: hits}, nil
}

func bestRuleMatchKind(rule compiledProtectedRule, cands []matchCandidate, includeAncestors bool) MatchKind {
	best := MatchNone
	for _, cand := range cands {
		k := rule.matchCandidate(cand, includeAncestors)
		if k == MatchDirect {
			return MatchDirect
		}
		if k == MatchAncestorContainsProtected && best == MatchNone {
			best = k
		}
	}
	return best
}

func compareCompiledRule(a, b compiledProtectedRule) int {
	if c := cmp.Compare(a.class, b.class); c != 0 {
		return c
	}
	return cmp.Compare(a.canonical, b.canonical)
}

func deduplicateCompiledRules(rules []compiledProtectedRule) []compiledProtectedRule {
	if len(rules) <= 1 {
		return rules
	}
	out := rules[:1]
	for _, r := range rules[1:] {
		last := out[len(out)-1]
		if last.class == r.class && last.canonical == r.canonical {
			continue
		}
		out = append(out, r)
	}
	return out
}

func compareRuleMatch(a, b ProtectedRuleMatch) int {
	if c := cmp.Compare(a.class, b.class); c != 0 {
		return c
	}
	if c := cmp.Compare(a.canonicalRule, b.canonicalRule); c != 0 {
		return c
	}
	return cmp.Compare(a.kind, b.kind)
}
