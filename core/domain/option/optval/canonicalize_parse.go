package optval

import (
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

const (
	maxDNSNameLen           = 253
	maxDNSLabelLen          = 63
	maxCanonicalDomains     = 32
	maxCanonicalCNAMEs      = 32
	maxCNAMEPatternsPerSide = 32
)

type canonicalListWire struct {
	State string   `json:"state"`
	Items []string `json:"items,omitzero"`
}

func validateCanonicalDomainSuffix(raw string) (string, error) {
	if raw == "" || optparse.HasAnySpaceOrControl(raw) || optparse.IsNoneKeyword(raw) {
		return "", domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "canonical_domains"), domi18n.BoundStr("value", raw))
	}
	trimmed := strings.TrimSuffix(raw, ".")
	if trimmed == "" || strings.HasSuffix(trimmed, ".") {
		return "", domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "canonical_domains"), domi18n.BoundStr("value", raw))
	}
	ch, err := netaddr.ParseCanonicalHost(trimmed)
	if err != nil || !ch.IsDNS() {
		return "", domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "canonical_domains"), domi18n.BoundStr("value", raw))
	}
	return ch.String(), nil
}

func validateCanonicalDomainsSlice(domains []string) ([]string, error) {
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		norm, err := validateCanonicalDomainSuffix(raw)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, norm) {
			if len(out) >= maxCanonicalDomains {
				return nil, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "canonical_domains"), domi18n.Int("count", len(out)+1), domi18n.Int("limit", maxCanonicalDomains))
			}
			out = append(out, norm)
		}
	}
	return optparse.NilIfEmpty(out), nil
}

func parseCanonicalDomainsTokens(tokens []string) (uint8, []string, error) {
	if len(tokens) == 0 {
		return optparse.PathListUnset, nil, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "canonical_domains"))
	}
	if len(tokens) == 1 && optparse.IsNoneKeyword(tokens[0]) {
		return optparse.PathListDisabled, nil, nil
	}
	out, err := validateCanonicalDomainsSlice(tokens)
	if err != nil {
		return optparse.PathListUnset, nil, err
	}
	return optparse.PathListSet, out, nil
}

func parseCNAMEPermittedRuleRaw(raw string) (CNAMEPermittedRule, error) {
	if raw == "" || len(raw) > optparse.MaxTokenLen || optparse.HasAnySpaceOrControl(raw) || optparse.IsNoneKeyword(raw) {
		return CNAMEPermittedRule{}, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "canonicalize_permitted_cnames"), domi18n.BoundStr("value", raw))
	}
	lhs, rhs, hasColon := strings.Cut(raw, ":")
	if !hasColon || lhs == "" || rhs == "" || strings.ContainsRune(rhs, ':') {
		return CNAMEPermittedRule{}, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "canonicalize_permitted_cnames"), domi18n.BoundStr("value", raw))
	}
	return NewCNAMEPermittedRule(strings.Split(lhs, ","), strings.Split(rhs, ","))
}

func validateCNAMEPatternList(raws []string) ([]string, error) {
	if len(raws) == 0 {
		return nil, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "canonicalize_permitted_cnames"))
	}
	out := make([]string, 0, len(raws))
	hasPositive := false
	for _, raw := range raws {
		norm, err := normalizeCNAMEPattern(raw)
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(norm, "!") {
			hasPositive = true
		}
		if !slices.Contains(out, norm) {
			if len(out) >= maxCNAMEPatternsPerSide {
				return nil, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "cname_pattern"), domi18n.Int("count", len(out)+1), domi18n.Int("limit", maxCNAMEPatternsPerSide))
			}
			out = append(out, norm)
		}
	}
	if !hasPositive {
		return nil, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "canonicalize_permitted_cnames"))
	}
	return out, nil
}

func normalizeCNAMEPattern(raw string) (string, error) {
	if raw == "" || optparse.HasAnySpaceOrControl(raw) {
		return "", domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "canonicalize_permitted_cnames"), domi18n.BoundStr("value", raw))
	}
	body, neg := strings.CutPrefix(raw, "!")
	body = strings.TrimSuffix(body, ".")
	if body == "" || len(body) > maxDNSNameLen || strings.HasPrefix(body, "!") ||
		body[0] == '.' || body[len(body)-1] == '.' || strings.Contains(body, "..") {
		return "", domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "canonicalize_permitted_cnames"), domi18n.BoundStr("value", raw))
	}
	for lbl := range strings.SplitSeq(body, ".") {
		if !isValidCNAMEPatternLabel(lbl) {
			return "", domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "canonicalize_permitted_cnames"), domi18n.BoundStr("value", raw))
		}
	}
	norm := strings.ToLower(body)
	if neg {
		return "!" + norm, nil
	}
	return norm, nil
}

func isValidCNAMEPatternLabel(lbl string) bool {
	if len(lbl) == 0 || len(lbl) > maxDNSLabelLen || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
		return false
	}
	for i := range len(lbl) {
		c := lbl[i]
		if !optparse.IsASCIIAlphaNum(c) && c != '-' && c != '*' && c != '?' {
			return false
		}
	}
	return true
}

func parseCNAMERuleStrings(raws []string) ([]CNAMEPermittedRule, error) {
	out := make([]CNAMEPermittedRule, 0, len(raws))
	seen := make(map[string]bool, len(raws))
	for _, raw := range raws {
		r, err := parseCNAMEPermittedRuleRaw(raw)
		if err != nil {
			return nil, err
		}
		key := r.String()
		if !seen[key] {
			if len(out) >= maxCanonicalCNAMEs {
				return nil, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "canonicalize_permitted_cnames"), domi18n.Int("count", len(out)+1), domi18n.Int("limit", maxCanonicalCNAMEs))
			}
			seen[key] = true
			out = append(out, r)
		}
	}
	return out, nil
}

func matchDomainPatternList(host string, patterns []string) bool {
	if host == "" || len(patterns) == 0 {
		return false
	}
	norm := strings.ToLower(strings.TrimSuffix(host, "."))
	matched := false
	for _, pat := range patterns {
		if body, neg := strings.CutPrefix(pat, "!"); neg {
			if optparse.MatchASCIIWildcard(norm, body) {
				return false
			}
			continue
		}
		if optparse.MatchASCIIWildcard(norm, pat) {
			matched = true
		}
	}
	return matched
}
