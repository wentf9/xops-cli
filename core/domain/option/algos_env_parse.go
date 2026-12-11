package option

import (
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func parseAlgoRaw(raw string, baseErr error) (AlgoOp, []string, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" {
		return AlgoOpUnset, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "algo_policy"), domi18n.BoundStr("value", raw))
	}
	op, body := AlgoOpExact, t
	if idx := strings.IndexByte("+-^", t[0]); idx >= 0 {
		op, body = [3]AlgoOp{AlgoOpAppend, AlgoOpRemove, AlgoOpPrepend}[idx], t[1:]
		if strings.TrimSpace(body) == "" {
			return AlgoOpUnset, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "algo_modifier"), domi18n.BoundStr("value", t[:1]))
		}
	}
	var tokens []string
	for part := range strings.SplitSeq(body, ",") {
		tok := strings.TrimSpace(part)
		if !isValidAlgoEntry(tok, op == AlgoOpRemove) {
			return AlgoOpUnset, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "algorithm"), domi18n.BoundStr("value", tok))
		}
		tokens = appendUniqueStrings(tokens, []string{tok})
	}
	return op, tokens, nil
}

func isValidAlgoEntry(tok string, allowWildcard bool) bool {
	if len(tok) == 0 || len(tok) > maxAlgoNameLen ||
		(!isASCIIAlphaNum(tok[0]) && (!allowWildcard || (tok[0] != '*' && tok[0] != '?'))) {
		return false
	}
	return strings.IndexFunc(tok[1:], func(r rune) bool {
		if r > 127 {
			return true
		}
		b := byte(r)
		return !isASCIIAlphaNum(b) && b != '-' && b != '_' && b != '.' && b != '@' && (!allowWildcard || (b != '*' && b != '?'))
	}) < 0
}

func validateAlgoSlice(in []string, allowWildcard bool, baseErr error) ([]string, error) {
	var out []string
	for _, tok := range in {
		if !isValidAlgoEntry(tok, allowWildcard) {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "algorithm"), domi18n.BoundStr("value", tok))
		}
		out = appendUniqueStrings(out, []string{tok})
	}
	return out, nil
}

func transformAlgo(op AlgoOp, tokens, defaults []string) []string {
	switch op {
	case AlgoOpUnset:
		return appendUniqueStrings(nil, defaults)
	case AlgoOpExact:
		return slices.Clone(tokens)
	case AlgoOpAppend:
		return appendUniqueStrings(appendUniqueStrings(nil, defaults), tokens)
	case AlgoOpRemove:
		var out []string
		for _, tok := range defaults {
			if tok != "" && !matchesAnyWildcard(tok, tokens) && !slices.Contains(out, tok) {
				out = append(out, tok)
			}
		}
		return out
	case AlgoOpPrepend:
		return appendUniqueStrings(slices.Clone(tokens), defaults)
	default:
		return nil
	}
}

func isValidEnvPattern(pat string) bool {
	return len(pat) > 0 && len(pat) <= maxTokenLen && strings.IndexFunc(pat, func(r rune) bool {
		return r > 127 || (!isASCIIAlphaNum(byte(r)) && r != '_' && r != '*' && r != '?')
	}) < 0
}

func parseEnvFilterTokensRaw(tokens []string, baseErr error) ([]string, []string, error) {
	var clearSet, added []string
	for _, tok := range tokens {
		if hasAnySpaceOrControl(tok) || tok == "" {
			return nil, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "send_env"), domi18n.BoundStr("value", tok))
		}
		if pat, isSub := strings.CutPrefix(tok, "-"); isSub {
			if !isValidEnvPattern(pat) {
				return nil, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "send_env"), domi18n.BoundStr("value", tok))
			}
			clearSet, added = appendUniqueStrings(clearSet, []string{pat}), filterOutMatchedPatterns(added, []string{pat})
			continue
		}
		if !isValidEnvPattern(tok) {
			return nil, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "send_env"), domi18n.BoundStr("value", tok))
		}
		added = appendUniqueStrings(added, []string{tok})
	}
	slices.Sort(clearSet)
	return nilIfEmpty(clearSet), nilIfEmpty(added), nil
}

func decodeEnvFilterLists(clearIn, addedIn []string, baseErr error) ([]string, []string, error) {
	var out [2][]string
	for i, src := range [2][]string{clearIn, addedIn} {
		for _, pat := range src {
			if !isValidEnvPattern(pat) {
				return nil, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "pattern"), domi18n.BoundStr("value", pat))
			}
			out[i] = appendUniqueStrings(out[i], []string{pat})
		}
	}
	slices.Sort(out[0])
	return nilIfEmpty(out[0]), nilIfEmpty(out[1]), nil
}

func filterOutMatchedPatterns(patterns, clearSet []string) []string {
	if len(patterns) == 0 || len(clearSet) == 0 {
		return slices.Clone(patterns)
	}
	return nilIfEmpty(slices.DeleteFunc(slices.Clone(patterns), func(p string) bool { return matchesAnyWildcard(p, clearSet) }))
}

func matchesAnyWildcard(text string, patterns []string) bool {
	return slices.ContainsFunc(patterns, func(pat string) bool { return matchASCIIWildcard(text, pat) })
}

func matchASCIIWildcard(text, pattern string) bool {
	ti, pi, starIdx, matchIdx := 0, 0, -1, 0
	for ti < len(text) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
			ti, pi = ti+1, pi+1
			continue
		}
		if pi < len(pattern) && pattern[pi] == '*' {
			starIdx, matchIdx, pi = pi, ti, pi+1
			continue
		}
		if starIdx >= 0 {
			pi, matchIdx = starIdx+1, matchIdx+1
			ti = matchIdx
			continue
		}
		return false
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func appendUniqueStrings(dst, src []string) []string {
	for _, s := range src {
		if s != "" && !slices.Contains(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

func unionSortedStrings(a, b []string) []string {
	out := appendUniqueStrings(slices.Clone(a), b)
	slices.Sort(out)
	return out
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}
