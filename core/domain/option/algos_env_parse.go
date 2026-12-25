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

type envFilterOp struct {
	pattern string
	negate  bool
}

func isValidEnvPattern(pat string) bool {
	return len(pat) > 0 && len(pat) <= maxTokenLen && strings.IndexFunc(pat, func(r rune) bool {
		return r > 127 || (!isASCIIAlphaNum(byte(r)) && r != '_' && r != '*' && r != '?')
	}) < 0
}

func parseEnvFilterTokensRaw(tokens []string, baseErr error) ([]envFilterOp, error) {
	ops := make([]envFilterOp, 0, len(tokens))
	for _, tok := range tokens {
		if hasAnySpaceOrControl(tok) || tok == "" {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "send_env"), domi18n.BoundStr("value", tok))
		}
		pat, isSub := strings.CutPrefix(tok, "-")
		if !isValidEnvPattern(pat) {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "send_env"), domi18n.BoundStr("value", tok))
		}
		ops = append(ops, envFilterOp{pattern: pat, negate: isSub})
	}
	return normalizeEnvFilterOps(ops), nil
}

func decodeEnvFilterWire(w envFilterWire, baseErr error) ([]envFilterOp, error) {
	if len(w.Rules) > 0 {
		if len(w.Clear) > 0 || len(w.Added) > 0 {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "send_env"))
		}
		return parseEnvFilterTokensRaw(w.Rules, baseErr)
	}
	ops := make([]envFilterOp, 0, len(w.Clear)+len(w.Added))
	for _, pat := range w.Clear {
		if !isValidEnvPattern(pat) {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "pattern"), domi18n.BoundStr("value", pat))
		}
		ops = append(ops, envFilterOp{pattern: pat, negate: true})
	}
	for _, pat := range w.Added {
		if !isValidEnvPattern(pat) {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "pattern"), domi18n.BoundStr("value", pat))
		}
		ops = append(ops, envFilterOp{pattern: pat, negate: false})
	}
	return normalizeEnvFilterOps(ops), nil
}

func allASCIIStars(p string) bool {
	if len(p) == 0 {
		return false
	}
	for i := range len(p) {
		if p[i] != '*' {
			return false
		}
	}
	return true
}

func hasASCIIWildcard(p string) bool {
	return strings.ContainsAny(p, "*?")
}

// Reflexive, transitive, sound subsumption preorder: envPatternSubsumes(super, sub) => ∀s, glob(sub, s) -> glob(super, s).
func envPatternSubsumes(super, sub string) bool {
	return super == sub || allASCIIStars(super) || (!hasASCIIWildcard(sub) && matchASCIIWildcard(sub, super))
}

func normalizeEnvFilterOps(ops []envFilterOp) []envFilterOp {
	if len(ops) == 0 {
		return nil
	}
	kept := make([]envFilterOp, 0, len(ops))
	for i := len(ops) - 1; i >= 0; i-- {
		cur := ops[i]
		if slices.ContainsFunc(kept, func(later envFilterOp) bool { return envPatternSubsumes(later.pattern, cur.pattern) }) {
			continue
		}
		kept = append(kept, cur)
	}
	slices.Reverse(kept)
	if len(kept) == 0 {
		return nil
	}
	return kept
}

func matchesAnyWildcard(text string, patterns []string) bool {
	return slices.ContainsFunc(patterns, func(pat string) bool { return matchASCIIWildcard(text, pat) })
}

func matchASCIIWildcard(text, pattern string) bool {
	ti, pi, starIdx, matchIdx := 0, 0, -1, 0
	for ti < len(text) {
		if pi < len(pattern) && pattern[pi] == '*' {
			starIdx, matchIdx, pi = pi, ti, pi+1
			continue
		}
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
			ti, pi = ti+1, pi+1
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

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}
