package optparse

import (
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// ParseAlgoRaw 解析单条 OpenSSH 算法策略（"a,b"、"+a,b"、"-a,*-cbc"、"^a,b"），返回 (AlgoOp 编码, 去重令牌, error)。
func ParseAlgoRaw(raw string, baseErr error) (uint8, []string, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" {
		return AlgoOpUnset, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "algo_policy"), domi18n.BoundStr("value", raw))
	}
	op, body := AlgoOpExact, t
	if idx := strings.IndexByte("+-^", t[0]); idx >= 0 {
		op, body = [3]uint8{AlgoOpAppend, AlgoOpRemove, AlgoOpPrepend}[idx], t[1:]
		if strings.TrimSpace(body) == "" {
			return AlgoOpUnset, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "algo_modifier"), domi18n.BoundStr("value", t[:1]))
		}
	}
	var tokens []string
	for part := range strings.SplitSeq(body, ",") {
		tok := strings.TrimSpace(part)
		if !IsValidAlgoEntry(tok, op == AlgoOpRemove) {
			return AlgoOpUnset, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "algorithm"), domi18n.BoundStr("value", tok))
		}
		tokens = AppendUniqueStrings(tokens, []string{tok})
	}
	return op, tokens, nil
}

// IsValidAlgoEntry 校验单个算法名或删除模式语法（仅 allowWildcard=true 时允许 '*' 与 '?'）。
func IsValidAlgoEntry(tok string, allowWildcard bool) bool {
	if len(tok) == 0 || len(tok) > MaxAlgoNameLen ||
		(!IsASCIIAlphaNum(tok[0]) && (!allowWildcard || (tok[0] != '*' && tok[0] != '?'))) {
		return false
	}
	return strings.IndexFunc(tok[1:], func(r rune) bool {
		if r > 127 {
			return true
		}
		b := byte(r)
		return !IsASCIIAlphaNum(b) && b != '-' && b != '_' && b != '.' && b != '@' && (!allowWildcard || (b != '*' && b != '?'))
	}) < 0
}

// ValidateAlgoSlice 校验并保序去重算法名称切片。
func ValidateAlgoSlice(in []string, allowWildcard bool, baseErr error) ([]string, error) {
	var out []string
	for _, tok := range in {
		if !IsValidAlgoEntry(tok, allowWildcard) {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "algorithm"), domi18n.BoundStr("value", tok))
		}
		out = AppendUniqueStrings(out, []string{tok})
	}
	return out, nil
}

// TransformAlgo 依据算子编码对默认算法集合执行单次纯变换（exact/+/-/^/unset）。
func TransformAlgo(op uint8, tokens, defaults []string) []string {
	switch op {
	case AlgoOpUnset:
		return AppendUniqueStrings(nil, defaults)
	case AlgoOpExact:
		return slices.Clone(tokens)
	case AlgoOpAppend:
		return AppendUniqueStrings(AppendUniqueStrings(nil, defaults), tokens)
	case AlgoOpRemove:
		var out []string
		for _, tok := range defaults {
			if tok != "" && !MatchesAnyWildcard(tok, tokens) && !slices.Contains(out, tok) {
				out = append(out, tok)
			}
		}
		return out
	case AlgoOpPrepend:
		return AppendUniqueStrings(slices.Clone(tokens), defaults)
	default:
		return nil
	}
}

// IsValidEnvPattern 校验 SendEnv 通配模式（仅 ASCII 字母、数字、下划线与 '*'/'?'）。
func IsValidEnvPattern(pat string) bool {
	return len(pat) > 0 && len(pat) <= MaxTokenLen && strings.IndexFunc(pat, func(r rune) bool {
		return r > 127 || (!IsASCIIAlphaNum(byte(r)) && r != '_' && r != '*' && r != '?')
	}) < 0
}

// ParseEnvFilterTokensRaw 按序解析 SendEnv 令牌序列，返回规范排序的 (clearSet, added)。
func ParseEnvFilterTokensRaw(tokens []string, baseErr error) ([]string, []string, error) {
	var clearSet, added []string
	for _, tok := range tokens {
		if HasAnySpaceOrControl(tok) || tok == "" {
			return nil, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "send_env"), domi18n.BoundStr("value", tok))
		}
		if pat, isSub := strings.CutPrefix(tok, "-"); isSub {
			if !IsValidEnvPattern(pat) {
				return nil, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "send_env"), domi18n.BoundStr("value", tok))
			}
			clearSet, added = AppendUniqueStrings(clearSet, []string{pat}), FilterOutMatchedPatterns(added, []string{pat})
			continue
		}
		if !IsValidEnvPattern(tok) {
			return nil, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "send_env"), domi18n.BoundStr("value", tok))
		}
		added = AppendUniqueStrings(added, []string{tok})
	}
	slices.Sort(clearSet)
	return NilIfEmpty(clearSet), NilIfEmpty(added), nil
}

// DecodeEnvFilterLists 校验并归一化 JSON wire 中的 SendEnv clear/added 列表。
func DecodeEnvFilterLists(clearIn, addedIn []string, baseErr error) ([]string, []string, error) {
	var out [2][]string
	for i, src := range [2][]string{clearIn, addedIn} {
		for _, pat := range src {
			if !IsValidEnvPattern(pat) {
				return nil, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "pattern"), domi18n.BoundStr("value", pat))
			}
			out[i] = AppendUniqueStrings(out[i], []string{pat})
		}
	}
	slices.Sort(out[0])
	return NilIfEmpty(out[0]), NilIfEmpty(out[1]), nil
}

// FilterOutMatchedPatterns 移除 patterns 中命中任意 clearSet 通配模式的条目。
func FilterOutMatchedPatterns(patterns, clearSet []string) []string {
	if len(patterns) == 0 || len(clearSet) == 0 {
		return slices.Clone(patterns)
	}
	return NilIfEmpty(slices.DeleteFunc(slices.Clone(patterns), func(p string) bool { return MatchesAnyWildcard(p, clearSet) }))
}

// MatchesAnyWildcard 报告 text 是否匹配 patterns 中任意一条 ASCII 通配符模式。
func MatchesAnyWildcard(text string, patterns []string) bool {
	return slices.ContainsFunc(patterns, func(pat string) bool { return MatchASCIIWildcard(text, pat) })
}

// MatchASCIIWildcard 执行线性回溯安全、无正则编译开销的 ASCII '*'/'?' 通配符匹配。
func MatchASCIIWildcard(text, pattern string) bool {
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

// AppendUniqueStrings 按首次出现顺序将 src 中的非空唯一字符串追加到 dst。
func AppendUniqueStrings(dst, src []string) []string {
	for _, s := range src {
		if s != "" && !slices.Contains(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

// UnionSortedStrings 返回 a 与 b 去重后的字典序升序并集。
func UnionSortedStrings(a, b []string) []string {
	out := AppendUniqueStrings(slices.Clone(a), b)
	slices.Sort(out)
	return out
}

// NilIfEmpty 在切片为空时返回 nil，便于零值与省略序列化归一化。
func NilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}
