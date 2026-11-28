package secutil

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	globLiteral uint8 = iota
	globAny
	globStar
	globClass
)

const (
	globErrNone uint8 = iota
	globErrInvalidChars
	globErrUnclosedClass
	globErrInvalidRange
)

type runeRange struct{ lo, hi rune }

type globToken struct {
	kind    uint8
	lit     rune
	negated bool
	ranges  []runeRange
}

func (t globToken) matchesRune(r rune) bool {
	switch t.kind {
	case globAny:
		return true
	case globLiteral:
		return r == t.lit
	case globClass:
		return slices.ContainsFunc(t.ranges, func(rg runeRange) bool { return r >= rg.lo && r <= rg.hi }) != t.negated
	default:
		return false
	}
}

// ValidateGlob 校验操作系统无关的护栏 UTF-8 通配符模式语法，
// 拒绝空串、非法 UTF-8、控制字符、Unicode Cf（含 Bidi 双向控制与零宽字符）以及畸形字符类。
func ValidateGlob(pattern string, baseErr error) error {
	_, err := compileGlob(pattern, baseErr)
	return err
}

// MatchGlob 使用操作系统无关的 O(|P|*|S|) UTF-8 码点引擎执行通配符匹配（INV-E3）：
// '*' 跨 '/'、'\' 与换行匹配任意序列，'?' 匹配单码点，'[...]' 支持取反与范围，'\' 恒为字面字符。
func MatchGlob(pattern, target string, baseErr error) (bool, error) {
	if !utf8.ValidString(target) {
		return false, domi18n.EF(baseErr, domi18n.KeyCommonInvalidUTF8)
	}
	tokens, err := compileGlob(pattern, baseErr)
	if err != nil {
		return false, err
	}
	return matchCompiledGlob(tokens, []rune(target)), nil
}

// MatchValidatedGlobRunes 对已校验 UTF-8 Glob 模式与目标码点切片执行无错误返回匹配（供黑名单匹配器复用）；
// 若模式异常（按构造期不变量理论上不可达），严格按黑名单失败关闭语义返回 true。
func MatchValidatedGlobRunes(pattern string, rs []rune) bool {
	tokens, errKind, _, _ := compileGlobRaw(pattern)
	if errKind != globErrNone {
		return true
	}
	return matchCompiledGlob(tokens, rs)
}

func matchCompiledGlob(tokens []globToken, rs []rune) bool {
	ti, si, starTi, starSi := 0, 0, -1, 0
	for si < len(rs) {
		switch {
		case ti < len(tokens) && tokens[ti].kind == globStar:
			starTi, starSi, ti = ti, si, ti+1
		case ti < len(tokens) && tokens[ti].matchesRune(rs[si]):
			ti, si = ti+1, si+1
		case starTi >= 0:
			starSi++
			si, ti = starSi, starTi+1
		default:
			return false
		}
	}
	for ti < len(tokens) && tokens[ti].kind == globStar {
		ti++
	}
	return ti == len(tokens)
}

func compileGlob(pattern string, baseErr error) ([]globToken, error) {
	tokens, errKind, lo, hi := compileGlobRaw(pattern)
	switch errKind {
	case globErrNone:
		return tokens, nil
	case globErrInvalidChars:
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "pattern"))
	case globErrUnclosedClass:
		return nil, domi18n.EF(baseErr, domi18n.KeyPathalgGlobUnclosed)
	case globErrInvalidRange:
		return nil, domi18n.EF(baseErr, domi18n.KeyPathalgGlobRangeInvalid, domi18n.BoundStr("lo", string(lo)), domi18n.BoundStr("hi", string(hi)))
	default:
		return nil, baseErr
	}
}

func compileGlobRaw(pattern string) ([]globToken, uint8, rune, rune) {
	if pattern == "" || HasInvalidUTF8OrControl(pattern) {
		return nil, globErrInvalidChars, 0, 0
	}
	runes := []rune(pattern)
	tokens := make([]globToken, 0, len(runes))
	for i := 0; i < len(runes); {
		tok, next, errKind, lo, hi := parseNextGlobTokenRaw(runes, i)
		if errKind != globErrNone {
			return nil, errKind, lo, hi
		}
		if tok.kind != globStar || len(tokens) == 0 || tokens[len(tokens)-1].kind != globStar {
			tokens = append(tokens, tok)
		}
		i = next
	}
	return tokens, globErrNone, 0, 0
}

func parseNextGlobTokenRaw(runes []rune, idx int) (globToken, int, uint8, rune, rune) {
	switch runes[idx] {
	case '*':
		return globToken{kind: globStar}, idx + 1, globErrNone, 0, 0
	case '?':
		return globToken{kind: globAny}, idx + 1, globErrNone, 0, 0
	case '[':
		return parseGlobCharClassRaw(runes, idx+1)
	default:
		return globToken{kind: globLiteral, lit: runes[idx]}, idx + 1, globErrNone, 0, 0
	}
}

func parseGlobCharClassRaw(runes []rune, i int) (globToken, int, uint8, rune, rune) {
	if i >= len(runes) {
		return globToken{}, 0, globErrUnclosedClass, 0, 0
	}
	negated := runes[i] == '^' || runes[i] == '!'
	if negated {
		i++
	}
	var ranges []runeRange
	for i < len(runes) {
		if runes[i] == ']' && len(ranges) > 0 {
			return globToken{kind: globClass, negated: negated, ranges: ranges}, i + 1, globErrNone, 0, 0
		}
		rg, next, errKind := parseGlobRuneRangeRaw(runes, i)
		if errKind != globErrNone {
			return globToken{}, 0, errKind, rg.lo, rg.hi
		}
		ranges, i = append(ranges, rg), next
	}
	return globToken{}, 0, globErrUnclosedClass, 0, 0
}

func parseGlobRuneRangeRaw(runes []rune, idx int) (runeRange, int, uint8) {
	lo := runes[idx]
	if idx+2 < len(runes) && runes[idx+1] == '-' && runes[idx+2] != ']' {
		hi := runes[idx+2]
		if hi < lo {
			return runeRange{lo: lo, hi: hi}, 0, globErrInvalidRange
		}
		return runeRange{lo: lo, hi: hi}, idx + 3, globErrNone
	}
	return runeRange{lo: lo, hi: lo}, idx + 1, globErrNone
}

// SanitizePromptText 将 C0/DEL/C1 控制字符、Unicode 行/段分隔符（U+2028/U+2029）、
// Unicode Cf 格式字符（含 Bidi 覆写/隔离与零宽字符）转义为可打印 ASCII 序列，
// 并将非法 UTF-8 原始字节显式转义为 \xHH，抵御审批提示伪造与 Trojan-Source 视觉欺骗。
func SanitizePromptText(raw string) string {
	const hexDigits = "0123456789abcdef"
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[i:])
		if r == utf8.RuneError && size == 1 {
			v := raw[i]
			b.Write([]byte{'\\', 'x', hexDigits[v>>4], hexDigits[v&0x0f]})
			i++
			continue
		}
		if IsForbiddenFormatOrControl(r) {
			quoted := strconv.QuoteRuneToASCII(r)
			b.WriteString(quoted[1 : len(quoted)-1])
		} else {
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// IsForbiddenFormatOrControl 报告码点是否属于被禁止的控制字符、Cf 格式字符或 Unicode 行/段分隔符。
func IsForbiddenFormatOrControl(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

// HasInvalidUTF8OrControl 报告字符串是否包含非法 UTF-8 或被禁止的控制/格式字符。
func HasInvalidUTF8OrControl(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, IsForbiddenFormatOrControl)
}

// HasVisibleSummary 报告审批范围摘要是否为合法 UTF-8 且至少包含一个非空白、非控制可见字符。
func HasVisibleSummary(raw string) bool {
	return utf8.ValidString(raw) && strings.ContainsFunc(raw, func(r rune) bool {
		return !unicode.IsSpace(r) && !IsForbiddenFormatOrControl(r)
	})
}

// IsValidNodeID 统一校验跨 NodeOverrides、OperationBinding 与 ScopeSnapshot 的节点标识符：
// 允许长度 1..128 字节的有效可打印非空白 UTF-8，严格拒绝空白、控制字符与 Unicode Cf 格式/Bidi 字符。
func IsValidNodeID(raw string) bool {
	if len(raw) == 0 || len(raw) > MaxOperationIDLen || !utf8.ValidString(raw) {
		return false
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || IsForbiddenFormatOrControl(r) {
			return false
		}
	}
	return true
}
