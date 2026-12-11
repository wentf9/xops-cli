package security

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

func ValidateGlob(pattern string) error {
	_, err := compileGlob(pattern, ErrInvalidGlob)
	return err
}

// OS-agnostic UTF-8 glob (INV-E3): '*' crosses '/', '\', and newlines; '?' matches one rune; '\' is always literal.
func MatchGlob(pattern, target string) (bool, error) {
	if !utf8.ValidString(target) {
		return false, domi18n.EF(ErrInvalidGlob, domi18n.KeyCommonInvalidUTF8)
	}
	tokens, err := compileGlob(pattern, ErrInvalidGlob)
	if err != nil {
		return false, err
	}
	return matchCompiledGlob(tokens, []rune(target)), nil
}

func matchValidatedGlobRunes(pattern string, rs []rune) bool {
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
	if pattern == "" || hasInvalidUTF8OrControl(pattern) {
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
		if isForbiddenFormatOrControl(r) {
			quoted := strconv.QuoteRuneToASCII(r)
			b.WriteString(quoted[1 : len(quoted)-1])
		} else {
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

func isForbiddenFormatOrControl(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

func hasInvalidUTF8OrControl(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, isForbiddenFormatOrControl)
}

func hasVisibleSummary(raw string) bool {
	return utf8.ValidString(raw) && strings.ContainsFunc(raw, func(r rune) bool {
		return !unicode.IsSpace(r) && !isForbiddenFormatOrControl(r)
	})
}

func IsValidNodeID(raw string) bool {
	if len(raw) == 0 || len(raw) > maxOperationIDLen || !utf8.ValidString(raw) {
		return false
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || isForbiddenFormatOrControl(r) {
			return false
		}
	}
	return true
}
