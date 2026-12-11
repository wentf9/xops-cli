package textalg

import "strings"

const MaxLocaleTagBytes = 64

func NormalizeLocaleCore(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > MaxLocaleTagBytes {
		return "", false
	}
	if before, mod, hasMod := strings.Cut(s, "@"); hasMod {
		if !IsValidLocaleSuffix(mod) {
			return "", false
		}
		s = before
	}
	if before, cs, hasCS := strings.Cut(s, "."); hasCS {
		if !IsValidLocaleSuffix(cs) {
			return "", false
		}
		s = before
	}
	if s == "" {
		return "", false
	}
	return strings.ReplaceAll(strings.ToLower(s), "-", "_"), true
}

func MatchNormalizedPrimary(norm string) (string, bool) {
	if !HasValidLocaleSubtags(norm) {
		return "", false
	}
	primary, _, _ := strings.Cut(norm, "_")
	return primary, true
}

func HasValidLocaleSubtags(norm string) bool {
	if norm == "" {
		return false
	}
	for sub := range strings.SplitSeq(norm, "_") {
		if !isASCIIAlnumNonEmpty(sub) {
			return false
		}
	}
	return true
}

func IsValidLocaleSuffix(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isASCIIAlnumNonEmpty(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit {
			return false
		}
	}
	return true
}
