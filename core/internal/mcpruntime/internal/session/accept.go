package session

import "strings"

func HasExplicitMediaType(acceptVals []string, target string) bool {
	for _, rawHeader := range acceptVals {
		for item := range strings.SplitSeq(rawHeader, ",") {
			if matchExplicitMediaRange(item, target) {
				return true
			}
		}
	}
	return false
}

func matchExplicitMediaRange(item, target string) bool {
	mediaType, params, hasParams := strings.Cut(item, ";")
	if strings.ToLower(strings.TrimSpace(mediaType)) != target {
		return false
	}
	if !hasParams {
		return true
	}
	return isAcceptQualityPositive(params)
}

func isAcceptQualityPositive(params string) bool {
	for param := range strings.SplitSeq(params, ";") {
		k, v, ok := strings.Cut(param, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		if !isPositiveRFC9110QValue(strings.TrimSpace(v)) {
			return false
		}
	}
	return true
}

func isPositiveRFC9110QValue(raw string) bool {
	if raw == "" {
		return false
	}
	whole, frac, hasDot := strings.Cut(raw, ".")
	if hasDot && len(frac) > 3 {
		return false
	}
	switch whole {
	case "1":
		return allDigitsZero(frac)
	case "0":
		return hasPositiveDecimalDigit(frac)
	default:
		return false
	}
}

func allDigitsZero(s string) bool {
	for i := range len(s) {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func hasPositiveDecimalDigit(s string) bool {
	pos := false
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		if s[i] != '0' {
			pos = true
		}
	}
	return pos
}
