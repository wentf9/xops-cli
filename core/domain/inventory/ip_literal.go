package inventory

import "strings"

func IsBareIPLiteral(raw string) bool {
	if raw == "" {
		return false
	}
	return isDottedNumericIPv4Lookalike(raw) || isSingleHexIPv4Literal(raw) || isInetAtonDecimalIPv4(raw) || isStrictIPv6Literal(raw)
}

func isSingleHexIPv4Literal(raw string) bool {
	t := strings.Trim(raw, ".")
	return len(t) > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X') && allASCIIMatch(t[2:], isASCIIHex)
}

func isInetAtonDecimalIPv4(raw string) bool {
	t := strings.Trim(raw, ".")
	if t == "" || !allASCIIMatch(t, isASCIIDigit) {
		return false
	}
	if t[0] == '0' {
		return true
	}
	if len(t) > 5 {
		return true
	}
	n := 0
	for i := range len(t) {
		n = n*10 + int(t[i]-'0')
	}
	return n > 65535
}

func isStrictIPv6Literal(raw string) bool {
	if !strings.ContainsRune(raw, ':') {
		return false
	}
	addrPart, zonePart, hasZone := strings.Cut(raw, "%")
	if hasZone && !isValidIPv6ZoneToken(zonePart) {
		return false
	}
	return isValidIPv6AddrPart(addrPart)
}

func isValidIPv6ZoneToken(zone string) bool {
	if zone == "" || len(zone) > 64 || hasSpaceOrForbidden(zone) {
		return false
	}
	return !strings.ContainsAny(zone, "%/@:\\")
}

func isValidIPv6AddrPart(addr string) bool {
	if len(addr) < 2 || strings.Contains(addr, ":::") {
		return false
	}
	left, right, hasCompress := strings.Cut(addr, "::")
	if hasCompress && strings.Contains(right, "::") {
		return false
	}
	leftCount, leftOK := countIPv6HalfGroups(left, !hasCompress)
	if !leftOK {
		return false
	}
	if !hasCompress {
		return leftCount == 8
	}
	rightCount, rightOK := countIPv6HalfGroups(right, true)
	return rightOK && leftCount+rightCount <= 7
}

func countIPv6HalfGroups(part string, allowIPv4Tail bool) (int, bool) {
	if part == "" {
		return 0, true
	}
	groups := strings.Split(part, ":")
	total := 0
	for i, g := range groups {
		if g == "" {
			return 0, false
		}
		if i == len(groups)-1 && allowIPv4Tail && strings.ContainsRune(g, '.') {
			if !isStrictCanonicalIPv4(g) {
				return 0, false
			}
			total += 2
			continue
		}
		if len(g) > 4 || !allASCIIMatch(g, isASCIIHex) {
			return 0, false
		}
		total++
	}
	return total, true
}

func isDottedNumericIPv4Lookalike(raw string) bool {
	trimmed := strings.Trim(raw, ".")
	if trimmed == "" || !strings.ContainsRune(trimmed, '.') {
		return false
	}
	for seg := range strings.SplitSeq(trimmed, ".") {
		if !isNumericOrHexIPLabel(seg) {
			return false
		}
	}
	return true
}

func isNumericOrHexIPLabel(seg string) bool {
	if seg == "" {
		return false
	}
	if len(seg) > 2 && seg[0] == '0' && (seg[1] == 'x' || seg[1] == 'X') {
		return allASCIIMatch(seg[2:], isASCIIHex)
	}
	return allASCIIMatch(seg, isASCIIDigit)
}

func allASCIIMatch(s string, pred func(byte) bool) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !pred(s[i]) {
			return false
		}
	}
	return true
}

func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }
func isASCIIHex(b byte) bool {
	return isASCIIDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}
