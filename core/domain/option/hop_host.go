package option

import (
	"slices"
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

type pathToken struct {
	raw        string
	isTemplate bool
}

func parsePlainHostOrAlias(h, full string, baseErr error) (string, error) {
	if h == "" || len(h) > maxTokenLen || hasAnySpaceOrControl(h) || h[0] == '-' ||
		h[0] == '.' || h[len(h)-1] == '.' || strings.Contains(h, "..") || isNoneKeyword(h) ||
		strings.ContainsAny(h, "@:/\\,[]"+forbiddenHopShellChars) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", full))
	}
	if ch, err := netaddr.ParseCanonicalHost(h); err == nil && ch.IsIP() {
		return ch.String(), nil
	}
	if isNumericIPLike(h) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", full))
	}
	return h, nil
}

func isNumericIPLike(h string) bool {
	if strings.ContainsRune(h, '.') {
		for seg := range strings.SplitSeq(h, ".") {
			if !isNumericOrHexSeg(seg) {
				return false
			}
		}
		return true
	}
	return isHexSeg(h) || isInetAtonDecimal(h)
}

func isNumericOrHexSeg(seg string) bool {
	return seg != "" && (isHexSeg(seg) || isAllASCIIDigits(seg))
}

func isHexSeg(seg string) bool {
	if len(seg) <= 2 || seg[0] != '0' || (seg[1] != 'x' && seg[1] != 'X') {
		return false
	}
	return strings.IndexFunc(seg[2:], func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F')
	}) < 0
}

func isInetAtonDecimal(h string) bool {
	if !isAllASCIIDigits(h) {
		return false
	}
	if h[0] == '0' || len(h) > 5 {
		return true
	}
	n := 0
	for i := range len(h) {
		n = n*10 + int(h[i]-'0')
	}
	return n > 65535
}

func parseHopTargetRaw(raw string, baseErr, invalidOptErr error) (user, host, canon string, port uint16, err error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" || len(t) > maxTokenLen || hasAnySpaceOrControl(t) ||
		strings.ContainsRune(t, ',') || strings.ContainsAny(t, forbiddenHopShellChars) || isNoneKeyword(t) {
		return "", "", "", 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "hop_target"), domi18n.BoundStr("value", raw))
	}
	var hostPart string
	var hasAt bool
	user, hostPart, hasAt = strings.Cut(t, "@")
	if !hasAt {
		user, hostPart = "", t
	} else if hostPart == "" || strings.ContainsRune(hostPart, '@') {
		return "", "", "", 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "hop_target"), domi18n.BoundStr("value", t))
	} else if uErr := validateUsername(user, invalidOptErr); uErr != nil {
		return "", "", "", 0, wrapSentinelIf(baseErr, uErr)
	}
	host, port, err = parseHopHostPort(hostPart, t, baseErr, invalidOptErr)
	if err != nil {
		return "", "", "", 0, err
	}
	return user, host, formatCanonicalHop(user, host, port), port, nil
}

func parseHopHostPort(hostPart, full string, baseErr, invalidOptErr error) (string, uint16, error) {
	if hostPart[0] == '[' {
		return parseBracketedHop(hostPart, full, baseErr, invalidOptErr)
	}
	if strings.ContainsAny(hostPart, "[]") || strings.Count(hostPart, ":") > 1 {
		return "", 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "hop_target"), domi18n.BoundStr("value", full))
	}
	h, pStr, hasPort := strings.Cut(hostPart, ":")
	host, err := parsePlainHostOrAlias(h, full, baseErr)
	if err != nil || !hasPort {
		return host, 0, err
	}
	p, err := parseStrictPortNumber(pStr, invalidOptErr)
	return host, p, wrapSentinelIf(baseErr, err)
}

func parseBracketedHop(hostPart, full string, baseErr, invalidOptErr error) (string, uint16, error) {
	closeIdx := strings.IndexByte(hostPart, ']')
	if closeIdx < 2 {
		return "", 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "hop_target"), domi18n.BoundStr("value", full))
	}
	ch, err := netaddr.ParseCanonicalHost(hostPart[:closeIdx+1])
	if err != nil || !ch.IsIPv6() {
		return "", 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "hop_target"), domi18n.BoundStr("value", full))
	}
	rest := hostPart[closeIdx+1:]
	if rest == "" {
		return ch.String(), 0, nil
	}
	if rest[0] != ':' {
		return "", 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "hop_target"), domi18n.BoundStr("value", full))
	}
	p, err := parseStrictPortNumber(rest[1:], invalidOptErr)
	return ch.String(), p, wrapSentinelIf(baseErr, err)
}

func formatCanonicalHop(user, host string, port uint16) string {
	if strings.ContainsRune(host, ':') {
		host = "[" + host + "]"
	}
	if user != "" {
		host = user + "@" + host
	}
	if port != 0 {
		host += ":" + strconv.FormatUint(uint64(port), 10)
	}
	return host
}

func wrapSentinelIf(baseErr, err error) error {
	if err == nil {
		return nil
	}
	return domi18n.WrapSentinel(baseErr, err)
}

func parsePathEntryRaw(raw string, baseErr, percentErr error) (pathToken, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" || len(t) > maxTokenLen || isNoneKeyword(t) {
		return pathToken{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "path"), domi18n.BoundStr("value", raw))
	}
	if err := validateTemplateTokens(t, allowedPathPercentTokens, true, percentErr); err != nil {
		return pathToken{}, domi18n.WrapS(baseErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "PathEntry"))
	}
	return pathToken{raw: t, isTemplate: strings.ContainsRune(t, '%') || strings.Contains(t, "${")}, nil
}

func parsePathTokensRaw(rawItems []string, allowMixedNone bool, baseErr, percentErr error) (PathListState, []pathToken, bool, error) {
	var items []pathToken
	terminated := false
	for _, raw := range rawItems {
		entry, isNone, err := parseOnePathToken(raw, allowMixedNone, len(rawItems), baseErr, percentErr)
		if err != nil {
			return PathListUnset, nil, false, err
		}
		if isNone {
			terminated = true
		} else if !terminated && !slices.Contains(items, entry) {
			items = append(items, entry)
		}
	}
	if len(items) > 0 {
		return PathListSet, items, terminated, nil
	}
	if terminated {
		return PathListDisabled, nil, true, nil
	}
	return PathListUnset, nil, false, nil
}

func parseOnePathToken(raw string, allowMixedNone bool, total int, baseErr, percentErr error) (pathToken, bool, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" {
		return pathToken{}, false, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "path"), domi18n.BoundStr("value", raw))
	}
	if isNoneKeyword(t) {
		if !allowMixedNone && total > 1 {
			return pathToken{}, false, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "path"), domi18n.Str("value", "none"))
		}
		return pathToken{}, true, nil
	}
	entry, err := parsePathEntryRaw(t, baseErr, percentErr)
	return entry, false, err
}
