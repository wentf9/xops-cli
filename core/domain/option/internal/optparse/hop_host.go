package optparse

import (
	"slices"
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

// PathToken 表示经校验的单个 OpenSSH 路径令牌及其是否为模板路径。
type PathToken struct {
	Raw        string
	IsTemplate bool
}

// ParsePlainHostOrAlias 校验非方括号主机或 OpenSSH/NodeID 别名：
// 合法 IP 字面量经 netaddr.ParseCanonicalHost 规范化；严格拦截畸形数值/八进制/十六进制 inet_aton SSRF 形态、
// 前导 '-'、首尾 '.'、".."、保留字 "none" 与非法元字符，同时放行合法非 IP 别名。
func ParsePlainHostOrAlias(h, full string, baseErr error) (string, error) {
	if h == "" || len(h) > MaxTokenLen || HasAnySpaceOrControl(h) || h[0] == '-' ||
		h[0] == '.' || h[len(h)-1] == '.' || strings.Contains(h, "..") || IsNoneKeyword(h) ||
		strings.ContainsAny(h, "@:/\\,[]"+ForbiddenHopShellChars) {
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
	return seg != "" && (isHexSeg(seg) || IsAllASCIIDigits(seg))
}

func isHexSeg(seg string) bool {
	if len(seg) <= 2 || seg[0] != '0' || (seg[1] != 'x' && seg[1] != 'X') {
		return false
	}
	return strings.IndexFunc(seg[2:], func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F')
	}) < 0
}

// isInetAtonDecimal 与 invgraph.IsBareIPLiteral 共享单一权威边界：拦截前导零八进制与 >= 65536 的 inet_aton 大整数（如 2130706433），
// 统一放行 1..65535 的短十进制托管节点/主机符号别名（如 "1"、"2"、"39"、"10039"；其 CanonicalHost 恒为 None 绝不可直拨）。
func isInetAtonDecimal(h string) bool {
	if !IsAllASCIIDigits(h) {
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

// ParseHopTargetRaw 校验并规范化单个 ProxyJump 跳板目标（[user@]host[:port]），返回 (user, host, canonical, port, err)。
func ParseHopTargetRaw(raw string, baseErr, invalidOptErr error) (user, host, canon string, port uint16, err error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" || len(t) > MaxTokenLen || HasAnySpaceOrControl(t) ||
		strings.ContainsRune(t, ',') || strings.ContainsAny(t, ForbiddenHopShellChars) || IsNoneKeyword(t) {
		return "", "", "", 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "hop_target"), domi18n.BoundStr("value", raw))
	}
	var hostPart string
	var hasAt bool
	user, hostPart, hasAt = strings.Cut(t, "@")
	if !hasAt {
		user, hostPart = "", t
	} else if hostPart == "" || strings.ContainsRune(hostPart, '@') {
		return "", "", "", 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "hop_target"), domi18n.BoundStr("value", t))
	} else if uErr := ValidateUsername(user, invalidOptErr); uErr != nil {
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
	host, err := ParsePlainHostOrAlias(h, full, baseErr)
	if err != nil || !hasPort {
		return host, 0, err
	}
	p, err := ParseStrictPortNumber(pStr, invalidOptErr)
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
	p, err := ParseStrictPortNumber(rest[1:], invalidOptErr)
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

// ParsePathEntryRaw 校验并解析单个 OpenSSH 路径配置项（拒绝空串、控制字符、非法占位符与保留字 "none"）。
func ParsePathEntryRaw(raw string, baseErr, percentErr error) (PathToken, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" || len(t) > MaxTokenLen || IsNoneKeyword(t) {
		return PathToken{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "path"), domi18n.BoundStr("value", raw))
	}
	if err := ValidateTemplateTokens(t, AllowedPathPercentTokens, true, percentErr); err != nil {
		return PathToken{}, domi18n.WrapS(baseErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "PathEntry"))
	}
	return PathToken{Raw: t, IsTemplate: strings.ContainsRune(t, '%') || strings.Contains(t, "${")}, nil
}

// ParsePathTokensRaw 解析一组路径指令令牌，支持按 allowMixedNone 区分 IdentityFile 累积封口与 UserKnownHostsFile 互斥 "none"。
func ParsePathTokensRaw(rawItems []string, allowMixedNone bool, baseErr, percentErr error) (uint8, []PathToken, bool, error) {
	var items []PathToken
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

func parseOnePathToken(raw string, allowMixedNone bool, total int, baseErr, percentErr error) (PathToken, bool, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" {
		return PathToken{}, false, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "path"), domi18n.BoundStr("value", raw))
	}
	if IsNoneKeyword(t) {
		if !allowMixedNone && total > 1 {
			return PathToken{}, false, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "path"), domi18n.Str("value", "none"))
		}
		return PathToken{}, true, nil
	}
	entry, err := ParsePathEntryRaw(t, baseErr, percentErr)
	return entry, false, err
}
