package ymlval

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// IsIn 报告去除首尾空白并小写归一化后的 raw 是否位于允许枚举集合 allowed 内。
func IsIn(raw string, allowed ...string) bool {
	return slices.Contains(allowed, strings.ToLower(strings.TrimSpace(raw)))
}

// IsEmptyOrIn 报告 raw 为空/纯空白，或归一化后位于允许枚举集合 allowed 内。
func IsEmptyOrIn(raw string, allowed ...string) bool {
	return strings.TrimSpace(raw) == "" || IsIn(raw, allowed...)
}

// HasForbiddenControl 报告字符串是否含非法 UTF-8、控制字符、Unicode 格式控制字符（Cf）或行/段分隔符。
func HasForbiddenControl(raw string) bool {
	if !utf8.ValidString(raw) {
		return true
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

// IsBlankOrControl 报告非空字符串是否仅由空白组成或包含受禁控制字符。
func IsBlankOrControl(raw string) bool {
	return raw != "" && (strings.TrimSpace(raw) == "" || HasForbiddenControl(raw))
}

// IsValidEnvVarName 校验环境变量名是否满足 POSIX ASCII 标识符规范（首字符字母或下划线，长度 1..128）。
func IsValidEnvVarName(raw string) bool {
	if len(raw) == 0 || len(raw) > 128 {
		return false
	}
	for i := range len(raw) {
		c := raw[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if (i == 0 && !isAlpha) || (i > 0 && !isAlpha && !isDigit) {
			return false
		}
	}
	return true
}

// ValidatePositiveDurationPtr 校验可选时长指针：非 nil 时必须严格大于零。
func ValidatePositiveDurationPtr(field string, d *algebraic.Duration) error {
	if d != nil && !d.IsPositive() {
		return i18n.E(i18n.KeyHostDurationMustBePositive, i18n.BoundStr("field", field))
	}
	return nil
}

// ValidateOptionalNonBlankText 校验可选文本/路径字段：空串放行，非空时拒绝纯空白与控制字符。
func ValidateOptionalNonBlankText(field, raw string) error {
	if raw == "" {
		return nil
	}
	if strings.TrimSpace(raw) == "" || HasForbiddenControl(raw) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	return nil
}

// ValidateNonBlankTextList 校验字符串列表中的每一项均为非空白且不含控制字符的有效文本。
func ValidateNonBlankTextList(field string, items []string) error {
	for _, it := range items {
		if strings.TrimSpace(it) == "" || HasForbiddenControl(it) {
			return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", it))
		}
	}
	return nil
}

// ValidateListenAddr 校验可选 TCP 监听地址（[host]:port，允许端口 0，空串放行），拒绝非法主机或控制字符。
func ValidateListenAddr(field, raw string) error {
	if raw == "" {
		return nil
	}
	t := strings.TrimSpace(raw)
	if t == "" || HasForbiddenControl(raw) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	idx := strings.LastIndexByte(t, ':')
	if idx < 0 || !isValidTCPPortString(t[idx+1:], true) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	host := t[:idx]
	if host == "" {
		return nil
	}
	return validateAuthorityHost(host, field, raw)
}

// ValidateHTTPOriginURL 与 core/internal/mcpruntime.parseCanonicalPublicURL 对齐校验：
// 仅允许显式 http:// 或 https:// 规范 origin（可选根路径 "/"），禁止凭据、子路径、查询串、片段、通配符与控制字符。
func ValidateHTTPOriginURL(field, raw string) error {
	if raw == "" {
		return nil
	}
	if strings.ContainsAny(raw, "*\\ \t\r\n?#@") || HasForbiddenControl(raw) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	authority, ok := stripHTTPOriginScheme(raw)
	if !ok {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	authority = strings.TrimSuffix(authority, "/")
	if authority == "" || strings.ContainsRune(authority, '/') || strings.HasSuffix(authority, ":") {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	host, port, validSplit := splitAuthorityHostPort(authority)
	if !validSplit || (port != "" && !isValidTCPPortString(port, false)) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	return validateAuthorityHost(host, field, raw)
}

func stripHTTPOriginScheme(raw string) (string, bool) {
	low := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(low, "http://"):
		return raw[len("http://"):], true
	case strings.HasPrefix(low, "https://"):
		return raw[len("https://"):], true
	default:
		return "", false
	}
}

func splitAuthorityHostPort(authority string) (host, port string, ok bool) {
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end <= 1 {
			return "", "", false
		}
		host = authority[:end+1]
		rest := authority[end+1:]
		if rest == "" {
			return host, "", true
		}
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		return host, rest[1:], true
	}
	if h, p, hasColon := strings.Cut(authority, ":"); hasColon {
		if strings.ContainsRune(p, ':') {
			return "", "", false
		}
		return h, p, true
	}
	return authority, "", true
}

func validateAuthorityHost(host, field, raw string) error {
	if host == "" {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") {
			return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
		}
		ch, err := netaddr.ParseCanonicalHost(host)
		if err != nil || !ch.IsIPv6() {
			return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
		}
		return nil
	}
	if strings.ContainsAny(host, ":[]") {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	if _, err := netaddr.ParseCanonicalHost(host); err != nil {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	return nil
}

func isValidTCPPortString(raw string, allowZero bool) bool {
	if len(raw) == 0 || len(raw) > 5 {
		return false
	}
	n := 0
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
		n = n*10 + int(raw[i]-'0')
	}
	minPort := 1
	if allowZero {
		minPort = 0
	}
	return n >= minPort && n <= 65535
}
