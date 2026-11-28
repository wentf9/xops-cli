package xformutil

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/option"
)

const (
	maxIdentLen     = 128
	maxBaseIdentLen = 116
)

// IsStrictASCII 报告字符串是否非空且每个字节均位于可见 ASCII 范围（0x21..0x7E）。
func IsStrictASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// ShortHash8 返回对 raw 计算 SHA-256 后的前 8 位小写十六进制摘要，用于确定性冲突消歧与非 ASCII 标识符保真。
func ShortHash8(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:4])
}

// SanitizeASCIIIdent 将任意旧标识符确定性地规范化为符合 v2 安全 ASCII 字符集的候选名称。
// 当 forSecretRef 为 true 时同步规避尾随 '.' 与 Windows DOS 保留设备主干名（CON/PRN/AUX/NUL/COM1-9/LPT1-9）。
func SanitizeASCIIIdent(raw, fallbackPrefix string, forSecretRef bool) string {
	cleaned, nonASCIICount := cleanToASCIIBody(raw)
	cleaned = trimIdentEdges(cleaned, forSecretRef)

	if cleaned == "" {
		return fallbackPrefix + "_" + ShortHash8(raw)
	}
	if needsSafePrefix(cleaned, forSecretRef) {
		cleaned = fallbackPrefix + "_" + cleaned
	}
	if nonASCIICount > 0 {
		cleaned = appendHashTag(cleaned, ShortHash8(raw))
	}
	if len(cleaned) > maxBaseIdentLen {
		cleaned = trimIdentEdges(cleaned[:maxBaseIdentLen], forSecretRef)
	}
	if cleaned == "" || needsSafePrefix(cleaned, forSecretRef) {
		return fallbackPrefix + "_" + ShortHash8(raw)
	}
	return cleaned
}

func cleanToASCIIBody(raw string) (string, int) {
	buf := make([]byte, 0, len(raw))
	lastDash := false
	nonASCII := 0
	for _, r := range raw {
		if isSafeBodyRune(r) {
			buf = append(buf, byte(r))
			lastDash = false
			continue
		}
		if r > 0x7F {
			nonASCII++
		}
		if !lastDash {
			buf = append(buf, '-')
			lastDash = true
		}
	}
	return string(buf), nonASCII
}

func isSafeBodyRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
		(r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.'
}

func isSafeStartByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func trimIdentEdges(s string, trimTrailingDot bool) string {
	for len(s) > 0 && !isSafeStartByte(s[0]) {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == '-' || (trimTrailingDot && s[len(s)-1] == '.')) {
		s = s[:len(s)-1]
	}
	return s
}

func needsSafePrefix(s string, forSecretRef bool) bool {
	if s == "" || !isSafeStartByte(s[0]) {
		return true
	}
	if strings.EqualFold(s, "none") || hasOpenSSHPrefix(s) {
		return true
	}
	if forSecretRef {
		stem, _, _ := strings.Cut(s, ".")
		return isWindowsReservedStem(stem)
	}
	return false
}

func hasOpenSSHPrefix(s string) bool {
	return len(s) >= 8 && strings.EqualFold(s[:8], "openssh:")
}

func isWindowsReservedStem(stem string) bool {
	switch len(stem) {
	case 3:
		return strings.EqualFold(stem, "CON") ||
			strings.EqualFold(stem, "PRN") ||
			strings.EqualFold(stem, "AUX") ||
			strings.EqualFold(stem, "NUL")
	case 4:
		last := stem[3]
		if last < '1' || last > '9' {
			return false
		}
		prefix := stem[:3]
		return strings.EqualFold(prefix, "COM") || strings.EqualFold(prefix, "LPT")
	default:
		return false
	}
}

func appendHashTag(base, hash8 string) string {
	maxPrefix := maxBaseIdentLen - len(hash8) - 1
	if len(base) > maxPrefix {
		base = strings.TrimRight(base[:maxPrefix], "-.")
	}
	if base == "" {
		return hash8
	}
	return base + "-" + hash8
}

// AllocateUniqueIdent 基于 SanitizeASCIIIdent 与冲突消歧后缀（-2、-3...）为旧标识符分配全局唯一合法的 v2 标识符。
func AllocateUniqueIdent(
	raw, fallbackPrefix string,
	forSecretRef bool,
	validate func(string) error,
	used map[string]bool,
) (string, error) {
	base := SanitizeASCIIIdent(raw, fallbackPrefix, forSecretRef)
	if !used[base] && validate(base) == nil {
		used[base] = true
		return base, nil
	}
	for seq := 2; seq <= 10000; seq++ {
		suffix := "-" + strconv.Itoa(seq)
		cand := buildSuffixedCandidate(base, suffix, forSecretRef)
		if !used[cand] && validate(cand) == nil {
			used[cand] = true
			return cand, nil
		}
	}
	fallback := fallbackPrefix + "_" + ShortHash8(raw)
	if err := validate(fallback); err != nil {
		return "", err
	}
	used[fallback] = true
	return fallback, nil
}

func buildSuffixedCandidate(base, suffix string, forSecretRef bool) string {
	maxBase := maxIdentLen - len(suffix)
	b := base
	if len(b) > maxBase {
		b = trimIdentEdges(b[:maxBase], forSecretRef)
	}
	return b + suffix
}

// DerivePlaybookSlug 从 Playbook 名称或源文件名派生确定性小写安全 PlaybookID/StepID 候选名。
func DerivePlaybookSlug(name, sourceName, fallbackPrefix string) string {
	src := strings.TrimSpace(name)
	if src == "" {
		src = stripFileNameExt(sourceName)
	}
	if src == "" {
		return fallbackPrefix
	}
	return SanitizeASCIIIdent(strings.ToLower(src), fallbackPrefix, false)
}

// BaseFileNameStem 从纯字符串路径提取去除目录与扩展名后的文件主干名（不使用 path/filepath）。
func BaseFileNameStem(raw string) string {
	return stripFileNameExt(raw)
}

func stripFileNameExt(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.LastIndexAny(s, "/\\"); idx >= 0 {
		s = s[idx+1:]
	}
	if dot := strings.LastIndexByte(s, '.'); dot > 0 {
		s = s[:dot]
	}
	return strings.TrimSpace(s)
}

// RewriteProxyJumpHops 按逗号拆分旧 ProxyJump 跳板链，并对每跳主机名通过 remapHost 执行重映射，
// 保留可选 user@ 与 :port 修饰及 "none" 关键字。
func RewriteProxyJumpHops(raw string, remapHost func(string) string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") || remapHost == nil {
		return trimmed
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		out = append(out, rewriteSingleJumpHop(strings.TrimSpace(part), remapHost))
	}
	return strings.Join(out, ",")
}

func rewriteSingleJumpHop(hop string, remapHost func(string) string) string {
	if hop == "" {
		return hop
	}
	if parsed, err := option.ParseHopTarget(hop); err == nil {
		mapped := remapHost(parsed.Host())
		if mapped == "" || mapped == parsed.Host() {
			return hop
		}
		return formatHopParts(parsed.User(), mapped, parsed.Port)
	}
	user, rest, hasUser := strings.Cut(hop, "@")
	if !hasUser {
		rest = hop
		user = ""
	}
	if mapped := remapHost(rest); mapped != "" && mapped != rest {
		if hasUser {
			return user + "@" + mapped
		}
		return mapped
	}
	return hop
}

func formatHopParts(user, host string, portFn func() (uint16, bool)) string {
	var b strings.Builder
	if user != "" {
		b.WriteString(user)
		b.WriteByte('@')
	}
	if strings.ContainsRune(host, ':') && !strings.HasPrefix(host, "[") {
		b.WriteByte('[')
		b.WriteString(host)
		b.WriteByte(']')
	} else {
		b.WriteString(host)
	}
	if port, ok := portFn(); ok && port != 0 {
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(int(port)))
	}
	return b.String()
}

// DeriveDistinctDirPath 为多个离线凭据库分配互不重叠的目标目录路径（主库直接使用 baseDir，附加库派生独立兄弟目录）。
func DeriveDistinctDirPath(baseDir, storeName string, index int) string {
	clean := strings.TrimRight(strings.TrimSpace(baseDir), "/\\")
	if clean == "" {
		if index == 0 {
			return "vault"
		}
		return "vault-" + storeName
	}
	if index == 0 {
		return clean
	}
	return clean + "-" + storeName
}

// DeriveDistinctKeyPath 为多个 key_file 离线凭据库分配互不重叠的新目标密钥文件路径，绝不复用 legacyKeyPath。
func DeriveDistinctKeyPath(baseKeyPath, storeName, legacyKeyPath string, index int) string {
	cand := strings.TrimSpace(baseKeyPath)
	if cand == "" {
		cand = "vault.key"
	}
	if index > 0 {
		cand = insertSuffixBeforeExt(cand, "-"+storeName)
	}
	if cand == strings.TrimSpace(legacyKeyPath) {
		cand = insertSuffixBeforeExt(cand, "-v2")
	}
	return cand
}

func insertSuffixBeforeExt(pathStr, suffix string) string {
	slash := strings.LastIndexAny(pathStr, "/\\")
	dot := strings.LastIndexByte(pathStr, '.')
	if dot > slash+1 {
		return pathStr[:dot] + suffix + pathStr[dot:]
	}
	return pathStr + suffix
}

// IsValidPlaybookVarKey 校验变量键名是否符合 v2 Playbook 变量命名规范（[A-Za-z_][A-Za-z0-9_.-]*，长度 <= 128）。
func IsValidPlaybookVarKey(k string) bool {
	if k == "" || len(k) > maxIdentLen || !isVarStartByte(k[0]) {
		return false
	}
	for i := 1; i < len(k); i++ {
		if !isVarBodyByte(k[i]) {
			return false
		}
	}
	return true
}

func isVarStartByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isVarBodyByte(c byte) bool {
	return isVarStartByte(c) || (c >= '0' && c <= '9') || c == '-' || c == '.'
}
