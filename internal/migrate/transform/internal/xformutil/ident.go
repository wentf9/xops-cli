package xformutil

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
)

const (
	maxIdentLen     = 128
	maxBaseIdentLen = 116
)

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

func ShortHash8(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:4])
}

// SanitizeASCIIIdent 规范化旧标识符；forSecretRef=true 时额外规避尾随 '.' 与 Windows 保留设备名（CON/PRN/AUX/NUL/COM1-9/LPT1-9）。
func SanitizeASCIIIdent(raw, fallbackPrefix string, forSecretRef bool) string {
	trimmed := strings.TrimSpace(raw)
	if !forSecretRef && isRawBareIPIdent(trimmed) {
		return fallbackPrefix + "_" + ShortHash8(raw)
	}
	cleaned, nonASCIICount := cleanToASCIIBody(raw)
	cleaned = trimIdentEdges(cleaned, forSecretRef)

	if cleaned == "" {
		return fallbackPrefix + "_" + ShortHash8(raw)
	}
	if !forSecretRef && inventory.IsBareIPLiteral(cleaned) {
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
	if cleaned == "" || needsSafePrefix(cleaned, forSecretRef) || (!forSecretRef && inventory.IsBareIPLiteral(cleaned)) {
		return fallbackPrefix + "_" + ShortHash8(raw)
	}
	return cleaned
}

func isRawBareIPIdent(raw string) bool {
	if raw == "" {
		return false
	}
	if len(raw) >= 2 && raw[0] == '[' && raw[len(raw)-1] == ']' {
		raw = raw[1 : len(raw)-1]
	}
	return inventory.IsBareIPLiteral(raw)
}

func cleanToASCIIBody(raw string) (string, int) {
	buf := make([]byte, 0, len(raw))
	lastDash := false
	nonASCII := 0
	for _, r := range raw {
		if isSafeBodyRune(r) {
			if r == '.' && len(buf) > 0 && buf[len(buf)-1] == '.' {
				continue
			}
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

func trimIdentEdges(s string, _ bool) string {
	for len(s) > 0 && !isSafeStartByte(s[0]) {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == '-' || s[len(s)-1] == '.') {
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
	fallbackBase := fallbackPrefix + "_" + ShortHash8(raw)
	if !used[fallbackBase] && validate(fallbackBase) == nil {
		used[fallbackBase] = true
		return fallbackBase, nil
	}
	for seq := 2; seq <= 10000; seq++ {
		cand := buildSuffixedCandidate(fallbackBase, "-"+strconv.Itoa(seq), forSecretRef)
		if !used[cand] && validate(cand) == nil {
			used[cand] = true
			return cand, nil
		}
	}
	return "", validate(fallbackBase)
}

func buildSuffixedCandidate(base, suffix string, forSecretRef bool) string {
	maxBase := maxIdentLen - len(suffix)
	b := base
	if len(b) > maxBase {
		b = trimIdentEdges(b[:maxBase], forSecretRef)
	}
	return b + suffix
}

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
