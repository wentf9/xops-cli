package optparse

import (
	"strconv"
	"strings"
	"unicode"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// ParseStreamLocalBindMaskRaw 解析 StreamLocalBindMask（1..4 位八进制数字，<= 0777）。
func ParseStreamLocalBindMaskRaw(raw string, baseErr error) (uint32, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || len(t) < 1 || len(t) > 4 || !isOctalDigits(t) {
		return 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "stream_local_bind_mask"), domi18n.BoundStr("value", raw))
	}
	v, err := strconv.ParseUint(t, 8, 32)
	if err != nil || v > 0o777 {
		return 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "stream_local_bind_mask"), domi18n.BoundStr("value", raw))
	}
	return uint32(v), nil
}

// FormatOctalMask 将权限掩码格式化为 4 位前导零八进制串（如 "0177"）。
func FormatOctalMask(mask uint32) string {
	s := strconv.FormatUint(uint64(mask&0o777), 8)
	if len(s) < 4 {
		return strings.Repeat("0", 4-len(s)) + s
	}
	return s
}

func isOctalDigits(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '7' }) < 0
}

// ParseTunnelDeviceRaw 解析 OpenSSH TunnelDevice（local_tun[:remote_tun]，省略 remote 默认 any）。
func ParseTunnelDeviceRaw(raw string, baseErr error) (uint32, uint32, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" || strings.Count(t, ":") > 1 {
		return 0, 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "tunnel_device"), domi18n.BoundStr("value", raw))
	}
	locTok, remTok, hasRemote := strings.Cut(t, ":")
	loc, err := parseTunnelUnit(locTok, raw, baseErr)
	if err != nil {
		return 0, 0, err
	}
	if !hasRemote {
		return loc, TunnelIDAny, nil
	}
	rem, err := parseTunnelUnit(remTok, raw, baseErr)
	if err != nil {
		return 0, 0, err
	}
	return loc, rem, nil
}

func parseTunnelUnit(tok, full string, baseErr error) (uint32, error) {
	t := strings.TrimSpace(tok)
	if t == "" {
		return 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "tunnel_device"), domi18n.BoundStr("value", full))
	}
	if strings.EqualFold(t, "any") {
		return TunnelIDAny, nil
	}
	v, err := ParseStrictUint(t, 0, 32, "tunnel_device", baseErr)
	if err != nil || v >= uint64(TunnelIDAny) {
		return 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "tunnel_device"), domi18n.BoundStr("value", full))
	}
	return uint32(v), nil
}

// FormatTunnelDevice 将隧道设备单元号格式化为规范 "local:remote" 文本。
func FormatTunnelDevice(localUnit, remoteUnit uint32) string {
	return formatTunnelUnit(localUnit) + ":" + formatTunnelUnit(remoteUnit)
}

func formatTunnelUnit(u uint32) string {
	if u == TunnelIDAny {
		return "any"
	}
	return strconv.FormatUint(uint64(u), 10)
}

// FormatForwardEndpoint 将单个转发端点格式化为规范 OpenSSH 表示（含必要引号以保证双向解析双射）。
func FormatForwardEndpoint(e ForwardEndpointData) string {
	if e.SocketPath != "" {
		return formatStreamLocal(e.SocketPath)
	}
	portStr := strconv.FormatUint(uint64(e.Port), 10)
	if !e.HasHost {
		return portStr
	}
	if e.Wildcard {
		return "*:" + portStr
	}
	if strings.ContainsRune(e.Host, ':') {
		return "[" + e.Host + "]:" + portStr
	}
	return e.Host + ":" + portStr
}

// FormatForwardSpec 将完整转发规格格式化为规范 OpenSSH 表示。
func FormatForwardSpec(s ForwardSpecData) string {
	if s.IsDynamic {
		return FormatForwardEndpoint(s.Bind)
	}
	return FormatForwardEndpoint(s.Bind) + " " + FormatForwardEndpoint(s.Dest)
}

func formatStreamLocal(path string) string {
	if !needsStreamLocalQuote(path) {
		return path
	}
	var b strings.Builder
	b.Grow(len(path) + 4)
	b.WriteByte('"')
	for i := range len(path) {
		if path[i] == '\\' || path[i] == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(path[i])
	}
	b.WriteByte('"')
	return b.String()
}

func needsStreamLocalQuote(path string) bool {
	if path == "" || path[len(path)-1] == '\\' || hasNonDriveColon(path) || strings.ContainsAny(path, " \t\"'") {
		return true
	}
	return strings.Contains(path, `\\`) || strings.IndexFunc(path, unicode.IsSpace) >= 0
}

func isUnixSocketToken(s string) bool { return strings.ContainsAny(s, `/\`) }
func isASCIILetter(c byte) bool       { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isWindowsDrivePrefix(p string) bool {
	return len(p) >= 3 && isASCIILetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}
func hasNonDriveColon(p string) bool {
	if isWindowsDrivePrefix(p) {
		return strings.IndexByte(p[2:], ':') >= 0
	}
	return strings.IndexByte(p, ':') >= 0
}
func isExplicitStreamLocalPath(tok string) bool {
	for _, pfx := range [8]string{"/", "./", "../", "~/", `.\`, `..\`, `~\`, `\`} {
		if strings.HasPrefix(tok, pfx) {
			return true
		}
	}
	return isWindowsDrivePrefix(tok)
}
func isFullyQuotedSingleToken(trimmed string) bool {
	if len(trimmed) < 2 || (trimmed[0] != '"' && trimmed[0] != '\'') {
		return false
	}
	q := trimmed[0]
	for i := 1; i < len(trimmed); i++ {
		if q == '"' && trimmed[i] == '\\' && i+1 < len(trimmed) && (trimmed[i+1] == '"' || trimmed[i+1] == '\\') {
			i++
			continue
		}
		if trimmed[i] == q {
			return i == len(trimmed)-1
		}
	}
	return false
}
