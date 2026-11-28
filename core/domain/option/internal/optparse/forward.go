package optparse

import (
	"math"
	"strconv"
	"strings"
	"unicode"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

const (
	// DefaultStreamLocalBindMask 为 OpenSSH 默认 Unix 域套接字绑定权限掩码（0177）。
	DefaultStreamLocalBindMask uint32 = 0o177
	// TunnelIDAny 表示 OpenSSH TunnelDevice 的 "any" 隧道单元号（SSH_TUNID_ANY = 0x7fffffff）。
	TunnelIDAny uint32 = math.MaxInt32
)

// ForwardEndpointData 承载经校验的单个 TCP 或 StreamLocal 转发端点规范拆解字段。
type ForwardEndpointData struct {
	SocketPath string
	Host       string
	Port       uint16
	HasHost    bool
	Wildcard   bool
}

// ForwardSpecData 承载经校验的 LocalForward / RemoteForward 规范拆解字段。
type ForwardSpecData struct {
	Bind      ForwardEndpointData
	Dest      ForwardEndpointData
	IsDynamic bool
}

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

// ParseDynamicForwardRaw 解析 DynamicForward（[bind_address:]port 或本地 StreamLocal 套接字路径，端口严格 1..65535）。
func ParseDynamicForwardRaw(raw string, baseErr, percentErr error) (ForwardEndpointData, error) {
	fields, err := splitForwardInput(raw, "dynamic_forward", baseErr)
	if err != nil || len(fields) != 1 || fields[0] == "" {
		return ForwardEndpointData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "dynamic_forward"), domi18n.BoundStr("value", raw))
	}
	return parseBindForwardEndpoint(fields[0], raw, false, baseErr, percentErr)
}

// ParseLocalForwardRaw 解析 LocalForward（双令牌 "[bind:]port host:port" 或 CLI 冒号形式，支持 StreamLocal，绑定端口严格 1..65535）。
func ParseLocalForwardRaw(raw string, baseErr, percentErr error) (ForwardSpecData, error) {
	fields, err := splitForwardInput(raw, "local_forward", baseErr)
	if err != nil || len(fields) == 0 || len(fields) > 2 {
		return ForwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "local_forward"), domi18n.BoundStr("value", raw))
	}
	if len(fields) == 2 {
		return parseTwoFieldForward(fields[0], fields[1], raw, false, baseErr, percentErr)
	}
	return parseColonForward(fields[0], raw, false, baseErr, percentErr)
}

// ParseRemoteForwardRaw 解析 RemoteForward（兼容双端点转发与单端点反向动态 SOCKS 转发，绑定端口允许 0 由远端动态分配）。
func ParseRemoteForwardRaw(raw string, baseErr, percentErr error) (ForwardSpecData, error) {
	fields, err := splitForwardInput(raw, "remote_forward", baseErr)
	if err != nil || len(fields) == 0 || len(fields) > 2 {
		return ForwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "remote_forward"), domi18n.BoundStr("value", raw))
	}
	if len(fields) == 2 {
		return parseTwoFieldForward(fields[0], fields[1], raw, true, baseErr, percentErr)
	}
	return parseSingleFieldRemoteForward(raw, strings.TrimSpace(raw), fields[0], baseErr, percentErr)
}

func splitForwardInput(raw, field string, baseErr error) ([]string, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", field), domi18n.BoundStr("value", raw))
	}
	return SplitQuotedTokens(t, field, baseErr)
}

func parseTwoFieldForward(bindTok, destTok, full string, allowPortZero bool, baseErr, percentErr error) (ForwardSpecData, error) {
	bind, err := parseBindForwardEndpoint(bindTok, full, allowPortZero, baseErr, percentErr)
	if err != nil {
		return ForwardSpecData{}, err
	}
	dest, err := parseDestForwardEndpoint(destTok, full, baseErr, percentErr)
	if err != nil {
		return ForwardSpecData{}, err
	}
	return ForwardSpecData{Bind: bind, Dest: dest}, nil
}

func parseColonForward(tok, full string, allowPortZero bool, baseErr, percentErr error) (ForwardSpecData, error) {
	parts, err := splitBracketAwareColons(tok, full, baseErr)
	if err != nil {
		return ForwardSpecData{}, err
	}
	switch len(parts) {
	case 2:
		if !isUnixSocketToken(parts[1]) {
			return ForwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
		}
		return parseTwoFieldForward(parts[0], parts[1], full, allowPortZero, baseErr, percentErr)
	case 3:
		if isUnixSocketToken(parts[2]) {
			return parseTwoFieldForward(parts[0]+":"+parts[1], parts[2], full, allowPortZero, baseErr, percentErr)
		}
		return parseTwoFieldForward(parts[0], parts[1]+":"+parts[2], full, allowPortZero, baseErr, percentErr)
	case 4:
		if isUnixSocketToken(parts[0]) || isUnixSocketToken(parts[2]) {
			return ForwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
		}
		return parseTwoFieldForward(parts[0]+":"+parts[1], parts[2]+":"+parts[3], full, allowPortZero, baseErr, percentErr)
	default:
		return ForwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
	}
}

func parseSingleFieldRemoteForward(raw, trimmed, tok string, baseErr, percentErr error) (ForwardSpecData, error) {
	if isUnixSocketToken(tok) && (isFullyQuotedSingleToken(trimmed) || !strings.ContainsRune(tok, ':')) {
		return makeDynamicUnixForward(tok, baseErr, percentErr)
	}
	parts, err := splitBracketAwareColons(tok, raw, baseErr)
	if err != nil {
		if isUnixSocketToken(tok) {
			return makeDynamicUnixForward(tok, baseErr, percentErr)
		}
		return ForwardSpecData{}, err
	}
	switch len(parts) {
	case 1:
		bind, pErr := parseBindForwardEndpoint(parts[0], raw, true, baseErr, percentErr)
		return ForwardSpecData{Bind: bind, IsDynamic: true}, pErr
	case 2:
		return parseRemoteColon2(raw, tok, parts, baseErr, percentErr)
	case 3:
		if spec, pErr := parseColonForward(tok, raw, true, baseErr, percentErr); pErr == nil {
			return spec, nil
		}
		if isUnixSocketToken(parts[0]) {
			return makeDynamicUnixForward(tok, baseErr, percentErr)
		}
		return ForwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "remote_forward"), domi18n.BoundStr("value", raw))
	default:
		if isUnixSocketToken(parts[0]) {
			return makeDynamicUnixForward(tok, baseErr, percentErr)
		}
		return parseColonForward(tok, raw, true, baseErr, percentErr)
	}
}

func parseRemoteColon2(raw, tok string, parts []string, baseErr, percentErr error) (ForwardSpecData, error) {
	if isUnixSocketToken(parts[0]) {
		if isExplicitStreamLocalPath(parts[1]) {
			return parseTwoFieldForward(parts[0], parts[1], raw, true, baseErr, percentErr)
		}
		if _, pErr := ParseStrictUint(parts[1], 0, 16, "port", baseErr); pErr == nil {
			return ForwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "remote_forward"), domi18n.BoundStr("value", raw))
		}
		return makeDynamicUnixForward(tok, baseErr, percentErr)
	}
	if isUnixSocketToken(parts[1]) {
		return parseTwoFieldForward(parts[0], parts[1], raw, true, baseErr, percentErr)
	}
	bind, err := parseBindForwardEndpoint(tok, raw, true, baseErr, percentErr)
	return ForwardSpecData{Bind: bind, IsDynamic: true}, err
}

func makeDynamicUnixForward(path string, baseErr, percentErr error) (ForwardSpecData, error) {
	if err := validateStreamLocalPath(path, baseErr, percentErr); err != nil {
		return ForwardSpecData{}, err
	}
	return ForwardSpecData{Bind: ForwardEndpointData{SocketPath: path}, IsDynamic: true}, nil
}

func parseBindForwardEndpoint(tok, full string, allowPortZero bool, baseErr, percentErr error) (ForwardEndpointData, error) {
	if isUnixSocketToken(tok) {
		if err := validateStreamLocalPath(tok, baseErr, percentErr); err != nil {
			return ForwardEndpointData{}, err
		}
		return ForwardEndpointData{SocketPath: tok}, nil
	}
	parts, err := splitBracketAwareColons(tok, full, baseErr)
	if err != nil {
		return ForwardEndpointData{}, err
	}
	minPort := uint64(1)
	if allowPortZero {
		minPort = 0
	}
	switch len(parts) {
	case 1:
		p, pErr := ParseStrictUint(parts[0], minPort, 16, "port", baseErr)
		return ForwardEndpointData{Port: uint16(p)}, pErr
	case 2:
		host, wildcard, hErr := parseBindHost(parts[0], full, baseErr)
		if hErr != nil {
			return ForwardEndpointData{}, hErr
		}
		p, pErr := ParseStrictUint(parts[1], minPort, 16, "port", baseErr)
		return ForwardEndpointData{Host: host, Port: uint16(p), HasHost: true, Wildcard: wildcard}, pErr
	default:
		return ForwardEndpointData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
	}
}

func parseDestForwardEndpoint(tok, full string, baseErr, percentErr error) (ForwardEndpointData, error) {
	if isUnixSocketToken(tok) {
		if err := validateStreamLocalPath(tok, baseErr, percentErr); err != nil {
			return ForwardEndpointData{}, err
		}
		return ForwardEndpointData{SocketPath: tok}, nil
	}
	parts, err := splitBracketAwareColons(tok, full, baseErr)
	if err != nil || len(parts) != 2 {
		return ForwardEndpointData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
	}
	host, err := parseForwardHost(parts[0], full, baseErr)
	if err != nil {
		return ForwardEndpointData{}, err
	}
	p, err := ParseStrictPortNumber(parts[1], baseErr)
	if err != nil {
		return ForwardEndpointData{}, err
	}
	return ForwardEndpointData{Host: host, Port: p, HasHost: true}, nil
}

func parseBindHost(tok, full string, baseErr error) (string, bool, error) {
	if tok == "" || tok == "*" || tok == "[*]" {
		return "", true, nil
	}
	host, err := parseForwardHost(tok, full, baseErr)
	return host, false, err
}

func parseForwardHost(tok, full string, baseErr error) (string, error) {
	if tok == "" || tok == "*" || tok == "[*]" || isUnixSocketToken(tok) || HasAnySpaceOrControl(tok) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", full))
	}
	if tok[0] == '[' {
		if len(tok) < 3 || tok[len(tok)-1] != ']' {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", full))
		}
		ch, err := netaddr.ParseCanonicalHost(tok)
		if err != nil || !ch.IsIPv6() {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", full))
		}
		return ch.String(), nil
	}
	return ParsePlainHostOrAlias(tok, full, baseErr)
}

func validateStreamLocalPath(path string, baseErr, percentErr error) error {
	if HasForbiddenControlChar(path) || strings.TrimSpace(path) == "" || len(path) > MaxTokenLen {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "socket_path"), domi18n.BoundStr("value", path))
	}
	if err := ValidateTemplateTokens(path, AllowedPathPercentTokens, true, percentErr); err != nil {
		return domi18n.WrapS(baseErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "StreamLocal"))
	}
	return nil
}

func splitBracketAwareColons(s, full string, baseErr error) ([]string, error) {
	var parts []string
	var cur strings.Builder
	inBracket := false
	for _, r := range s {
		switch r {
		case '[':
			if inBracket {
				return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
			}
			inBracket = cur.Len() == 0
			cur.WriteRune(r)
		case ']':
			if inBracket {
				inBracket = false
			} else if !isUnixSocketToken(cur.String()) {
				return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
			}
			cur.WriteRune(r)
		case ':':
			if !inBracket {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteRune(r)
		default:
			cur.WriteRune(r)
		}
	}
	if inBracket {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
	}
	parts = append(parts, cur.String())
	return mergeWindowsDriveParts(parts), nil
}

func mergeWindowsDriveParts(parts []string) []string {
	if len(parts) < 2 {
		return parts
	}
	out := make([]string, 0, len(parts))
	for i := 0; i < len(parts); i++ {
		if len(parts[i]) == 1 && isASCIILetter(parts[i][0]) && i+1 < len(parts) && len(parts[i+1]) > 0 && (parts[i+1][0] == '\\' || parts[i+1][0] == '/') {
			out = append(out, parts[i]+":"+parts[i+1])
			i++
		} else {
			out = append(out, parts[i])
		}
	}
	return out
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
