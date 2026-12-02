package cmdtransfer

import (
	"net/netip"
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// splitSFTPTargetSpec 通过自左向右词法扫描区分交互式 `xops sftp` 目标规格与可选远端初始目录：
//  1. 剥离可选显式命名空间前缀（`managed:` / `openssh:`）与可选 `user@` 前缀；
//  2. 自左向右解析主机与可选 `:port`：
//     - 方括号 IPv6：`[ipv6]`、`[ipv6]:port`、`[ipv6]:<dir>`、`[ipv6]:port:<dir>`（目录自身允许含 `:`）；
//     - 纯无括号 IPv6 字面量（`fe80::1`、`fe80::1%eth0`）保持原样，无初始目录；
//     - 无括号 IPv6 后跟 `:` 与路径（如 `fe80::1:/tmp`、`::1:/tmp`）以 ErrUsage 拒绝，要求改用方括号写法；
//     - 主机名 / IPv4：`host`、`host:port` 为纯目标；`host:` 规约为 `.`；`host:port:<dir>`（如 `web:2222:/tmp/backup:2026`、
//     `web:2222:logs`）拆为 `host:port` 与 `<dir>`；其余 `host:<dir>`（如 `user@host:/tmp/backup:2026`、`a:/tmp`）拆为 `host` 与 `<dir>`。
func splitSFTPTargetSpec(raw string) (targetSpec, initialDir string, err error) {
	trimmed := strings.TrimSpace(raw)
	nsPrefix, body := stripSFTPNamespacePrefix(trimmed)
	userPrefix, afterUser := splitSFTPUserPrefix(body)
	prefix := nsPrefix + userPrefix
	if strings.HasPrefix(afterUser, "[") {
		return splitSFTPBracketedTarget(trimmed, prefix, afterUser)
	}
	return splitSFTPUnbracketedTarget(trimmed, prefix, afterUser)
}

func stripSFTPNamespacePrefix(s string) (prefix, body string) {
	switch {
	case strings.HasPrefix(s, "managed:"):
		return "managed:", s[len("managed:"):]
	case strings.HasPrefix(s, "openssh:"):
		return "openssh:", s[len("openssh:"):]
	default:
		return "", s
	}
}

func splitSFTPUserPrefix(body string) (userPrefix, afterUser string) {
	scanEnd := len(body)
	for i := range len(body) {
		if body[i] == ':' || body[i] == '/' || body[i] == '[' {
			scanEnd = i
			break
		}
	}
	at := strings.LastIndexByte(body[:scanEnd], '@')
	if at < 0 {
		return "", body
	}
	return body[:at+1], body[at+1:]
}

func splitSFTPBracketedTarget(raw, prefix, afterUser string) (string, string, error) {
	closeIdx := strings.IndexByte(afterUser, ']')
	if closeIdx < 0 {
		return raw, "", nil
	}
	bracketHost := afterUser[:closeIdx+1]
	tail := afterUser[closeIdx+1:]
	if tail == "" || !strings.HasPrefix(tail, ":") {
		return raw, "", nil
	}
	afterColon := tail[1:]
	if afterColon == "" {
		return prefix + bracketHost, ".", nil
	}
	if isValidPortDecimal(afterColon) {
		return raw, "", nil
	}
	if port, dir, hasSecond := strings.Cut(afterColon, ":"); hasSecond && isValidPortDecimal(port) {
		return prefix + bracketHost + ":" + port, nonEmptySFTPDir(dir), nil
	}
	return prefix + bracketHost, afterColon, nil
}

func splitSFTPUnbracketedTarget(raw, prefix, afterUser string) (string, string, error) {
	if addr, err := netip.ParseAddr(afterUser); err == nil && !strings.ContainsAny(addr.Zone(), ":/") {
		return raw, "", nil
	}
	host, afterColon, hasColon := strings.Cut(afterUser, ":")
	if !hasColon {
		return raw, "", nil
	}
	if err := rejectUnbracketedIPv6WithPath(raw, afterUser, host, afterColon); err != nil {
		return "", "", err
	}
	if host == "" {
		return raw, "", nil
	}
	if afterColon == "" {
		return prefix + host, ".", nil
	}
	if isValidPortDecimal(afterColon) {
		return raw, "", nil
	}
	if port, dir, hasSecond := strings.Cut(afterColon, ":"); hasSecond && isValidPortDecimal(port) {
		return prefix + host + ":" + port, nonEmptySFTPDir(dir), nil
	}
	return prefix + host, afterColon, nil
}

// rejectUnbracketedIPv6WithPath 检测 s 是否以未加方括号的 IPv6 地址（含可选 %zone）开头并紧跟 ':' 余串、
// 以 "::" 开头或十六进制段紧跟 "::"，用于 fail-closed 拦截无括号 IPv6 与远端路径混写的歧义输入。
func rejectUnbracketedIPv6WithPath(raw, afterUser, host, afterColon string) error {
	invalidErr := i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "target"), i18n.BoundStr("value", raw))
	if strings.HasPrefix(afterUser, "::") || (isHexGroup(host) && strings.HasPrefix(afterColon, ":")) {
		return invalidErr
	}
	for i := 1; i < len(afterUser); i++ {
		if afterUser[i] != ':' {
			continue
		}
		if addr, err := netip.ParseAddr(afterUser[:i]); err == nil && addr.Is6() {
			return invalidErr
		}
	}
	return nil
}

func isHexGroup(s string) bool {
	if len(s) == 0 || len(s) > 4 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func isValidPortDecimal(s string) bool {
	if len(s) == 0 || len(s) > 5 || s[0] == '0' {
		return false
	}
	v := 0
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		v = v*10 + int(s[i]-'0')
	}
	return v >= 1 && v <= 65535
}

func nonEmptySFTPDir(dir string) string {
	if dir == "" {
		return "."
	}
	return dir
}
