package cmdtransfer

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// splitSFTPTargetSpec 通过无歧义 LL(1) 自左向右文法区分交互式 `xops sftp` 目标规格与可选远端初始目录：
//  1. 剥离可选显式命名空间前缀（`managed:`）与可选 `user@` 前缀，空主机立即以 ErrUsage 失败关闭；
//  2. 方括号主机强制校验闭合 `]` 且内部为合法 IPv6（拒绝 `[10.0.0.1]:/tmp`、`[web]:/tmp`、`[::1`、`[::1]/tmp`），
//     支持 `[ipv6]`、`[ipv6]:port`、`[ipv6]:<dir>`、`[ipv6]:port:<dir>`（目录自身允许含 `:`）；
//  3. 无方括号主机优先放行完整合法裸 IPv6 字面量（`2001:db8::1`、`fe80::1%eth0`），否则扫描 `:` 与 `/` 双分隔符前缀
//     拦截一切无括号 IPv6 与路径/端口混写（如 `2001:db8::/tmp`、`2001:db8::1/tmp`、`2001:db8::1%eth0/tmp`、`2001:db8::logs`、`fe80::1:/tmp`）；
//  4. 端口与目录切分统一经 splitSFTPPortOrDir：首个冒号后若首段全为 ASCII 数字则必经 netaddr.ParsePort 严格校验，
//     非法数字端口（`:0`、`:022`、`:65536`、`:99999`）立即返回 ErrUsage，绝不回退为远端目录静默连接默认 22 端口；
//     纯数字相对目录可通过 `web:./0` 或显式端口 `web:22:0` 无歧义表达。
func splitSFTPTargetSpec(raw string) (targetSpec, initialDir string, err error) {
	trimmed := strings.TrimSpace(raw)
	nsPrefix, body := stripSFTPNamespacePrefix(trimmed)
	userPrefix, afterUser := splitSFTPUserPrefix(body)
	if afterUser == "" {
		return "", "", invalidTargetErr(trimmed)
	}
	prefix := nsPrefix + userPrefix
	if strings.HasPrefix(afterUser, "[") {
		return splitSFTPBracketedTarget(trimmed, prefix, afterUser)
	}
	return splitSFTPUnbracketedTarget(trimmed, prefix, afterUser)
}

func stripSFTPNamespacePrefix(s string) (prefix, body string) {
	if rest, ok := strings.CutPrefix(s, "managed:"); ok {
		return "managed:", rest
	}
	return "", s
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
		return "", "", invalidTargetErr(raw)
	}
	bracketHost := afterUser[:closeIdx+1]
	ch, err := netaddr.ParseCanonicalHost(bracketHost)
	if err != nil || !ch.IsIPv6() {
		return "", "", invalidTargetErr(raw)
	}
	tail := afterUser[closeIdx+1:]
	if tail == "" {
		return raw, "", nil
	}
	if !strings.HasPrefix(tail, ":") {
		return "", "", invalidTargetErr(raw)
	}
	return splitSFTPPortOrDir(raw, prefix+bracketHost, tail[1:])
}

func splitSFTPUnbracketedTarget(raw, prefix, afterUser string) (string, string, error) {
	if parseUnbracketedIPv6Opt(afterUser).IsSome() {
		return raw, "", nil
	}
	if err := rejectUnbracketedIPv6Prefix(raw, afterUser); err != nil {
		return "", "", err
	}
	host, afterColon, hasColon := strings.Cut(afterUser, ":")
	if !hasColon {
		if strings.ContainsAny(afterUser, "[]") {
			return "", "", invalidTargetErr(raw)
		}
		return raw, "", nil
	}
	if host == "" || strings.ContainsAny(host, "[]") {
		return "", "", invalidTargetErr(raw)
	}
	return splitSFTPPortOrDir(raw, prefix+host, afterColon)
}

// splitSFTPPortOrDir 统一解析主机后首个冒号之后的端口与可选初始目录：
//   - 空余串（如 `web:`、`[::1]:`）规约为远端家目录 `.`；
//   - 无论是否存在第二冒号，只要首段全为 ASCII 数字即按端口语法经 netaddr.ParsePort 严格校验，失败立即返 ErrUsage；
//   - 其余情形保留原始余串作为远端初始目录（允许目录内含冒号或相对路径 `./0`）。
func splitSFTPPortOrDir(raw, baseTarget, afterColon string) (string, string, error) {
	if afterColon == "" {
		return baseTarget, ".", nil
	}
	first, dir, hasSecond := strings.Cut(afterColon, ":")
	if isAllASCIIDigits(first) {
		if _, err := netaddr.ParsePort(first); err != nil {
			return "", "", i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "target"), i18n.BoundStr("value", raw))
		}
		if !hasSecond {
			return baseTarget + ":" + first, "", nil
		}
		return baseTarget + ":" + first, nonEmptySFTPDir(dir), nil
	}
	return baseTarget, afterColon, nil
}

// parseUnbracketedIPv6Opt 尝试将无方括号字符串经 netaddr.ParseCanonicalHost 解析为合法 IPv6 主机；
// 含方括号、解析失败或非 IPv6（IPv4/DNS）一律返回 None（避免返回 bool 触发 failclosed 局部错误吞噬告警）。
func parseUnbracketedIPv6Opt(s string) algebraic.Option[netaddr.CanonicalHost] {
	if s == "" || strings.ContainsAny(s, "[]") {
		return algebraic.None[netaddr.CanonicalHost]()
	}
	ch, err := netaddr.ParseCanonicalHost(s)
	if err != nil || !ch.IsIPv6() {
		return algebraic.None[netaddr.CanonicalHost]()
	}
	return algebraic.Some(ch)
}

// rejectUnbracketedIPv6Prefix 扫描 afterUser 中每个 ':' 与 '/' 分隔位置的前缀：
// 同时检验 afterUser[:i] 与 ':' 位置处的 afterUser[:i+1]，以完整覆盖 `2001:db8::/tmp`、`2001:db8::1/tmp`、
// `2001:db8::1%eth0/tmp`、`2001:db8::logs`、`fe80::1:/tmp` 等所有无括号 IPv6+路径/端口变体，
// 同时对 `web:2222:/tmp/backup:2026`、`cafe:2222:/tmp`、`a:/tmp` 零误杀。
func rejectUnbracketedIPv6Prefix(raw, afterUser string) error {
	for i := 1; i < len(afterUser); i++ {
		ch := afterUser[i]
		if ch != ':' && ch != '/' {
			continue
		}
		if parseUnbracketedIPv6Opt(afterUser[:i]).IsSome() {
			return invalidTargetErr(raw)
		}
		if ch == ':' && parseUnbracketedIPv6Opt(afterUser[:i+1]).IsSome() {
			return invalidTargetErr(raw)
		}
	}
	return nil
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func invalidTargetErr(raw string) error {
	return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "target"), i18n.BoundStr("value", raw))
}

func nonEmptySFTPDir(dir string) string {
	if dir == "" {
		return "."
	}
	return dir
}
