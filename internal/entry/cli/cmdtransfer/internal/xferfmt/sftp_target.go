package xferfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func SplitSFTPTargetSpec(raw string) (targetSpec, initialDir string, err error) {
	trimmed := strings.TrimSpace(raw)
	nsPrefix, body := stripSFTPNamespacePrefix(trimmed)
	userPrefix, afterUser := SplitSFTPUserPrefix(body)
	if afterUser == "" {
		return "", "", InvalidTargetErr(trimmed)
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

func SplitSFTPUserPrefix(body string) (userPrefix, afterUser string) {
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
		return "", "", InvalidTargetErr(raw)
	}
	bracketHost := afterUser[:closeIdx+1]
	ch, err := netaddr.ParseCanonicalHost(bracketHost)
	if err != nil || !ch.IsIPv6() {
		return "", "", InvalidTargetErr(raw)
	}
	tail := afterUser[closeIdx+1:]
	if tail == "" {
		return raw, "", nil
	}
	if !strings.HasPrefix(tail, ":") {
		return "", "", InvalidTargetErr(raw)
	}
	return splitSFTPPortOrDir(raw, prefix+bracketHost, tail[1:])
}

func splitSFTPUnbracketedTarget(raw, prefix, afterUser string) (string, string, error) {
	if ParseUnbracketedIPv6Opt(afterUser).IsSome() {
		return raw, "", nil
	}
	if err := RejectUnbracketedIPv6Prefix(raw, afterUser); err != nil {
		return "", "", err
	}
	host, afterColon, hasColon := strings.Cut(afterUser, ":")
	if !hasColon {
		if strings.ContainsAny(afterUser, "[]") {
			return "", "", InvalidTargetErr(raw)
		}
		return raw, "", nil
	}
	if host == "" || strings.ContainsAny(host, "[]") {
		return "", "", InvalidTargetErr(raw)
	}
	return splitSFTPPortOrDir(raw, prefix+host, afterColon)
}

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
		return baseTarget + ":" + first, NonEmptySFTPDir(dir), nil
	}
	return baseTarget, afterColon, nil
}

func ParseUnbracketedIPv6Opt(s string) algebraic.Option[netaddr.CanonicalHost] {
	if s == "" || strings.ContainsAny(s, "[]") {
		return algebraic.None[netaddr.CanonicalHost]()
	}
	ch, err := netaddr.ParseCanonicalHost(s)
	if err != nil || !ch.IsIPv6() {
		return algebraic.None[netaddr.CanonicalHost]()
	}
	return algebraic.Some(ch)
}

func RejectUnbracketedIPv6Prefix(raw, afterUser string) error {
	for i := 1; i < len(afterUser); i++ {
		ch := afterUser[i]
		if ch != ':' && ch != '/' {
			continue
		}
		if ParseUnbracketedIPv6Opt(afterUser[:i]).IsSome() {
			return InvalidTargetErr(raw)
		}
		if ch == ':' && ParseUnbracketedIPv6Opt(afterUser[:i+1]).IsSome() {
			return InvalidTargetErr(raw)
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

func InvalidTargetErr(raw string) error {
	return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "target"), i18n.BoundStr("value", raw))
}

func NonEmptySFTPDir(dir string) string {
	if dir == "" {
		return "."
	}
	return dir
}
