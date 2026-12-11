// Package targetparse 提供纯无状态的 SSH 目标字符串解析与 ProxyJump 选项投影。
package targetparse

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

const maxRawTargetBytes = 512

type ParsedTarget struct {
	User     algebraic.Option[option.Username]
	OrigHost option.OriginalHostSpec
	Port     algebraic.Option[uint16]
}

func (p ParsedTarget) InlineLayer() option.OptionLayer {
	layer := option.UnsetOptionLayer()
	if u, ok := p.User.Get(); ok {
		layer = layer.WithUser(u)
	}
	if port, ok := p.Port.Get(); ok {
		layer = layer.WithPort(port)
	}
	return layer
}

func ParseSpec(raw string, invalidErr error) (ParsedTarget, error) {
	return ParseSpecWithManaged(raw, nil, invalidErr)
}

func ParseSpecWithManaged(raw string, isManagedSymbol func(string) bool, invalidErr error) (ParsedTarget, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxRawTargetBytes || hasForbiddenTargetChars(raw) || strings.ContainsFunc(trimmed, unicode.IsSpace) {
		return ParsedTarget{}, domi18n.EF(
			invalidErr,
			domi18n.KeyUCInvTargetMalformed,
			domi18n.BoundStr("target", raw),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCInvTargetReasonBadChars)),
		)
	}
	userOpt, hostPart, err := splitTargetUser(trimmed, invalidErr)
	var origHost option.OriginalHostSpec
	var portOpt algebraic.Option[uint16]
	if err == nil {
		origHost, portOpt, err = parseTargetHostPort(hostPart, trimmed, isManagedSymbol, invalidErr)
	}
	return ParsedTarget{User: userOpt, OrigHost: origHost, Port: portOpt}, err
}

func ParseHopSpec(h option.HopTarget, invalidErr error) (pt ParsedTarget, err error) {
	if !h.IsValid() {
		return pt, domi18n.EF(invalidErr, domi18n.KeyUCInvJumpHopInvalid)
	}
	if h.User() != "" {
		u, uErr := option.ParseUsername(h.User())
		if uErr != nil {
			return pt, domi18n.WrapS(invalidErr, uErr, domi18n.KeyUCInvJumpUserInvalid)
		}
		pt.User = algebraic.Some(u)
	}
	if pt.OrigHost, err = option.ParseOriginalHost(h.Host()); err != nil {
		return ParsedTarget{}, domi18n.WrapS(invalidErr, err, domi18n.KeyUCInvJumpHostInvalid, domi18n.BoundStr("host", h.Host()))
	}
	if p, ok := h.Port(); ok {
		pt.Port = algebraic.Some(p)
	}
	return pt, nil
}

func splitTargetUser(trimmed string, invalidErr error) (algebraic.Option[option.Username], string, error) {
	userPart, hostPart, hasAt := strings.Cut(trimmed, "@")
	if !hasAt {
		return algebraic.None[option.Username](), trimmed, nil
	}
	if userPart == "" || hostPart == "" || strings.ContainsRune(hostPart, '@') {
		return algebraic.None[option.Username](), "", domi18n.EF(
			invalidErr,
			domi18n.KeyUCInvTargetMalformed,
			domi18n.BoundStr("target", trimmed),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCInvTargetReasonBadAt)),
		)
	}
	u, err := option.ParseUsername(userPart)
	if err != nil {
		return algebraic.None[option.Username](), "", domi18n.WrapSentinel(invalidErr, err)
	}
	return algebraic.Some(u), hostPart, nil
}

func parseIPv6OriginalHost(raw, full string, reasonID domi18n.MessageID, invalidErr error) (z option.OriginalHostSpec, err error) {
	ch, err := netaddr.ParseCanonicalHost(raw)
	if err != nil || !ch.IsIPv6() {
		return z, domi18n.EF(invalidErr, domi18n.KeyUCInvTargetMalformed, domi18n.BoundStr("target", full), domi18n.Msg("reason", domi18n.NewMessage(reasonID)))
	}
	orig, oErr := option.OriginalHostFromCanonical(ch)
	if oErr != nil {
		return z, domi18n.WrapSentinel(invalidErr, oErr)
	}
	return orig, nil
}

func parseTargetHostPort(hostPart, full string, isManagedSymbol func(string) bool, invalidErr error) (z option.OriginalHostSpec, nonePort algebraic.Option[uint16], err error) {
	switch {
	case hostPart == "":
		return z, nonePort, domi18n.EF(
			invalidErr,
			domi18n.KeyUCInvTargetMalformed,
			domi18n.BoundStr("target", full),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCInvTargetReasonMissingHost)),
		)
	case hostPart[0] == '[':
		return parseBracketedTargetHostPort(hostPart, full, invalidErr)
	case strings.ContainsAny(hostPart, "[]"):
		return z, nonePort, domi18n.EF(
			invalidErr,
			domi18n.KeyUCInvTargetMalformed,
			domi18n.BoundStr("target", full),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCInvTargetReasonBadBrackets)),
		)
	}
	switch strings.Count(hostPart, ":") {
	case 0:
		orig, err := parseOriginalHostOrManaged(hostPart, isManagedSymbol)
		if err != nil {
			return z, nonePort, domi18n.WrapSentinel(invalidErr, err)
		}
		return orig, nonePort, nil
	case 1:
		h, pStr, _ := strings.Cut(hostPart, ":")
		orig, err := parseOriginalHostOrManaged(h, isManagedSymbol)
		var p uint16
		if err == nil {
			p, err = netaddr.ParsePort(pStr)
		}
		if err != nil {
			return z, nonePort, domi18n.WrapSentinel(invalidErr, err)
		}
		return orig, algebraic.Some(p), nil
	default:
		orig, err := parseIPv6OriginalHost(hostPart, full, domi18n.KeyUCInvTargetReasonNotIPv6HP, invalidErr)
		return orig, nonePort, err
	}
}

func parseOriginalHostOrManaged(raw string, isManagedSymbol func(string) bool) (option.OriginalHostSpec, error) {
	orig, err := option.ParseOriginalHost(raw)
	if err == nil {
		return orig, nil
	}
	if isManagedSymbol != nil && isManagedSymbol(raw) {
		return option.ParseManagedOriginalHost(raw)
	}
	return orig, err
}

func parseBracketedTargetHostPort(hostPart, full string, invalidErr error) (z option.OriginalHostSpec, nonePort algebraic.Option[uint16], err error) {
	closeIdx := strings.IndexByte(hostPart, ']')
	if closeIdx < 2 {
		return z, nonePort, domi18n.EF(
			invalidErr,
			domi18n.KeyUCInvTargetMalformed,
			domi18n.BoundStr("target", full),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCInvTargetReasonMalBrackets)),
		)
	}
	orig, err := parseIPv6OriginalHost(hostPart[:closeIdx+1], full, domi18n.KeyUCInvTargetReasonNotIPv6Brkt, invalidErr)
	if err != nil {
		return z, nonePort, err
	}
	rest := hostPart[closeIdx+1:]
	if rest == "" {
		return orig, nonePort, nil
	}
	if rest[0] != ':' {
		return z, nonePort, domi18n.EF(
			invalidErr,
			domi18n.KeyUCInvTargetMalformed,
			domi18n.BoundStr("target", full),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCInvTargetReasonBadSuffix)),
		)
	}
	p, err := netaddr.ParsePort(rest[1:])
	if err != nil {
		return z, nonePort, domi18n.WrapSentinel(invalidErr, err)
	}
	return orig, algebraic.Some(p), nil
}

func hasForbiddenTargetChars(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
	})
}

func ExtractCLIJumpPolicy(cli option.OptionLayer) option.OptionLayer {
	out := option.UnsetOptionLayer().WithUserKnownHostsFiles(cli.UserKnownHostsFiles()).WithGlobalKnownHostsFiles(cli.GlobalKnownHostsFiles()).
		WithCiphers(cli.Ciphers()).WithMACs(cli.MACs()).WithKexAlgorithms(cli.KexAlgorithms()).WithHostKeyAlgorithms(cli.HostKeyAlgorithms())
	if v, ok := cli.AddressFamily().Get(); ok {
		out = out.WithAddressFamily(v)
	}
	if v, ok := cli.TCPKeepAlive().Get(); ok {
		out = out.WithTCPKeepAlive(v)
	}
	if v, ok := cli.BatchMode().Get(); ok {
		out = out.WithBatchMode(v)
	}
	if v, ok := cli.StrictHostKeyChecking().Get(); ok {
		out = out.WithStrictHostKeyChecking(v)
	}
	if v, ok := cli.HashKnownHosts().Get(); ok {
		out = out.WithHashKnownHosts(v)
	}
	if v, ok := cli.VerifyHostKeyDNS().Get(); ok {
		out = out.WithVerifyHostKeyDNS(v)
	}
	if v, ok := cli.ConnectTimeout().Get(); ok {
		out = out.WithConnectTimeout(v)
	}
	return out
}

func NormalizeNonPersistedNodeLabel(origHost option.OriginalHostSpec) string {
	if ch, ok := origHost.CanonicalHost(); ok && ch.IsDNS() {
		return ch.String()
	}
	return origHost.String()
}

func ExtractCLIJumpAuthFallback(cli option.OptionLayer) option.OptionLayer {
	out := option.UnsetOptionLayer().WithIdentityFiles(cli.IdentityFiles()).WithCertificateFiles(cli.CertificateFiles())
	if v, ok := cli.IdentitiesOnly().Get(); ok {
		out = out.WithIdentitiesOnly(v)
	}
	return out
}
