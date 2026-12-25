package option

import (
	"crypto/sha1"
	"encoding/hex"
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

func ComputePercentC(localHost, targetHost string, port uint16, user string) (string, error) {
	return ComputeConnectionHash(localHost, targetHost, port, user, "")
}

func ComputeConnectionHash(localHost, targetHost string, port uint16, user, jumpHost string) (string, error) {
	return computeConnectionHash(localHost, targetHost, port, user, jumpHost, ErrInvalidPercentInput)
}

func computeConnectionHash(localHost, targetHost string, port uint16, user, jumpHost string, baseErr error) (string, error) {
	if localHost == "" || targetHost == "" || port == 0 || user == "" {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "localHost/targetHost/port/user"))
	}
	for _, s := range [4]string{localHost, targetHost, user, jumpHost} {
		if hasForbiddenControlChar(s) {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "percent_input"))
		}
	}
	h := sha1.New()
	for _, part := range [5]string{localHost, targetHost, strconv.FormatUint(uint64(port), 10), user, jumpHost} {
		_, _ = h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func ExpandTokens(template string, ctx TokenContext) (string, error) {
	return expandTokens(template, ctx, false, ErrInvalidPercentInput)
}

func ExpandPathTokens(template string, ctx TokenContext) (string, error) {
	return expandTokens(template, ctx, true, ErrInvalidPercentInput)
}

func expandTokens(template string, ctx TokenContext, pathSafe bool, baseErr error) (string, error) {
	if err := validateTokenContext(ctx, baseErr); err != nil {
		return "", err
	}
	if hasForbiddenControlChar(template) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "token_context"))
	}
	var b strings.Builder
	b.Grow(len(template) + 32)
	for i := 0; i < len(template); {
		if template[i] != '%' {
			b.WriteByte(template[i])
			i++
			continue
		}
		if i+1 >= len(template) {
			return "", domi18n.EF(baseErr, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "percent_template"))
		}
		val, err := resolvePercentToken(template[i+1], ctx, pathSafe, false, baseErr)
		if err != nil {
			return "", err
		}
		b.WriteString(val)
		i += 2
	}
	return b.String(), nil
}

func validateTokenContext(ctx TokenContext, baseErr error) error {
	if ctx.Port == 0 || ctx.TargetHost == "" {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "port/target_host"))
	}
	for _, s := range [9]string{ctx.LocalHost, ctx.TargetHost, ctx.RemoteUser, ctx.OriginalHost, ctx.LocalUser, ctx.LocalUID, ctx.HomeDir, ctx.JumpHost, ctx.TunnelDevice} {
		if hasForbiddenControlChar(s) {
			return domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "token_context"))
		}
	}
	return nil
}

func resolvePercentToken(tok byte, ctx TokenContext, pathSafe, allowTunnel bool, baseErr error) (string, error) {
	switch tok {
	case '%':
		return "%", nil
	case 'p':
		return strconv.FormatUint(uint64(ctx.Port), 10), nil
	case 'd':
		if ctx.HomeDir == "" {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "home_dir"))
		}
		if pathSafe && hasDotDotPathSegment(ctx.HomeDir) {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", ctx.HomeDir), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonSepOrTraversal)))
		}
		return ctx.HomeDir, nil
	case 'C':
		return computeConnectionHash(ctx.LocalHost, ctx.TargetHost, ctx.Port, effectiveRemoteUser(ctx), ctx.JumpHost, baseErr)
	case 'T':
		if !allowTunnel {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "token"), domi18n.Str("value", "%T"))
		}
		if ctx.TunnelDevice == "" {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "tunnel_device"))
		}
		return ctx.TunnelDevice, nil
	default:
		val, ok := lookupStringPercentToken(tok, ctx)
		if !ok || (tok != 'j' && val == "") {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "token"), domi18n.BoundStr("value", "%"+string(tok)))
		}
		if pathSafe && val != "" {
			if err := validatePathTokenValue(tok, val, baseErr); err != nil {
				return "", err
			}
		}
		return val, nil
	}
}

func hasDotDotPathSegment(p string) bool {
	for start := 0; start <= len(p); {
		end := strings.IndexAny(p[start:], `/\`)
		if end < 0 {
			return p[start:] == ".."
		}
		if p[start:start+end] == ".." {
			return true
		}
		start += end + 1
	}
	return false
}

func validatePathTokenValue(tok byte, val string, baseErr error) error {
	forbidden := func() error {
		return domi18n.EF(baseErr, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", val), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonSepOrTraversal)))
	}
	if strings.ContainsAny(val, `/\`) || val == "." || strings.Contains(val, "..") {
		return forbidden()
	}
	if tok != 'h' && tok != 'n' && tok != 'j' {
		if strings.ContainsRune(val, ':') {
			return forbidden()
		}
		return nil
	}
	if hasWindowsDrivePrefix(val) {
		ch, err := netaddr.ParseCanonicalHost(val)
		if err != nil || !ch.IsIPv6() {
			return forbidden()
		}
	}
	return nil
}

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func lookupStringPercentToken(tok byte, ctx TokenContext) (string, bool) {
	shortLocal, _, _ := strings.Cut(ctx.LocalHost, ".")
	orig := ctx.OriginalHost
	if orig == "" {
		orig = ctx.TargetHost
	}
	v, ok := map[byte]string{
		'h': ctx.TargetHost, 'r': effectiveRemoteUser(ctx), 'n': orig,
		'u': ctx.LocalUser, 'l': ctx.LocalHost, 'L': shortLocal, 'i': ctx.LocalUID, 'j': ctx.JumpHost,
	}[tok]
	return v, ok
}

func effectiveRemoteUser(ctx TokenContext) string {
	if ctx.RemoteUser != "" {
		return ctx.RemoteUser
	}
	return ctx.LocalUser
}

func ParseProxyCommandTemplate(c SanitizedCmd) (CommandTemplate, error) {
	return parseProxyCommandTemplateRaw(c.String())
}
func ParseLocalCommandTemplate(c SanitizedCmd) (CommandTemplate, error) {
	return parseLocalCommandTemplateRaw(c.String())
}
func ExpandProxyCommand(c SanitizedCmd, ctx TokenContext, env func(string) (string, bool)) ([]string, error) {
	return expandProxyCommandRaw(c.String(), ctx, env)
}
func ExpandLocalCommand(c SanitizedCmd, ctx TokenContext, env func(string) (string, bool)) ([]string, error) {
	return expandLocalCommandRaw(c.String(), ctx, env)
}
