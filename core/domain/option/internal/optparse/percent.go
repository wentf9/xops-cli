package optparse

import (
	"crypto/sha1"
	"encoding/hex"
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// TokenInput 承载与 option.TokenContext 同构的显式 % token 展开输入。
type TokenInput struct {
	LocalHost    string
	TargetHost   string
	Port         uint16
	RemoteUser   string
	OriginalHost string
	LocalUser    string
	LocalUID     string
	HomeDir      string
	JumpHost     string
}

// ComputeConnectionHash 计算 OpenSSH ssh_config(5) 协议级 %C 40 位小写十六进制 SHA-1 哈希（SHA1(%l%h%p%r%j)）。
func ComputeConnectionHash(localHost, targetHost string, port uint16, user, jumpHost string, baseErr error) (string, error) {
	if localHost == "" || targetHost == "" || port == 0 || user == "" {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "localHost/targetHost/port/user"))
	}
	for _, s := range [4]string{localHost, targetHost, user, jumpHost} {
		if HasForbiddenControlChar(s) {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "percent_input"))
		}
	}
	h := sha1.New()
	for _, part := range [5]string{localHost, targetHost, strconv.FormatUint(uint64(port), 10), user, jumpHost} {
		_, _ = h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ExpandTokens 对 OpenSSH 模板执行确定性单遍 % token 展开；pathSafe 为 true 时阻断非 %d 令牌注入路径分隔符或目录穿越段。
func ExpandTokens(template string, ctx TokenInput, pathSafe bool, baseErr error) (string, error) {
	if ctx.Port == 0 || ctx.TargetHost == "" {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "port/target_host"))
	}
	for _, s := range [9]string{template, ctx.LocalHost, ctx.TargetHost, ctx.RemoteUser, ctx.OriginalHost, ctx.LocalUser, ctx.LocalUID, ctx.HomeDir, ctx.JumpHost} {
		if HasForbiddenControlChar(s) {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "token_context"))
		}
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
		val, err := resolvePercentToken(template[i+1], ctx, pathSafe, baseErr)
		if err != nil {
			return "", err
		}
		b.WriteString(val)
		i += 2
	}
	return b.String(), nil
}

func resolvePercentToken(tok byte, ctx TokenInput, pathSafe bool, baseErr error) (string, error) {
	switch tok {
	case '%':
		return "%", nil
	case 'p':
		return strconv.FormatUint(uint64(ctx.Port), 10), nil
	case 'd':
		if ctx.HomeDir == "" {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "home_dir"))
		}
		return ctx.HomeDir, nil
	case 'C':
		return ComputeConnectionHash(ctx.LocalHost, ctx.TargetHost, ctx.Port, effectiveRemoteUser(ctx), ctx.JumpHost, baseErr)
	default:
		val, ok := lookupStringPercentToken(tok, ctx)
		if !ok || (tok != 'j' && val == "") {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "token"), domi18n.BoundStr("value", "%"+string(tok)))
		}
		if pathSafe && val != "" && (strings.ContainsAny(val, `/\`) || val == "." || strings.Contains(val, "..")) {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", val), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonSepOrTraversal)))
		}
		return val, nil
	}
}

func lookupStringPercentToken(tok byte, ctx TokenInput) (string, bool) {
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

func effectiveRemoteUser(ctx TokenInput) string {
	if ctx.RemoteUser != "" {
		return ctx.RemoteUser
	}
	return ctx.LocalUser
}
