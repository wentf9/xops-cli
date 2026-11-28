package dial

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
)

// flattenAuthLeaves 递归展开任意深度的 inventory.AuthMethod（含 AuthComposite）为保序叶认证切片。
func flattenAuthLeaves(auth inventory.AuthMethod, out *[]inventory.AuthMethod) error {
	if auth == nil || !auth.IsValid() {
		return domi18n.WrapSentinel(ports.ErrAuthFailed, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "AuthMethod")))
	}
	switch v := auth.(type) {
	case *inventory.AuthPassword, *inventory.AuthPrivateKey, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
		*out = append(*out, v)
		return nil
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			if err := flattenAuthLeaves(sub, out); err != nil {
				return err
			}
		}
		return nil
	default:
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
	}
}

// filterAndOrderAuthLeaves 先按策略开关（Pubkey/Password/KbdInteractive 与 IdentityAgent=none）过滤叶认证，
// 再在显式声明 PreferredAuthentications 时仅保留允许的方法并按声明顺序稳定重排。
func filterAndOrderAuthLeaves(leaves []inventory.AuthMethod, tp plan.TransportPolicySpec) []inventory.AuthMethod {
	enabled := make([]inventory.AuthMethod, 0, len(leaves))
	for _, leaf := range leaves {
		if isAuthLeafEnabled(leaf, tp) {
			enabled = append(enabled, leaf)
		}
	}
	prefList, hasPref := tp.PreferredAuthentications().Get()
	if !hasPref || !prefList.IsValid() {
		return enabled
	}
	ordered := make([]inventory.AuthMethod, 0, len(enabled))
	for _, want := range prefList.Methods() {
		for _, leaf := range enabled {
			if sshAuthMethodName(leaf) == want {
				ordered = append(ordered, leaf)
			}
		}
	}
	return ordered
}

func isAuthLeafEnabled(leaf inventory.AuthMethod, tp plan.TransportPolicySpec) bool {
	switch leaf.(type) {
	case *inventory.AuthPrivateKey:
		return tp.PubkeyAuthentication()
	case *inventory.AuthAgent:
		return tp.PubkeyAuthentication() && !isIdentityAgentDisabled(tp.IdentityAgent())
	case *inventory.AuthPassword:
		return tp.PasswordAuthentication()
	case *inventory.AuthKeyboardInteractive:
		return tp.KbdInteractiveAuthentication()
	case *inventory.AuthComposite:
		return false
	default:
		return false
	}
}

func isIdentityAgentDisabled(opt algebraic.Option[option.IdentityAgentSpec]) bool {
	ia, ok := opt.Get()
	return ok && ia.IsDisabled()
}

func sshAuthMethodName(leaf inventory.AuthMethod) string {
	switch leaf.(type) {
	case *inventory.AuthPrivateKey, *inventory.AuthAgent:
		return "publickey"
	case *inventory.AuthPassword:
		return "password"
	case *inventory.AuthKeyboardInteractive:
		return "keyboard-interactive"
	case *inventory.AuthComposite:
		return ""
	default:
		return ""
	}
}

// resolveEffectiveAgentSpec 按 OpenSSH IdentityAgent 策略解析传入 SSHAgentPort 的目标规格：
//   - IdentityAgent=none -> 返回 disabled=true；
//   - IdentityAgent=SSH_AUTH_SOCK -> 透传 None[AgentSpec]（使用默认环境套接字）；
//   - IdentityAgent=$ENV -> 经 EnvPort 查询环境变量并解析为 AgentSpec（未设置时返回 ErrSignerUnavailable）；
//   - IdentityAgent=<path/template> -> 展开 ${ENV}、% 令牌与 ~/ 前缀后解析为 AgentSpec；
//   - 未设置 IdentityAgent 时原样沿用 AuthAgent.Spec()。
func (d *Dialer) resolveEffectiveAgentSpec(
	hop plan.HopSpec,
	authSpec algebraic.Option[inventory.AgentSpec],
) (algebraic.Option[inventory.AgentSpec], bool, error) {
	ia, hasIA := hop.Transport().IdentityAgent().Get()
	if !hasIA {
		return authSpec, false, nil
	}
	switch ia.Kind() {
	case option.IdentityAgentDisabled:
		return algebraic.None[inventory.AgentSpec](), true, nil
	case option.IdentityAgentSSHAuthSock:
		return algebraic.None[inventory.AgentSpec](), false, nil
	case option.IdentityAgentEnvVar:
		return d.resolveAgentEnvVar(ia.EnvVarName())
	case option.IdentityAgentPath:
		return d.resolveAgentPathSpec(hop, ia.String())
	default:
		return algebraic.None[inventory.AgentSpec](), false, domi18n.WrapSentinel(
			ports.ErrAuthFailed, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "identity_agent")),
		)
	}
}

func (d *Dialer) resolveAgentEnvVar(envName string) (algebraic.Option[inventory.AgentSpec], bool, error) {
	if d.env == nil {
		return algebraic.None[inventory.AgentSpec](), false, domi18n.EF(
			ports.ErrSignerUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "EnvPort"),
		)
	}
	val, ok := d.env.LookupEnv(envName)
	if !ok || strings.TrimSpace(val) == "" {
		return algebraic.None[inventory.AgentSpec](), false, domi18n.WrapSentinel(ports.ErrSignerUnavailable, ports.ErrNotFound)
	}
	spec, err := inventory.ParseAgentSpec(val)
	if err != nil {
		return algebraic.None[inventory.AgentSpec](), false, domi18n.WrapSentinel(ports.ErrAuthFailed, err)
	}
	return algebraic.Some(spec), false, nil
}

func (d *Dialer) resolveAgentPathSpec(hop plan.HopSpec, raw string) (algebraic.Option[inventory.AgentSpec], bool, error) {
	expanded, err := d.expandIdentityAgentPath(hop, raw)
	if err != nil {
		return algebraic.None[inventory.AgentSpec](), false, err
	}
	spec, err := inventory.ParseAgentSpec(expanded)
	if err != nil {
		return algebraic.None[inventory.AgentSpec](), false, domi18n.WrapSentinel(ports.ErrAuthFailed, err)
	}
	return algebraic.Some(spec), false, nil
}

func (d *Dialer) expandIdentityAgentPath(hop plan.HopSpec, raw string) (string, error) {
	out, err := d.expandAgentBraceEnv(raw)
	if err != nil {
		return "", err
	}
	out, err = d.expandAgentPercentTokens(hop, raw, out)
	if err != nil {
		return "", err
	}
	return d.expandAgentTildePrefix(out)
}

func (d *Dialer) expandAgentPercentTokens(hop plan.HopSpec, raw, current string) (string, error) {
	if !strings.ContainsRune(current, '%') {
		return current, nil
	}
	hasTilde := strings.HasPrefix(current, "~/") || strings.HasPrefix(current, `~\`)
	target := current
	if hasTilde {
		target = current[2:]
	}
	expanded, err := option.ExpandPathTokens(target, d.buildHopTokenContext(hop))
	if err != nil {
		return "", domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyCommonPathTemplateFailed, domi18n.BoundStr("target", raw))
	}
	if hasTilde {
		return "~/" + expanded, nil
	}
	return expanded, nil
}

func (d *Dialer) expandAgentTildePrefix(current string) (string, error) {
	if !strings.HasPrefix(current, "~/") && !strings.HasPrefix(current, `~\`) {
		return current, nil
	}
	if d.env == nil {
		return "", domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "EnvPort"))
	}
	id, err := d.env.LookupLocalIdentity()
	if err != nil {
		return "", domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerResolveHomeFailed)
	}
	return strings.TrimRight(id.HomeDir(), `/\`) + "/" + current[2:], nil
}

// expandAgentBraceEnv 按 OpenSSH IdentityAgent 路径模板语法展开 ${ENV} 引用；
// 未配置 EnvPort 或引用变量未设置时返回 ErrSignerUnavailable，确保组合认证安全回退。
func (d *Dialer) expandAgentBraceEnv(raw string) (string, error) {
	if !strings.Contains(raw, "${") {
		return raw, nil
	}
	if d.env == nil {
		return "", domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "EnvPort"))
	}
	var b strings.Builder
	b.Grow(len(raw) + 16)
	for i := 0; i < len(raw); {
		idx := strings.Index(raw[i:], "${")
		if idx < 0 {
			b.WriteString(raw[i:])
			break
		}
		b.WriteString(raw[i : i+idx])
		nameStart := i + idx + 2
		endRel := strings.IndexByte(raw[nameStart:], '}')
		if endRel <= 0 {
			return "", domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonPathTemplateFailed, domi18n.BoundStr("target", raw))
		}
		envName := raw[nameStart : nameStart+endRel]
		val, ok := d.env.LookupEnv(envName)
		if !ok || strings.TrimSpace(val) == "" {
			return "", domi18n.WrapSentinel(ports.ErrSignerUnavailable, ports.ErrNotFound)
		}
		b.WriteString(val)
		i = nameStart + endRel + 1
	}
	return b.String(), nil
}
