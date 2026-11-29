package invresolve

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

// CompileHopAuth 依据已求解的 EffectivePolicy 编译单跳零明文封闭 inventory.AuthMethod：
//   - 若显式传入 explicit 认证方式，则直接使用；
//   - 严格遵守 IdentityFile=none（禁止回退默认 ~/.ssh/id_*，INV-D1）；
//   - 按 ADR-019 B1 在 PubkeyAuthentication && !IdentityAgent=none 下编译 AuthAgent：
//     IdentitiesOnly=yes 且存在显式/默认私钥或证书候选时保留带 IdentitiesOnly=true 标志的 AuthAgent，
//     并将非禁用 IdentityAgent 规格映射至 AgentSpec；IdentitiesOnly=yes 且零候选密钥/证书时不编译空 Agent；
//   - 严格遵守 BatchMode=yes（禁用交互式 Keyboard-Interactive 与惰性口令回退）；
//   - 在 !BatchMode && PasswordAuthentication 下始终于尾部追加惰性 AuthPassword(None)，仅在前序方式全部失败时触发口令提示；
//   - 自动展开 IdentityFile / CertificateFile 中的 OpenSSH % 占位符与 ${ENV} 引用。
func CompileHopAuth(policy option.EffectivePolicy, user option.Username, env ports.EnvPort, explicit inventory.AuthMethod) (inventory.AuthMethod, error) {
	if explicit != nil {
		if !explicit.IsValid() {
			return nil, domi18n.WrapSentinel(ErrNoAuthMethod, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExplicitAuth")))
		}
		return explicit, nil
	}
	tc := buildTokenContext(policy, user, env)
	certs, err := expandOptionPaths(policy.CertificateFiles(), "CertificateFile", tc, env, inventory.ParseCertPathSpec)
	var privKey, agentAuth, kiAuth, pwAuth inventory.AuthMethod
	if err == nil && policy.PubkeyAuthentication() {
		privKey, err = compilePrivateKeyAuth(policy.IdentityFiles(), certs, tc, env)
	}
	if err == nil && policy.PubkeyAuthentication() {
		agentAuth, err = compileAgentAuth(policy, privKey != nil || len(certs) > 0)
	}
	if err == nil && !policy.BatchMode() && policy.KbdInteractiveAuthentication() {
		kiAuth, err = buildInteractiveFallbackAuth()
	}
	if err == nil && !policy.BatchMode() && policy.PasswordAuthentication() {
		// 非批处理且允许口令认证时，在尾部追加惰性 AuthPassword(None) 供前序公钥/Agent/质询失败后回退。
		pwAuth = inventory.NewAuthPasswordPrompt()
	}
	if err != nil {
		return nil, err
	}
	return assembleOrderedAuth(policy.IdentityFiles().IsSet(), privKey, agentAuth, kiAuth, pwAuth)
}

// compileAgentAuth 按 ADR-019 B1 编译可选 AuthAgent：
//   - IdentityAgent=none 时禁用 Agent；
//   - 非禁用 IdentityAgent（$ENV 或自定义路径）映射至 AgentSpec（SSH_AUTH_SOCK/未设保持 None）；
//   - IdentitiesOnly=yes 时仅当存在候选私钥或证书文件时保留带 IdentitiesOnly=true 的受限 AuthAgent（0 候选时安全跳过）。
func compileAgentAuth(policy option.EffectivePolicy, hasCandidatePubkey bool) (inventory.AuthMethod, error) {
	agentSpecOpt, disabled, err := compileIdentityAgentSpec(policy.IdentityAgent())
	if err != nil || disabled {
		return nil, err
	}
	if policy.IdentitiesOnly() && !hasCandidatePubkey {
		return nil, nil
	}
	return inventory.NewAuthAgentWithFilter(agentSpecOpt, nil, policy.IdentitiesOnly())
}

func compileIdentityAgentSpec(opt algebraic.Option[option.IdentityAgentSpec]) (algebraic.Option[inventory.AgentSpec], bool, error) {
	ia, ok := opt.Get()
	if !ok {
		return algebraic.None[inventory.AgentSpec](), false, nil
	}
	switch ia.Kind() {
	case option.IdentityAgentDisabled:
		return algebraic.None[inventory.AgentSpec](), true, nil
	case option.IdentityAgentSSHAuthSock:
		return algebraic.None[inventory.AgentSpec](), false, nil
	case option.IdentityAgentEnvVar, option.IdentityAgentPath:
		sp, err := inventory.ParseAgentSpec(ia.String())
		if err != nil {
			return algebraic.None[inventory.AgentSpec](), false, domi18n.WrapS(ErrInvalidTarget, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "IdentityAgent"), domi18n.BoundStr("value", ia.String()))
		}
		return algebraic.Some(sp), false, nil
	default:
		return algebraic.None[inventory.AgentSpec](), false, domi18n.EF(ErrInvalidTarget, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "IdentityAgent"))
	}
}

func assembleOrderedAuth(explicitKeys bool, privKey, agentAuth, kiAuth, pwAuth inventory.AuthMethod) (inventory.AuthMethod, error) {
	// 显式指定 IdentityFile 时私钥优先，否则按 OpenSSH 默认顺序 Agent -> 私钥 -> 质询 -> 惰性口令。
	raw := PickIf(explicitKeys,
		[4]inventory.AuthMethod{privKey, agentAuth, kiAuth, pwAuth},
		[4]inventory.AuthMethod{agentAuth, privKey, kiAuth, pwAuth},
	)
	methods := make([]inventory.AuthMethod, 0, 4)
	for _, m := range raw {
		if m != nil && m.IsValid() {
			methods = append(methods, m)
		}
	}
	switch len(methods) {
	case 0:
		return nil, domi18n.WrapSentinel(ErrNoAuthMethod, ports.ErrAuthFailed)
	case 1:
		return methods[0], nil
	default:
		ne, err := algebraic.NonEmptyFromSlice(methods)
		if err != nil {
			return nil, err
		}
		return inventory.NewAuthComposite(ne)
	}
}

func compilePrivateKeyAuth(idFiles option.PathList, certs []inventory.CertPathSpec, tc option.TokenContext, env ports.EnvPort) (inventory.AuthMethod, error) {
	if idFiles.IsDisabled() {
		return nil, nil
	}
	var specs []inventory.KeyPathSpec
	var err error
	if idFiles.IsSet() {
		specs, err = expandOptionPaths(idFiles, "IdentityFile", tc, env, inventory.ParseKeyPathSpec)
	} else if tc.HomeDir != "" {
		specs, err = defaultIdentityKeySpecs()
	}
	if err != nil || len(specs) == 0 {
		return nil, err
	}
	ne, err := algebraic.NonEmptyFromSlice(specs)
	if err != nil {
		return nil, err
	}
	return inventory.NewAuthPrivateKey(ne, algebraic.None[inventory.KeyPassphraseBinding](), certs)
}

func expandOptionPaths[T any](list option.PathList, label string, tc option.TokenContext, env ports.EnvPort, parse func(string) (T, error)) ([]T, error) {
	if !list.IsSet() {
		return nil, nil
	}
	items := list.Items()
	out := make([]T, 0, len(items))
	for _, entry := range items {
		expanded, err := expandOptionPathEntry(entry, tc, env)
		if err != nil {
			return nil, err
		}
		v, err := parse(expanded)
		if err != nil {
			return nil, domi18n.WrapS(ErrInvalidTarget, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", label), domi18n.BoundStr("value", entry.String()))
		}
		out = append(out, v)
	}
	return out, nil
}

func defaultIdentityKeySpecs() ([]inventory.KeyPathSpec, error) {
	out := make([]inventory.KeyPathSpec, 0, 3)
	for _, raw := range [3]string{"~/.ssh/id_ed25519", "~/.ssh/id_ecdsa", "~/.ssh/id_rsa"} {
		kp, err := inventory.ParseKeyPathSpec(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, kp)
	}
	return out, nil
}

// buildInteractiveFallbackAuth 构造永不静态命中的哨兵规则，使 sshnet/dial 遇到服务端质询时
// 统一落入 planInteractiveKIQuestion（自动遵守 BatchMode 与 InteractionPort.CanInteract 门控）。
func buildInteractiveFallbackAuth() (inventory.AuthMethod, error) {
	rule, err := inventory.NewRuleLoginPassword(inventory.ChallengeRuleMeta{Name: "interactive_fallback", PromptPattern: "a^"})
	if err != nil {
		return nil, err
	}
	return inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](rule))
}

func buildTokenContext(policy option.EffectivePolicy, user option.Username, env ports.EnvPort) option.TokenContext {
	jumpHost := ""
	if hops := ProxyJumpHopHosts(policy.Proxy()); len(hops) > 0 {
		jumpHost = hops[len(hops)-1]
	}
	tc := option.TokenContext{
		TargetHost: policy.Endpoint().Host().String(), Port: policy.Endpoint().Port(),
		RemoteUser: user.String(), OriginalHost: policy.OriginalHost().String(), JumpHost: jumpHost,
	}
	if env != nil {
		if id, err := env.LookupLocalIdentity(); err == nil {
			tc = id.ApplyToTokenContext(tc)
		}
	}
	return tc
}

// expandOptionPathEntry 是 KeyPathSpec/CertPathSpec 编译前的单一权威 % 与 ${VAR} 展开边界：
// 按单遍次序先展开 OpenSSH % 占位符再展开 ${ENV} 引用；由于 domain/inventory.KeyPathSpec 禁止含 '%'，
// 若展开结果仍残留字面 '%'（如 %% 或环境变量值中带 '%'）或未展开 "${"，立即失败关闭，
// 彻底杜绝任何 '%' 跨入下游 sshnet/dial 造成二次展开（如 %%h 被误展为主机名）。
func expandOptionPathEntry(entry option.PathEntry, tc option.TokenContext, env ports.EnvPort) (string, error) {
	raw := entry.String()
	if !entry.IsTemplate() {
		return raw, nil
	}
	expanded, err := raw, error(nil)
	if strings.ContainsRune(expanded, '%') {
		expanded, err = option.ExpandPathTokens(expanded, tc)
	}
	if err == nil && strings.Contains(expanded, "${") {
		expanded, err = expandEnvBraces(expanded, env)
	}
	if err != nil {
		return "", domi18n.WrapS(ErrInvalidTarget, err, domi18n.KeyCommonPathTemplateFailed, domi18n.BoundStr("target", raw))
	}
	if strings.ContainsRune(expanded, '%') || strings.Contains(expanded, "${") {
		return "", domi18n.EF(ErrInvalidTarget, domi18n.KeyUCInvTemplateToken, domi18n.BoundStr("template", raw))
	}
	return expanded, nil
}

func expandEnvBraces(raw string, env ports.EnvPort) (string, error) {
	if env == nil {
		return "", domi18n.E(domi18n.KeyCommonMissingDep, domi18n.Str("component", "EnvPort"))
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		idx := strings.Index(raw[i:], "${")
		if idx < 0 {
			b.WriteString(raw[i:])
			break
		}
		b.WriteString(raw[i : i+idx])
		end := strings.IndexByte(raw[i+idx+2:], '}')
		if end <= 0 {
			return "", domi18n.E(domi18n.KeyUCInvEnvVarPlaceholder)
		}
		name := raw[i+idx+2 : i+idx+2+end]
		val, ok := env.LookupEnv(name)
		if !ok || val == "" {
			return "", domi18n.E(domi18n.KeyUCInvEnvVarMissing, domi18n.BoundStr("name", name))
		}
		b.WriteString(val)
		i += idx + 2 + end + 1
	}
	return b.String(), nil
}
