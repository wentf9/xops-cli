package invresolve

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

func CompileHopAuth(policy option.EffectivePolicy, user option.Username, env ports.EnvPort, explicit inventory.AuthMethod) (inventory.AuthMethod, error) {
	return CompileHopAuthWithDefaults(policy, user, env, explicit, true)
}

func CompileHopAuthWithDefaults(policy option.EffectivePolicy, user option.Username, env ports.EnvPort, explicit inventory.AuthMethod, allowDefaultKeys bool) (inventory.AuthMethod, error) {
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
		privKey, err = compilePrivateKeyAuth(policy.IdentityFiles(), certs, tc, env, allowDefaultKeys)
	}
	if err == nil && policy.PubkeyAuthentication() {
		agentAuth, err = compileAgentAuth(policy, privKey != nil || len(certs) > 0)
	}
	if err == nil && !policy.BatchMode() && policy.KbdInteractiveAuthentication() {
		kiAuth, err = buildInteractiveFallbackAuth()
	}
	if err == nil && !policy.BatchMode() && policy.PasswordAuthentication() {
		pwAuth = inventory.NewAuthPasswordPrompt()
	}
	if err != nil {
		return nil, err
	}
	return assembleOrderedAuth(policy.IdentityFiles().IsSet(), privKey, agentAuth, kiAuth, pwAuth)
}

func CompileManagedHopAuth(
	policy option.EffectivePolicy,
	user option.Username,
	env ports.EnvPort,
	identAuth inventory.AuthMethod,
	cliOpts option.OptionLayer,
	depth int,
) (inventory.AuthMethod, error) {
	if identAuth == nil || !identAuth.IsValid() {
		return nil, domi18n.WrapSentinel(ErrNoAuthMethod, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "IdentityAuth")))
	}
	tc := buildTokenContext(policy, user, env)
	certs, err := expandOptionPaths(policy.CertificateFiles(), "CertificateFile", tc, env, inventory.ParseCertPathSpec)
	if err != nil {
		return nil, err
	}
	if depth == 0 && cliOpts.IdentityFiles().IsDisabled() {
		return compileManagedIdentityFileNone(policy, identAuth, len(certs) > 0)
	}
	if depth == 0 && cliOpts.IdentityFiles().IsSet() {
		return compileManagedCLIOverrideKeys(policy, identAuth, certs, tc, env)
	}
	return projectManagedAuthByPolicy(policy, identAuth, certs)
}

func compileManagedIdentityFileNone(policy option.EffectivePolicy, identAuth inventory.AuthMethod, hasCerts bool) (inventory.AuthMethod, error) {
	var leaves []inventory.AuthMethod
	if err := flattenManagedAuthLeaves(identAuth, &leaves); err != nil {
		return nil, err
	}
	kept := make([]inventory.AuthMethod, 0, len(leaves)+1)
	for _, leaf := range leaves {
		if _, isPK := leaf.(*inventory.AuthPrivateKey); isPK {
			continue
		}
		projected, err := projectManagedAuthLeaf(policy, leaf, nil, hasCerts)
		if err != nil {
			return nil, err
		}
		if projected != nil {
			kept = append(kept, projected)
		}
	}
	if len(kept) == 0 && !policy.BatchMode() && policy.PasswordAuthentication() {
		kept = append(kept, inventory.NewAuthPasswordPrompt())
	}
	return packAuthMethodSlice(kept)
}

func compileManagedCLIOverrideKeys(
	policy option.EffectivePolicy,
	identAuth inventory.AuthMethod,
	certs []inventory.CertPathSpec,
	tc option.TokenContext,
	env ports.EnvPort,
) (inventory.AuthMethod, error) {
	var leaves []inventory.AuthMethod
	if err := flattenManagedAuthLeaves(identAuth, &leaves); err != nil {
		return nil, err
	}
	methods, err := compileManagedOverridePubkeyMethods(policy, leaves, certs, tc, env)
	if err != nil {
		return nil, err
	}
	if policy.KbdInteractiveAuthentication() {
		for _, leaf := range leaves {
			if ki, ok := leaf.(*inventory.AuthKeyboardInteractive); ok {
				methods = append(methods, ki)
			}
		}
	}
	if !policy.BatchMode() && policy.PasswordAuthentication() {
		methods = append(methods, inventory.NewAuthPasswordPrompt())
	}
	return packAuthMethodSlice(methods)
}

func compileManagedOverridePubkeyMethods(
	policy option.EffectivePolicy,
	leaves []inventory.AuthMethod,
	certs []inventory.CertPathSpec,
	tc option.TokenContext,
	env ports.EnvPort,
) ([]inventory.AuthMethod, error) {
	methods := make([]inventory.AuthMethod, 0, len(leaves)+3)
	if !policy.PubkeyAuthentication() {
		return methods, nil
	}
	privKey, err := compilePrivateKeyAuth(policy.IdentityFiles(), certs, tc, env, true)
	if err != nil {
		return nil, err
	}
	if privKey != nil {
		methods = append(methods, privKey)
	}
	agentAuth, err := compileManagedOverrideAgent(policy, leaves, privKey != nil || len(certs) > 0)
	if err != nil {
		return nil, err
	}
	if agentAuth != nil {
		methods = append(methods, agentAuth)
	}
	return methods, nil
}

func compileManagedOverrideAgent(policy option.EffectivePolicy, leaves []inventory.AuthMethod, hasCandidatePubkey bool) (inventory.AuthMethod, error) {
	for _, leaf := range leaves {
		if ag, ok := leaf.(*inventory.AuthAgent); ok {
			return projectManagedAgent(policy, ag, hasCandidatePubkey)
		}
	}
	return compileAgentAuth(policy, hasCandidatePubkey)
}

func projectManagedAuthByPolicy(policy option.EffectivePolicy, auth inventory.AuthMethod, extraCerts []inventory.CertPathSpec) (inventory.AuthMethod, error) {
	var leaves []inventory.AuthMethod
	if err := flattenManagedAuthLeaves(auth, &leaves); err != nil {
		return nil, err
	}
	hasPubkey := len(extraCerts) > 0
	for _, leaf := range leaves {
		if _, isPK := leaf.(*inventory.AuthPrivateKey); isPK {
			hasPubkey = true
			break
		}
	}
	out := make([]inventory.AuthMethod, 0, len(leaves))
	for _, leaf := range leaves {
		projected, err := projectManagedAuthLeaf(policy, leaf, extraCerts, hasPubkey)
		if err != nil {
			return nil, err
		}
		if projected != nil {
			out = append(out, projected)
		}
	}
	return packAuthMethodSlice(out)
}

func projectManagedAuthLeaf(policy option.EffectivePolicy, leaf inventory.AuthMethod, extraCerts []inventory.CertPathSpec, hasCandidatePubkey bool) (inventory.AuthMethod, error) {
	switch v := leaf.(type) {
	case *inventory.AuthPrivateKey:
		if !policy.PubkeyAuthentication() {
			return nil, nil
		}
		if len(extraCerts) == 0 {
			return v, nil
		}
		return inventory.NewAuthPrivateKey(v.KeyPaths(), v.Passphrase(), mergeUniqueCerts(v.CertPaths(), extraCerts))
	case *inventory.AuthAgent:
		return projectManagedAgent(policy, v, hasCandidatePubkey)
	case *inventory.AuthPassword:
		if !policy.PasswordAuthentication() {
			return nil, nil
		}
		return v, nil
	case *inventory.AuthKeyboardInteractive:
		if !policy.KbdInteractiveAuthentication() {
			return nil, nil
		}
		return v, nil
	case *inventory.AuthComposite:
		return nil, nil
	default:
		return nil, domi18n.EF(ErrNoAuthMethod, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
	}
}

func projectManagedAgent(policy option.EffectivePolicy, a *inventory.AuthAgent, hasCandidatePubkey bool) (inventory.AuthMethod, error) {
	if !policy.PubkeyAuthentication() {
		return nil, nil
	}
	specOpt, disabled, err := compileIdentityAgentSpec(policy.IdentityAgent())
	if err != nil || disabled {
		return nil, err
	}
	if policy.IdentitiesOnly() && !hasCandidatePubkey && len(a.AllowedFingerprints()) == 0 {
		return nil, nil
	}
	effSpec := a.Spec()
	if policy.IdentityAgent().IsSome() {
		effSpec = specOpt
	}
	effIdentOnly := a.IdentitiesOnly() || policy.IdentitiesOnly()
	if effSpec == a.Spec() && effIdentOnly == a.IdentitiesOnly() {
		return a, nil
	}
	return inventory.NewAuthAgentWithFilter(effSpec, a.AllowedFingerprints(), effIdentOnly)
}

func mergeUniqueCerts(base, extra []inventory.CertPathSpec) []inventory.CertPathSpec {
	out := make([]inventory.CertPathSpec, 0, len(base)+len(extra))
	out = append(out, base...)
	for _, c := range extra {
		if !slices.ContainsFunc(out, c.Equal) {
			out = append(out, c)
		}
	}
	return out
}

func flattenManagedAuthLeaves(auth inventory.AuthMethod, out *[]inventory.AuthMethod) error {
	if auth == nil || !auth.IsValid() {
		return domi18n.WrapSentinel(ErrNoAuthMethod, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "AuthMethod")))
	}
	switch v := auth.(type) {
	case *inventory.AuthPassword, *inventory.AuthPrivateKey, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
		*out = append(*out, v)
		return nil
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			if err := flattenManagedAuthLeaves(sub, out); err != nil {
				return err
			}
		}
		return nil
	default:
		return domi18n.EF(ErrNoAuthMethod, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
	}
}

func packAuthMethodSlice(methods []inventory.AuthMethod) (inventory.AuthMethod, error) {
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
			return algebraic.None[inventory.AgentSpec](), false, domi18n.WrapS(
				ErrInvalidTarget,
				err,
				domi18n.KeyCommonFieldInvalid,
				domi18n.Str("field", "IdentityAgent"),
				domi18n.BoundStr("value", ia.String()),
			)
		}
		return algebraic.Some(sp), false, nil
	default:
		return algebraic.None[inventory.AgentSpec](), false, domi18n.EF(ErrInvalidTarget, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "IdentityAgent"))
	}
}

func assembleOrderedAuth(explicitKeys bool, privKey, agentAuth, kiAuth, pwAuth inventory.AuthMethod) (inventory.AuthMethod, error) {
	raw := [4]inventory.AuthMethod{agentAuth, privKey, kiAuth, pwAuth}
	if explicitKeys {
		raw = [4]inventory.AuthMethod{privKey, agentAuth, kiAuth, pwAuth}
	}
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

func compilePrivateKeyAuth(idFiles option.PathList, certs []inventory.CertPathSpec, tc option.TokenContext, env ports.EnvPort, allowDefaultKeys bool) (inventory.AuthMethod, error) {
	if idFiles.IsDisabled() {
		return nil, nil
	}
	var specs []inventory.KeyPathSpec
	var err error
	if idFiles.IsSet() {
		specs, err = expandOptionPaths(idFiles, "IdentityFile", tc, env, inventory.ParseKeyPathSpec)
	} else if allowDefaultKeys && tc.HomeDir != "" {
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
