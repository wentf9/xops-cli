package sessplan

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
)

type forwardAgentCompatChecker interface {
	CheckForwardAgentCompat(requested algebraic.Option[inventory.AgentSpec]) error
}

type ForwardAgentResolution struct {
	AgentSpec        algebraic.Option[inventory.AgentSpec]
	Enabled          bool
	Clipped          bool
	ElevateDangerous bool
	DiagnosticMsg    string
}

func ResolveForwardAgent(
	spec option.ForwardAgentSpec,
	identityAgent option.IdentityAgentSpec,
	disallowForwardAgent, explicitRequest, _ bool,
	targetHop plan.HopSpec,
	env ports.EnvPort,
) (ForwardAgentResolution, error) {
	if !spec.IsEnabled() {
		return ForwardAgentResolution{}, nil
	}
	if disallowForwardAgent {
		if explicitRequest {
			return ForwardAgentResolution{}, domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCSessForwardAgentDisallowed)
		}
		return ForwardAgentResolution{
			Clipped:       true,
			DiagnosticMsg: "inherited ForwardAgent clipped to disabled by DisallowForwardAgent policy",
		}, nil
	}
	agOpt, clipped, diagMsg, err := resolveEffectiveAgentSpec(spec, identityAgent, explicitRequest, targetHop, env)
	if err != nil {
		return ForwardAgentResolution{}, err
	}
	if clipped || agOpt.IsNone() {
		return ForwardAgentResolution{Clipped: clipped, DiagnosticMsg: diagMsg}, nil
	}
	return ForwardAgentResolution{
		AgentSpec:        agOpt,
		Enabled:          true,
		ElevateDangerous: true,
	}, nil
}

func IsDefaultAgentSpec(spec inventory.AgentSpec) bool {
	return spec.IsDefault()
}

func IsCustomAgentSpec(opt algebraic.Option[inventory.AgentSpec]) bool {
	ag, ok := opt.Get()
	return ok && ag.IsCustom()
}

func IsDisabledAgentSpec(spec inventory.AgentSpec) bool {
	return spec.IsDisabled()
}

func AppendForwardAgentParams(params map[string]string, agent algebraic.Option[inventory.AgentSpec]) {
	if params == nil {
		return
	}
	fa, ok := agent.Get()
	if !ok || !fa.IsValid() || IsDisabledAgentSpec(fa) {
		return
	}
	params["forward_agent"] = "enabled"
	if IsDefaultAgentSpec(fa) {
		params["forward_agent_socket"] = "default"
		return
	}
	sum := sha256.Sum256([]byte(fa.String()))
	params["forward_agent_socket"] = "sha256:" + hex.EncodeToString(sum[:])
}

func ResolveHopDefaultForwardAgent(hop plan.HopSpec, env ports.EnvPort) (algebraic.Option[inventory.AgentSpec], error) {
	if !hop.IsValid() || !hop.Transport().ForwardAgent() {
		return algebraic.None[inventory.AgentSpec](), nil
	}
	ia := hop.Transport().IdentityAgent().OrElse(algebraic.Zero[option.IdentityAgentSpec]())
	agOpt, _, _, err := resolveEffectiveAgentSpec(option.DefaultForwardAgent(), ia, false, hop, env)
	return agOpt, err
}

func CheckMuxForwardAgentCompat(conn ports.TransportConn, requested algebraic.Option[inventory.AgentSpec]) error {
	if conn == nil {
		return ports.ErrClosed
	}
	if checker, ok := conn.(forwardAgentCompatChecker); ok {
		return checker.CheckForwardAgentCompat(requested)
	}
	return nil
}

func resolveEffectiveAgentSpec(
	spec option.ForwardAgentSpec,
	identityAgent option.IdentityAgentSpec,
	explicitRequest bool,
	targetHop plan.HopSpec,
	env ports.EnvPort,
) (algebraic.Option[inventory.AgentSpec], bool, string, error) {
	if spec.IsCustomPath() {
		ag, err := resolveCustomAgentTarget(spec.IsEnvVar(), spec.EnvVarName(), spec.Path(), targetHop, env)
		if err != nil {
			return algebraic.None[inventory.AgentSpec](), false, "", err
		}
		return algebraic.Some(ag), false, "", nil
	}
	return resolveInheritedIdentityAgent(identityAgent, explicitRequest, targetHop, env)
}

func resolveInheritedIdentityAgent(
	ia option.IdentityAgentSpec,
	explicitRequest bool,
	targetHop plan.HopSpec,
	env ports.EnvPort,
) (algebraic.Option[inventory.AgentSpec], bool, string, error) {
	switch ia.Kind() {
	case option.IdentityAgentUnset, option.IdentityAgentSSHAuthSock:
		ag, err := inventory.ParseAgentSpec("default")
		if err != nil {
			return algebraic.None[inventory.AgentSpec](), false, "", domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		return algebraic.Some(ag), false, "", nil
	case option.IdentityAgentDisabled:
		if explicitRequest {
			return algebraic.None[inventory.AgentSpec](), false, "", domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessForwardAgentNoIdentity)
		}
		return algebraic.None[inventory.AgentSpec](), true, "ForwardAgent=yes skipped because IdentityAgent is disabled (none)", nil
	case option.IdentityAgentEnvVar:
		ag, err := resolveCustomAgentTarget(true, ia.EnvVarName(), ia.String(), targetHop, env)
		if err != nil {
			return algebraic.None[inventory.AgentSpec](), false, "", err
		}
		return algebraic.Some(ag), false, "", nil
	case option.IdentityAgentPath:
		ag, err := resolveCustomAgentTarget(false, "", ia.String(), targetHop, env)
		if err != nil {
			return algebraic.None[inventory.AgentSpec](), false, "", err
		}
		return algebraic.Some(ag), false, "", nil
	default:
		return algebraic.None[inventory.AgentSpec](), false, "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "identity_agent"))
	}
}

func resolveCustomAgentTarget(isEnvVar bool, envName, rawPath string, targetHop plan.HopSpec, env ports.EnvPort) (inventory.AgentSpec, error) {
	if isEnvVar {
		if strings.EqualFold(envName, "SSH_AUTH_SOCK") {
			spec, err := inventory.ParseAgentSpec("default")
			if err != nil {
				return algebraic.Zero[inventory.AgentSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
			}
			return spec, nil
		}
		if env == nil {
			return algebraic.Zero[inventory.AgentSpec](), domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "EnvPort"))
		}
		val, ok := env.LookupEnv(envName)
		if !ok || strings.TrimSpace(val) == "" {
			return algebraic.Zero[inventory.AgentSpec](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "forward_agent"))
		}
		spec, err := inventory.ParseAgentSpec(strings.TrimSpace(val))
		if err != nil {
			return algebraic.Zero[inventory.AgentSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		return spec, nil
	}
	expanded, err := expandAgentSocketPath(rawPath, targetHop, env)
	if err != nil {
		return algebraic.Zero[inventory.AgentSpec](), err
	}
	spec, err := inventory.ParseAgentSpec(expanded)
	if err != nil {
		return algebraic.Zero[inventory.AgentSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return spec, nil
}

func expandAgentSocketPath(raw string, targetHop plan.HopSpec, env ports.EnvPort) (string, error) {
	out, err := expandAgentBraceEnv(raw, env)
	if err != nil {
		return "", err
	}
	tokCtx := BuildHopTokenContext(targetHop, env)
	if strings.ContainsRune(out, '%') {
		expanded, err := option.ExpandPathTokens(out, tokCtx)
		if err != nil {
			return "", domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonPathTemplateFailed, domi18n.BoundStr("target", raw))
		}
		out = expanded
	}
	if strings.HasPrefix(out, "~") {
		home, hErr := pathalg.ParseLocalSourcePath(tokCtx.HomeDir)
		if (!strings.HasPrefix(out, "~/") && !strings.HasPrefix(out, `~\`)) || hErr != nil || !home.IsAbs() {
			return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonPathTemplateFailed, domi18n.BoundStr("target", raw))
		}
		out = strings.TrimRight(tokCtx.HomeDir, `/\`) + out[1:]
	}
	return out, nil
}

func expandAgentBraceEnv(raw string, env ports.EnvPort) (string, error) {
	if !strings.Contains(raw, "${") {
		return raw, nil
	}
	if env == nil {
		return "", domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "EnvPort"))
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
			return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonPathTemplateFailed, domi18n.BoundStr("target", raw))
		}
		val, ok := env.LookupEnv(raw[nameStart : nameStart+endRel])
		if !ok || strings.TrimSpace(val) == "" {
			return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "forward_agent"))
		}
		b.WriteString(val)
		i = nameStart + endRel + 1
	}
	return b.String(), nil
}
