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

// forwardAgentCompatChecker 精确匹配 core/internal/sshnet/mux.(*MuxTransportConn).CheckForwardAgentCompat
// 签名（ADR-019 A2）：以包内具名可选接口保持 usecase/session 与 sshnet/mux 单向解耦，零匿名接口断言。
type forwardAgentCompatChecker interface {
	CheckForwardAgentCompat(requested algebraic.Option[inventory.AgentSpec]) error
}

// ForwardAgentResolution 封装会话末跳 Agent 转发经 DisallowForwardAgent 裁剪、IdentityAgent 继承
// 与显式风险抬升求值后的不可变结果（ADR-019 A2）。
type ForwardAgentResolution struct {
	AgentSpec        algebraic.Option[inventory.AgentSpec]
	Enabled          bool
	Clipped          bool
	ElevateDangerous bool
	DiagnosticMsg    string
}

// ResolveForwardAgent 求解末跳会话的最终 ForwardAgent 目标与门控语义（ADR-019 v2.2 A2）：
//   - DisallowForwardAgent==true：来自配置的继承值裁剪为禁用并返回脱敏诊断文本；显式请求失败关闭返回 ErrUnsupported；
//   - ForwardAgent=Default(yes)：继承当前跳板生效的 IdentityAgent（none 时显式请求报错、继承态裁剪并告警，未设或 SSH_AUTH_SOCK 归一化为 "default"）；
//   - ForwardAgent=CustomPath($ENV|${ENV}|/path)：显式覆写 IdentityAgent；
//   - 凡最终处于启用态（Enabled==true，无论源自显式请求、CLI 或配置继承）均设置 ElevateDangerous=true，驱动外层门控单调抬升至 RiskDangerous。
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

// IsDefaultAgentSpec 判断已解析的 AgentSpec 是否指向默认环境代理（default / SSH_AUTH_SOCK / $SSH_AUTH_SOCK）。
func IsDefaultAgentSpec(spec inventory.AgentSpec) bool {
	if !spec.IsValid() {
		return false
	}
	raw := strings.TrimSpace(spec.String())
	return strings.EqualFold(raw, "default") || strings.EqualFold(raw, "SSH_AUTH_SOCK") || strings.EqualFold(raw, "$SSH_AUTH_SOCK")
}

// IsCustomAgentSpec 报告可选 AgentSpec 是否指向非默认自定义套接字路径。
func IsCustomAgentSpec(opt algebraic.Option[inventory.AgentSpec]) bool {
	ag, ok := opt.Get()
	return ok && ag.IsValid() && !IsDefaultAgentSpec(ag)
}

// IsDisabledAgentSpec 报告 AgentSpec 是否为禁用占位关键字（"none"，大小写不敏感）。
func IsDisabledAgentSpec(spec inventory.AgentSpec) bool {
	return spec.IsValid() && strings.EqualFold(strings.TrimSpace(spec.String()), "none")
}

// AppendForwardAgentParams 将启用态 SSH Agent 转发及其目标套接字身份写入 OperationBinding.Parameters：
// 禁用或无效规格不写入键；默认环境代理记 forward_agent_socket="default"；
// 自定义套接字路径记 forward_agent_socket="sha256:<hex>"（零本地路径明文泄露），
// 确保 None、default、/sockA、/sockB 的 OperationBinding.Digest() 严格互异，防止 Round-2 审批重放。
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

// ResolveHopDefaultForwardAgent 基于密封跳板的 TransportPolicySpec 推导默认 Agent 转发规格，
// 供 TryDialMuxClient 与未显式覆写 ForwardAgent 的 WithMuxConn 执行 ControlMaster 复用兼容性核验。
func ResolveHopDefaultForwardAgent(hop plan.HopSpec, env ports.EnvPort) (algebraic.Option[inventory.AgentSpec], error) {
	if !hop.IsValid() || !hop.Transport().ForwardAgent() {
		return algebraic.None[inventory.AgentSpec](), nil
	}
	ia := hop.Transport().IdentityAgent().OrElse(ZeroVal[option.IdentityAgentSpec]())
	agOpt, _, _, err := resolveEffectiveAgentSpec(option.DefaultForwardAgent(), ia, false, hop, env)
	return agOpt, err
}

// CheckMuxForwardAgentCompat 经具名可选接口核验已建立的复用连接是否兼容乘客请求的 ForwardAgent 规格。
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
				return ZeroVal[inventory.AgentSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
			}
			return spec, nil
		}
		if env == nil {
			return ZeroVal[inventory.AgentSpec](), domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "EnvPort"))
		}
		val, ok := env.LookupEnv(envName)
		if !ok || strings.TrimSpace(val) == "" {
			return ZeroVal[inventory.AgentSpec](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "forward_agent"))
		}
		spec, err := inventory.ParseAgentSpec(strings.TrimSpace(val))
		if err != nil {
			return ZeroVal[inventory.AgentSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		return spec, nil
	}
	expanded, err := expandAgentSocketPath(rawPath, targetHop, env)
	if err != nil {
		return ZeroVal[inventory.AgentSpec](), err
	}
	spec, err := inventory.ParseAgentSpec(expanded)
	if err != nil {
		return ZeroVal[inventory.AgentSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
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

// expandAgentBraceEnv 按 OpenSSH IdentityAgent/ForwardAgent 路径模板语法展开 ${ENV} 引用，
// 与 sshnet/dial/auth_policy.go 保持语义对称；缺 EnvPort 报 ErrPortUnavailable，未闭合或空变量报 ErrInvalidRequest。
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
