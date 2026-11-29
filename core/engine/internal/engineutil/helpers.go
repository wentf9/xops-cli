package engineutil

import (
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
	"github.com/wentf9/xops-cli/core/ports"
)

// MapMCPError 将 mcpruntime 配置错误叠加至 ErrInvalidConfig 哨兵链，并执行统一门面哨兵映射。
func MapMCPError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, mcpruntime.ErrInvalidConfig) && !errors.Is(err, ErrInvalidConfig) {
		err = domi18n.WrapSentinel(ErrInvalidConfig, err, mcpruntime.ErrInvalidConfig)
	}
	return MapEngineError(err)
}

// ForwardBindOptionsFromPolicy 将已折叠四层 OpenSSH 策略投影为不可变 ports.ForwardBindOptions。
func ForwardBindOptionsFromPolicy(pol option.EffectivePolicy) (ports.ForwardBindOptions, error) {
	if !pol.IsValid() {
		return ZeroVal[ports.ForwardBindOptions](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "EffectivePolicy"))
	}
	return MapRes(ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          pol.GatewayPorts(),
		StreamLocalBindUnlink: algebraic.Some(pol.StreamLocalBindUnlink()),
		StreamLocalBindMask:   algebraic.Some(pol.StreamLocalBindMask()),
		AddressFamily:         pol.AddressFamily(),
	}))
}

// NewApprovalSubmission 校验用户审批判定、信封 SHA-256 摘要与可选完整信封，构造 gate.ApprovalSubmission。
func NewApprovalSubmission(verdict security.Verdict, envelopeDigest security.Digest, envelope algebraic.Option[security.ApprovalEnvelope], comment string) (gate.ApprovalSubmission, error) {
	resp, err := ports.NewApprovalDecisionResponse(verdict, envelopeDigest, comment)
	if err != nil {
		return ZeroVal[gate.ApprovalSubmission](), MapEngineError(err)
	}
	return MapRes(gate.NewApprovalSubmission(gate.ApprovalSubmissionSpec{Envelope: envelope, Response: resp}))
}

// MirrorForwardAgentIntoCLI 在未提供预解析目标且 CLIOptions 未显式设置 ForwardAgent 时，
// 将请求级显式 ForwardAgent 镜像写入 CLIOptions，使密封跳板 hop.Transport().ForwardAgent() 与 dial.Dialer 纵深护栏保持一致（ADR-019 v2.2 S3-Q2）。
func MirrorForwardAgentIntoCLI(
	hasPreResolved bool,
	cliOpts option.OptionLayer,
	reqFA algebraic.Option[option.ForwardAgentSpec],
) option.OptionLayer {
	if hasPreResolved || !cliOpts.ForwardAgentSpec().IsNone() {
		return cliOpts
	}
	if fa, ok := reqFA.Get(); ok && fa.IsValid() {
		return cliOpts.WithForwardAgentSpec(fa)
	}
	return cliOpts
}

// ResolveSessionAgentOverrides 当会话请求未显式覆写 ForwardAgent/IdentityAgent 时，
// 从已解析 EffectivePolicy 透传真实四态 ForwardAgentSpec（含自定义套接字路径）与 IdentityAgentSpec，
// 避免仅靠布尔跳板位回退为 "default" 导致自定义代理路径丢失（ADR-019 v2.2 P1-1）。
func ResolveSessionAgentOverrides(
	pol option.EffectivePolicy,
	reqFA algebraic.Option[option.ForwardAgentSpec],
	reqIA algebraic.Option[option.IdentityAgentSpec],
) (algebraic.Option[option.ForwardAgentSpec], algebraic.Option[option.IdentityAgentSpec]) {
	fa, ia := reqFA, reqIA
	if fa.IsNone() && pol.IsValid() {
		if pfa := pol.ForwardAgentSpec(); pfa.IsValid() {
			fa = algebraic.Some(pfa)
		}
	}
	if ia.IsNone() && pol.IsValid() {
		ia = pol.IdentityAgent()
	}
	return fa, ia
}
