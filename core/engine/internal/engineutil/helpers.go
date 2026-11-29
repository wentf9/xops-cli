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
