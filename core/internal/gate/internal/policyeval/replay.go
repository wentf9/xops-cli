package policyeval

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
)

// ValidateSubmissionEnvelopeConsistency 核验两步审批提交中可选完整信封与回执摘要、能力、OperationID 及活跃 PolicyDigest 的一致性。
func ValidateSubmissionEnvelopeConsistency(
	capKind security.CapabilityKind,
	reqOpID algebraic.Option[security.OperationID],
	envOpt algebraic.Option[security.ApprovalEnvelope],
	dig security.Digest,
	policyDigest security.Digest,
	errMismatch error,
) error {
	env, hasEnv := envOpt.Get()
	if !hasEnv {
		return nil
	}
	matched, err := env.MatchesDigest(dig)
	if err != nil || !matched {
		return domi18n.EF(errMismatch, domi18n.KeyGateApprovalDigestMismatch)
	}
	if env.Binding().Capability() != capKind {
		return domi18n.EF(errMismatch, domi18n.KeyCommonMismatch, domi18n.Str("field", "envelope.capability"), domi18n.Str("expected", capKind.String()), domi18n.Str("actual", env.Binding().Capability().String()))
	}
	if reqOp, ok := reqOpID.Get(); ok && !reqOp.Equal(env.OperationID()) {
		return domi18n.WrapSentinel(errMismatch, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "envelope.operation_id")))
	}
	return validateEnvelopePolicyDigest(env, policyDigest, "envelope.policy_digest", errMismatch)
}

func validateEnvelopePolicyDigest(
	env security.ApprovalEnvelope,
	expected security.Digest,
	field string,
	errMismatch error,
) error {
	if !expected.IsValid() {
		return domi18n.WrapSentinel(errMismatch, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", field)))
	}
	pd, hasPD := env.PolicyDigest().Get()
	if !hasPD {
		return domi18n.WrapSentinel(errMismatch, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", field)))
	}
	if !pd.Equal(expected) {
		return domi18n.EF(errMismatch, domi18n.KeyCommonMismatch, domi18n.Str("field", field), domi18n.Str("expected", expected.String()), domi18n.Str("actual", pd.String()))
	}
	return nil
}

// ClaimedChallengeCheck 封装已认领挂起挑战与二次提交请求的绑定比对参数（INV-E5）。
type ClaimedChallengeCheck struct {
	ReqCapKind           security.CapabilityKind
	ReqOpID              algebraic.Option[security.OperationID]
	ReqBinding           security.OperationBinding
	ReqHasCanon          bool
	SubEnvelope          algebraic.Option[security.ApprovalEnvelope]
	PendingCapKind       security.CapabilityKind
	PendingOpID          security.OperationID
	PendingEnv           security.ApprovalEnvelope
	PendingBinding       security.OperationBinding
	LexicalBinding       security.OperationBinding
	PendingCanon         bool
	ExpectedPolicyDigest security.Digest
	ErrMismatch          error
	ErrInvalidated       error
}

// ValidateClaimedChallengeAgainstRequest 在发起任何 Round-2 远端探测之前强制锚定能力、ID、信封、策略摘要与路径绑定，
// 阻断跨路径令牌探测预言机与跨策略信封重放（INV-E5）。
func ValidateClaimedChallengeAgainstRequest(c ClaimedChallengeCheck) error {
	if c.PendingCapKind != c.ReqCapKind {
		return domi18n.EF(c.ErrMismatch, domi18n.KeyCommonMismatch, domi18n.Str("field", "challenge.capability"), domi18n.Str("expected", c.PendingCapKind.String()), domi18n.Str("actual", c.ReqCapKind.String()))
	}
	if err := validateEnvelopePolicyDigest(c.PendingEnv, c.ExpectedPolicyDigest, "challenge.policy_digest", c.ErrMismatch); err != nil {
		return err
	}
	if reqOp, ok := c.ReqOpID.Get(); ok && !reqOp.Equal(c.PendingOpID) {
		return domi18n.EF(c.ErrMismatch, domi18n.KeyGateApprovalRound2Diff)
	}
	if env, ok := c.SubEnvelope.Get(); ok && !env.Equal(c.PendingEnv) {
		return domi18n.EF(c.ErrMismatch, domi18n.KeyGateApprovalRound2Diff)
	}
	if c.PendingCanon != c.ReqHasCanon {
		return domi18n.WrapS(c.ErrInvalidated, c.ErrMismatch, domi18n.KeyGateApprovalRound2Diff)
	}
	if !c.PendingCanon && !c.PendingBinding.Equal(c.ReqBinding) {
		return domi18n.EF(c.ErrMismatch, domi18n.KeyGateApprovalRound2Diff)
	}
	if c.PendingCanon && !c.ReqBinding.Equal(c.LexicalBinding) && !c.ReqBinding.Equal(c.PendingBinding) {
		return domi18n.EF(c.ErrMismatch, domi18n.KeyGateApprovalRound2Diff)
	}
	return nil
}
