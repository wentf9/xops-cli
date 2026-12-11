package gate

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
)

//xops:opaque
//xops:failclosed
type AuthorizedBaseline struct {
	traceID  security.TraceID
	profile  PolicyProfileKind
	policy   GuardrailPolicy
	binding  security.OperationBinding
	risk     security.RiskLevel
	decision security.DecisionKind
	valid    bool
}

func (b AuthorizedBaseline) IsValid() bool {
	return b.valid && b.traceID.IsValid() && b.profile.IsValid() && b.policy.IsValid() && b.binding.IsValid() &&
		b.risk.IsValid() && b.decision.IsValid() && b.decision != security.DecisionKindDeny
}

func (b AuthorizedBaseline) IsZero() bool { return !b.IsValid() }

func (b AuthorizedBaseline) TraceID() security.TraceID {
	return algebraic.OrZero(b.IsValid(), b.traceID)
}

func (b AuthorizedBaseline) Profile() PolicyProfileKind {
	return algebraic.OrZero(b.IsValid(), b.profile)
}

func (b AuthorizedBaseline) Policy() GuardrailPolicy {
	return algebraic.OrZero(b.IsValid(), b.policy)
}

func (b AuthorizedBaseline) Binding() security.OperationBinding {
	return algebraic.OrZero(b.IsValid(), b.binding)
}

func (b AuthorizedBaseline) Risk() security.RiskLevel {
	return algebraic.OrZero(b.IsValid(), b.risk)
}

func (b AuthorizedBaseline) Decision() security.DecisionKind {
	if !b.IsValid() {
		return security.DecisionKindDeny
	}
	return b.decision
}

func (b AuthorizedBaseline) BaselineRank() uint8 {
	if !b.IsValid() {
		return 0
	}
	decRank := b.decision.StrictnessRank()
	ovDec := b.policy.NodeOverrides().EvaluateBinding(b.policy.ApprovalThreshold(), b.risk, b.binding)
	return min(decRank, decisionRank(ovDec))
}

func (b AuthorizedBaseline) EvalNode(nodeID string) security.GuardrailDecision {
	if !b.IsValid() {
		return security.NewDecisionDenyWithCode("invalid_baseline", "authorized baseline is uninitialized or invalid")
	}
	return b.policy.NodeOverrides().EvaluateNode(b.policy.ApprovalThreshold(), b.risk, nodeID)
}

func (b AuthorizedBaseline) CheckEffectNodes(nodeIDs ...string) error {
	if !b.IsValid() {
		return domi18n.WrapSentinel(ErrAuthorizationDenied, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "AuthorizedBaseline")))
	}
	if len(nodeIDs) == 0 {
		return nil
	}
	unique, err := canonicalEffectNodeIDs(nodeIDs)
	if err != nil {
		return err
	}
	if len(unique) == 1 && b.isExactSingleNodeBinding(unique[0]) {
		return nil
	}
	return b.verifyEffectBatch(unique)
}

func (b AuthorizedBaseline) isExactSingleNodeBinding(id string) bool {
	return b.binding.NodeID() != "" && len(b.binding.NodeIDs()) == 0 && id == b.binding.NodeID()
}

func (b AuthorizedBaseline) verifyEffectBatch(unique []string) error {
	overrides := b.policy.NodeOverrides()
	threshold := b.policy.ApprovalThreshold()
	for _, id := range unique {
		if decisionRank(overrides.EvaluateNode(threshold, b.risk, id)) >= 3 {
			return domi18n.WrapSentinel(ErrAuthorizationDenied, domi18n.EF(ErrScopeEscalated, domi18n.KeyGateReasonNodeOverrideDeny))
		}
	}
	if b.profile.EnforcesGuardrailThresholds() || !b.profile.IsValid() {
		batchRank := decisionRank(overrides.EvaluateBatch(threshold, b.risk, unique...))
		if batchRank >= 3 {
			return domi18n.WrapSentinel(ErrAuthorizationDenied, domi18n.EF(ErrScopeEscalated, domi18n.KeyGateReasonNodeOverrideDeny))
		}
		if batchRank > b.BaselineRank() {
			return domi18n.EF(ErrScopeEscalated, domi18n.KeyGateReasonNodeOverrideAppr)
		}
	}
	return nil
}

func canonicalEffectNodeIDs(nodeIDs []string) ([]string, error) {
	out := make([]string, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		if id == "" || !security.IsValidNodeID(id) {
			return nil, domi18n.WrapSentinel(ErrAuthorizationDenied, domi18n.EF(ErrScopeEscalated, domi18n.KeyGateReasonNodeOverrideDeny))
		}
		out = append(out, id)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func decisionRank(dec security.GuardrailDecision) uint8 {
	if dec == nil || !dec.IsValid() {
		return 3
	}
	return dec.Kind().StrictnessRank()
}
