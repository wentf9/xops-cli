package gate

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate/internal/policyeval"
)

// AuthorizedBaseline 是仅可由活跃未吊销的 Authorized[C].Baseline() 投影生成的不可变纯值授权基线快照：
//   - 全字段私有且标注 //xops:opaque 与 //xops:failclosed，包外任何调用方均无法凭空伪造；
//   - 不持有 revoked *atomic.Bool 指针或 Authorizer 接口，满足 xopsvet/linearlease 零借用逃逸不变量；
//   - 通过 CheckEffectNodes 在资产写路径提交前强制实施「门控基线守恒定理」，杜绝单节点放宽越权触及兄弟/衍生节点。
//
//xops:opaque
//xops:failclosed
type AuthorizedBaseline struct {
	profile  PolicyProfileKind
	policy   GuardrailPolicy
	binding  security.OperationBinding
	risk     security.RiskLevel
	decision security.DecisionKind
	valid    bool
}

// IsValid 报告授权基线快照是否经合法签发且全部核心字段有效（决策恒为 Allow 或 NeedApproval）。
func (b AuthorizedBaseline) IsValid() bool {
	return b.valid && b.profile.IsValid() && b.policy.IsValid() && b.binding.IsValid() &&
		b.risk.IsValid() && b.decision.IsValid() && b.decision != security.DecisionKindDeny
}

// IsZero 报告授权基线快照是否为无效零值。
func (b AuthorizedBaseline) IsZero() bool { return !b.IsValid() }

// Profile 返回签发本基线时的策略配置档；无效零值返回 PolicyProfileInvalid。
func (b AuthorizedBaseline) Profile() PolicyProfileKind {
	return policyeval.ValidOrZero(b.IsValid(), b.profile)
}

// Policy 返回签发本基线时的不可变护栏策略副本；无效零值返回零值策略。
func (b AuthorizedBaseline) Policy() GuardrailPolicy {
	return policyeval.ValidOrZero(b.IsValid(), b.policy)
}

// Binding 返回外层门控审定的规范 OperationBinding；无效零值返回零值绑定。
func (b AuthorizedBaseline) Binding() security.OperationBinding {
	return policyeval.ValidOrZero(b.IsValid(), b.binding)
}

// Risk 返回外层门控最终审定的有效操作风险等级；无效零值返回 RiskUnknown。
func (b AuthorizedBaseline) Risk() security.RiskLevel {
	return policyeval.ValidOrZero(b.IsValid(), b.risk)
}

// Decision 返回外层门控最终授权决策类别；无效零值失败关闭返回 DecisionKindDeny。
func (b AuthorizedBaseline) Decision() security.DecisionKind {
	if !b.IsValid() {
		return security.DecisionKindDeny
	}
	return b.decision
}

// BaselineRank 返回外层已通过门控审定的有效安全基线严苛度秩：
//   - 有效基线取 min(rank(decision), rank(EvaluateBinding(threshold, risk, binding))) ∈ {1(Allow), 2(NeedApproval)}；
//   - 无效零值基线严格失败关闭返回 0，确保任何需要校验的目标均无法绕过审批守卫。
func (b AuthorizedBaseline) BaselineRank() uint8 {
	if !b.IsValid() {
		return 0
	}
	decRank := b.decision.StrictnessRank()
	ovDec := b.policy.NodeOverrides().EvaluateBinding(b.policy.ApprovalThreshold(), b.risk, b.binding)
	return min(decRank, decisionRank(ovDec))
}

// EvalNode 在当前授权基线的护栏策略与有效操作风险下评估单个目标节点；无效基线严格失败关闭返回 *security.DecisionDeny。
func (b AuthorizedBaseline) EvalNode(nodeID string) security.GuardrailDecision {
	if !b.IsValid() {
		return security.NewDecisionDenyWithCode("invalid_baseline", "authorized baseline is uninitialized or invalid")
	}
	return b.policy.NodeOverrides().EvaluateNode(b.policy.ApprovalThreshold(), b.risk, nodeID)
}

// CheckEffectNodes 对本次变更实际触及的目标节点集合执行「门控基线守恒定理」校验：
//   - 无效零值基线始终失败关闭返回 ErrAuthorizationDenied；
//   - 空节点集直接放行；
//   - 去重后仅含单节点且精确等于外层单节点绑定（binding.NodeID() != "" && len(binding.NodeIDs()) == 0 && id == binding.NodeID()）
//     时直接放行，完整保留单节点放宽规则语义；
//   - 其余一切情形（触及 >= 2 节点或存在未绑定残差节点）：
//     全 Profile（含 DirectOperator）拦截任意 Deny（或非法节点 ID），返回 ErrAuthorizationDenied + ErrScopeEscalated；
//     强制审批 Profile（EnforcesGuardrailThresholds() || !Profile.IsValid()）强制 EvaluateBatch 严苛度 <= BaselineRank()，
//     否则返回 ErrScopeEscalated（KeyGateReasonNodeOverrideAppr）。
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
