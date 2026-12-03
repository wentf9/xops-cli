package plan

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
)

// TargetPolicyBinding 表示连接目标的调度槽位标识（SlotID）与授权策略主体集（PolicySubjects）的不可变绑定投影：
//   - 将批内无碰撞调度槽位（可能为多用户/非 22 端口合成的 adhoc-* ID）与送入 Gate node_overrides 求值的完整策略主体集解耦；
//   - OriginManaged 强制 SlotID == hop.NodeID() 且 PolicySubjects 恒为 [hop.NodeID()]；
//   - OriginAdHoc 确定性聚合槽位、末跳节点名、原始主机名、规范端点主机名及可选冻结规范域名/解析 IP 及其小写形式；
//   - 零值恒无效并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type TargetPolicyBinding struct {
	slotID         string
	policySubjects []string
	origin         option.OriginKind
	valid          bool
}

// DeriveTargetPolicyBinding 从已封装连接计划的末跳（最终目标主机）派生不可变 TargetPolicyBinding；
// 计划无效、末跳缺失或槽位与来源不变量冲突时严格失败关闭。
func DeriveTargetPolicyBinding(slotID string, connPlan SealedConnectionPlan) (TargetPolicyBinding, error) {
	if !connPlan.IsValid() {
		return TargetPolicyBinding{}, ErrInvalidConnectionPlan
	}
	targetHop, ok := connPlan.Target()
	if !ok {
		return TargetPolicyBinding{}, ErrInvalidConnectionPlan
	}
	return DeriveTargetPolicyBindingFromHop(slotID, targetHop)
}

// DeriveTargetPolicyBindingFromHop 从单跳目标规格派生不可变 TargetPolicyBinding：
//   - OriginManaged：slotID 为空时自动取 hop.NodeID()，非空且不等于 hop.NodeID() 时严格报错，PolicySubjects 恒为 [hop.NodeID()]；
//   - OriginAdHoc：有效 slotID（为空则取 hop.NodeID()）须通过 security.IsValidNodeID，
//     聚合全部候选策略主体及小写形式、经 security.IsValidNodeID 过滤并按字典序排序去重。
func DeriveTargetPolicyBindingFromHop(slotID string, hop HopSpec) (TargetPolicyBinding, error) {
	if !hop.IsValid() {
		return TargetPolicyBinding{}, ErrInvalidHopSpec
	}
	switch hop.Origin() {
	case option.OriginManaged:
		return deriveManagedPolicyBinding(slotID, hop)
	case option.OriginAdHoc:
		return deriveAdHocPolicyBinding(slotID, hop)
	default:
		return TargetPolicyBinding{}, domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "origin"))
	}
}

func deriveManagedPolicyBinding(slotID string, hop HopSpec) (TargetPolicyBinding, error) {
	nodeID := hop.NodeID()
	if !security.IsValidNodeID(nodeID) {
		return TargetPolicyBinding{}, domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "node_id"), domi18n.BoundStr("value", nodeID))
	}
	if slotID != "" && slotID != nodeID {
		return TargetPolicyBinding{}, domi18n.EF(
			ErrInvalidHopSpec,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "slot_id"),
			domi18n.BoundStr("actual", slotID),
			domi18n.BoundStr("expected", nodeID),
		)
	}
	return TargetPolicyBinding{
		slotID:         nodeID,
		policySubjects: []string{nodeID},
		origin:         option.OriginManaged,
		valid:          true,
	}, nil
}

func deriveAdHocPolicyBinding(slotID string, hop HopSpec) (TargetPolicyBinding, error) {
	slot := slotID
	if slot == "" {
		slot = hop.NodeID()
	}
	if !security.IsValidNodeID(slot) {
		return TargetPolicyBinding{}, domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "slot_id"), domi18n.BoundStr("value", slot))
	}
	subjects := collectAdHocPolicySubjects(slot, hop)
	if len(subjects) == 0 {
		return TargetPolicyBinding{}, domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "policy_subjects"))
	}
	return TargetPolicyBinding{
		slotID:         slot,
		policySubjects: subjects,
		origin:         option.OriginAdHoc,
		valid:          true,
	}, nil
}

func collectAdHocPolicySubjects(slot string, hop HopSpec) []string {
	seen := make(map[string]bool, 10)
	out := make([]string, 0, 10)
	add := func(cand string) {
		if cand == "" || seen[cand] || !security.IsValidNodeID(cand) {
			return
		}
		seen[cand] = true
		out = append(out, cand)
	}
	addWithLower := func(cand string) {
		add(cand)
		add(strings.ToLower(cand))
	}
	addWithLower(slot)
	addWithLower(hop.NodeID())
	addWithLower(hop.OriginalHost().String())
	addWithLower(hop.Endpoint().Host().String())
	if ch, ok := hop.CanonicalHost().Get(); ok {
		addWithLower(ch.String())
	}
	if rep, ok := hop.ResolvedEndpoint().Get(); ok {
		addWithLower(rep.Host().String())
	}
	slices.Sort(out)
	return out
}

// IsValid 报告 TargetPolicyBinding 是否经构造器有效派生且槽位、来源与策略主体集均合法。
func (b TargetPolicyBinding) IsValid() bool {
	return b.valid && b.origin.IsValid() && security.IsValidNodeID(b.slotID) &&
		len(b.policySubjects) > 0 && !slices.ContainsFunc(b.policySubjects, func(s string) bool { return !security.IsValidNodeID(s) })
}

// IsZero 报告 TargetPolicyBinding 是否为无效零值。
func (b TargetPolicyBinding) IsZero() bool { return !b.IsValid() }

// SlotID 返回批内无碰撞调度槽位标识；无效零值返回空串。
func (b TargetPolicyBinding) SlotID() string { return pickIf(b.IsValid(), b.slotID, "") }

// Origin 返回目标来源类别；无效零值返回 option.OriginInvalid。
func (b TargetPolicyBinding) Origin() option.OriginKind {
	return pickIf(b.IsValid(), b.origin, option.OriginInvalid)
}

// PolicySubjects 返回字典序去重后的授权策略主体集防御性拷贝；无效零值返回 nil。
func (b TargetPolicyBinding) PolicySubjects() []string {
	if !b.IsValid() {
		return nil
	}
	return slices.Clone(b.policySubjects)
}

// Equal 严格比对两个 TargetPolicyBinding 是否均有效且槽位、来源与策略主体集完全一致（零值永不相等）。
func (b TargetPolicyBinding) Equal(other TargetPolicyBinding) bool {
	return b.IsValid() && other.IsValid() && b.slotID == other.slotID &&
		b.origin == other.origin && slices.Equal(b.policySubjects, other.policySubjects)
}

// GateNodeIDs 返回单目标 OperationBindingSpec.NodeIDs 应携带的策略主体投影：
// 无效零值返回 nil；当 PolicySubjects 退化为精确单元素 [SlotID] 时返回 nil（保持 Managed 与平凡小写 AdHoc 审批信封摘要与单节点放宽零回归）；
// 其余多主体或槽位与主体存在差异的 AdHoc 场景返回完整 PolicySubjects 拷贝交 Gate EvaluateBatch 求值。
func (b TargetPolicyBinding) GateNodeIDs() []string {
	if !b.IsValid() {
		return nil
	}
	if len(b.policySubjects) == 1 && b.policySubjects[0] == b.slotID {
		return nil
	}
	return slices.Clone(b.policySubjects)
}

// BindPlanTarget 校验连接计划并派生 TargetPolicyBinding，将目标槽位、策略主体投影、末跳端点与计划摘要
// 原子回填至 spec（保留调用方已填写的能力/工具/动作/路径/命令摘要/参数字段）。
func BindPlanTarget(connPlan SealedConnectionPlan, slotID string, spec security.OperationBindingSpec) (security.OperationBindingSpec, error) {
	if !connPlan.IsValid() {
		return security.OperationBindingSpec{}, ErrInvalidConnectionPlan
	}
	targetHop, ok := connPlan.Target()
	if !ok {
		return security.OperationBindingSpec{}, ErrInvalidConnectionPlan
	}
	tb, err := DeriveTargetPolicyBindingFromHop(slotID, targetHop)
	if err != nil {
		return security.OperationBindingSpec{}, err
	}
	pd := connPlan.PlanDigest().SecurityDigest()
	if !pd.IsValid() {
		return security.OperationBindingSpec{}, ErrInvalidConnectionPlan
	}
	spec.NodeID = tb.SlotID()
	spec.NodeIDs = tb.GateNodeIDs()
	spec.Endpoint = algebraic.Some(targetHop.Endpoint())
	spec.PlanDigest = algebraic.Some(pd)
	return spec, nil
}

// MergePolicySubjects 校验并聚合多目标 TargetPolicyBinding 的全部授权策略主体，返回字典序排序去重结果；
// 空入参或任一绑定无效时严格失败关闭报错。
func MergePolicySubjects(bindings ...TargetPolicyBinding) ([]string, error) {
	if len(bindings) == 0 {
		return nil, domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "policy_bindings"))
	}
	seen := make(map[string]bool, len(bindings)*2)
	out := make([]string, 0, len(bindings)*2)
	for i, b := range bindings {
		if !b.IsValid() {
			return nil, domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "policy_bindings"), domi18n.Int("index", i))
		}
		for _, subj := range b.policySubjects {
			if !seen[subj] {
				seen[subj] = true
				out = append(out, subj)
			}
		}
	}
	slices.Sort(out)
	return out, nil
}
