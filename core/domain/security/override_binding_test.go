package security

import (
	"testing"
)

func mustBinding(t *testing.T, nodeID string, nodeIDs ...string) OperationBinding {
	t.Helper()
	b, err := NewOperationBinding(OperationBindingSpec{
		Capability: CapabilityMutate,
		Tool:       "ssh",
		Action:     "exec",
		NodeID:     nodeID,
		NodeIDs:    nodeIDs,
	})
	if err != nil {
		t.Fatalf("NewOperationBinding(nodeID=%q, nodeIDs=%v) 失败: %v", nodeID, nodeIDs, err)
	}
	return b
}

func TestNodeOverridesEvaluateBindingSingleGlobalAndMultiSemantics(t *testing.T) {
	overrides, err := NewNodeOverrides(
		mustOverrideRule(t, "dev-*", RiskDangerous, DecisionKindAllow),
		mustOverrideRule(t, "prod-*", RiskSafe, DecisionKindAllow),
		mustOverrideRule(t, "locked-*", RiskDangerous, DecisionKindDeny),
	)
	if err != nil {
		t.Fatalf("NewNodeOverrides 失败: %v", err)
	}

	// 1. 单节点（NodeIDs 为空）：允许 dev-* 放宽，prod-* 收紧，locked-* 拒绝。
	if d := overrides.EvaluateBinding(RiskModerate, RiskModerate, mustBinding(t, "dev-01")); d.Kind() != DecisionKindAllow {
		t.Fatalf("单节点 dev-01 应放宽为 Allow，实际=%v", d.Kind())
	}
	if d := overrides.EvaluateBinding(RiskModerate, RiskSafe, mustBinding(t, "prod-01")); d.Kind() != DecisionKindNeedApproval {
		t.Fatalf("单节点 prod-01 应按收紧阈值 RiskSafe 需审批，实际=%v", d.Kind())
	}
	if d := overrides.EvaluateBinding(RiskDangerous, RiskSafe, mustBinding(t, "locked-01")); d.Kind() != DecisionKindDeny {
		t.Fatalf("单节点 locked-01 应由 Deny 支配，实际=%v", d.Kind())
	}

	// 2. 全局空节点（NodeID="" 且 NodeIDs 为空）：严格走全局 baseThreshold。
	globalBinding := mustBinding(t, "")
	if d := overrides.EvaluateBinding(RiskModerate, RiskSafe, globalBinding); d.Kind() != DecisionKindAllow {
		t.Fatalf("全局 Safe < Moderate 期望 Allow，实际=%v", d.Kind())
	}
	if d := overrides.EvaluateBinding(RiskModerate, RiskModerate, globalBinding); d.Kind() != DecisionKindNeedApproval {
		t.Fatalf("全局 Moderate >= Moderate 期望 NeedApproval，实际=%v", d.Kind())
	}

	// 3. 多目标（NodeIDs 非空）：始终从全局阈值起步单调折叠，即使仅含宽松节点也不放宽。
	if d := overrides.EvaluateBinding(RiskModerate, RiskModerate, mustBinding(t, "", "dev-01")); d.Kind() != DecisionKindNeedApproval {
		t.Fatalf("仅 NodeIDs=[dev-01] 不得弱化全局 Moderate 阈值，实际=%v", d.Kind())
	}
	if d := overrides.EvaluateBinding(RiskModerate, RiskModerate, mustBinding(t, "dev-01", "dev-02")); d.Kind() != DecisionKindNeedApproval {
		t.Fatalf("主节点+多节点全为宽松 dev-* 时仍不得弱化全局阈值，实际=%v", d.Kind())
	}

	// 4. 主 NodeID 与 NodeIDs 合并及 Deny 支配（包含主节点不在 NodeIDs 与反序场景）。
	assertPrimaryAndBatchMerge(t, overrides)
}

func assertPrimaryAndBatchMerge(t *testing.T, overrides NodeOverrides) {
	t.Helper()
	// 主节点为 prod-01、NodeIDs 为 dev-01：主节点必须参与 EvaluateBatch，不得漏判。
	dPrimaryProd := overrides.EvaluateBinding(RiskDangerous, RiskSafe, mustBinding(t, "prod-01", "dev-01"))
	dListProd := overrides.EvaluateBinding(RiskDangerous, RiskSafe, mustBinding(t, "dev-01", "prod-01"))
	if dPrimaryProd.Kind() != DecisionKindNeedApproval || !EqualDecision(dPrimaryProd, dListProd) {
		t.Fatalf("主节点与 NodeIDs 合并期望 NeedApproval 且顺序无关: primary=%#v list=%#v", dPrimaryProd, dListProd)
	}

	// 主节点重复出现在 NodeIDs 中满足幂等律。
	dDup := overrides.EvaluateBinding(RiskDangerous, RiskSafe, mustBinding(t, "prod-01", "prod-01", "dev-01"))
	if !EqualDecision(dPrimaryProd, dDup) {
		t.Fatalf("重复主节点不满足幂等律: want=%#v got=%#v", dPrimaryProd, dDup)
	}

	// Deny 支配：主节点或 NodeIDs 任一命中 locked-* 均折叠为 *DecisionDeny。
	for _, b := range []OperationBinding{
		mustBinding(t, "locked-01", "dev-01", "prod-01"),
		mustBinding(t, "dev-01", "prod-01", "locked-01"),
		mustBinding(t, "", "prod-01", "locked-01"),
	} {
		d := overrides.EvaluateBinding(RiskDangerous, RiskSafe, b)
		if deny, ok := d.(*DecisionDeny); !ok || deny.Kind() != DecisionKindDeny {
			t.Fatalf("含 locked-* 的绑定期望 *DecisionDeny，实际=%#v", d)
		}
	}
}

func TestNodeOverridesEvaluateBindingFailClosed(t *testing.T) {
	validBinding := mustBinding(t, "app-01")
	empty := EmptyNodeOverrides()
	var zeroOverrides NodeOverrides
	var zeroBinding OperationBinding

	// 零值 NodeOverrides 失败关闭。
	if d := zeroOverrides.EvaluateBinding(RiskModerate, RiskSafe, validBinding); d.Kind() != DecisionKindDeny {
		t.Fatalf("零值 NodeOverrides 期望 Deny，实际=%v", d.Kind())
	} else if deny, ok := d.(*DecisionDeny); !ok || deny.Code() != "invalid_overrides" {
		t.Fatalf("零值 NodeOverrides 期望 invalid_overrides，实际=%#v", d)
	}

	// 零值 OperationBinding 失败关闭。
	if d := empty.EvaluateBinding(RiskModerate, RiskSafe, zeroBinding); d.Kind() != DecisionKindDeny {
		t.Fatalf("零值 OperationBinding 期望 Deny，实际=%v", d.Kind())
	} else if deny, ok := d.(*DecisionDeny); !ok || deny.Code() != "invalid_binding" {
		t.Fatalf("零值 OperationBinding 期望 invalid_binding，实际=%#v", d)
	}

	// 非法阈值与非法操作风险失败关闭。
	for _, tc := range []struct {
		name     string
		base     RiskLevel
		opRisk   RiskLevel
		wantCode string
	}{
		{"unknown_op_risk", RiskModerate, RiskUnknown, "unknown_risk"},
		{"out_of_range_op_risk", RiskModerate, RiskLevel(99), "unknown_risk"},
		{"unknown_threshold", RiskUnknown, RiskSafe, "invalid_threshold"},
		{"out_of_range_threshold", RiskLevel(99), RiskSafe, "invalid_threshold"},
	} {
		d := empty.EvaluateBinding(tc.base, tc.opRisk, validBinding)
		deny, ok := d.(*DecisionDeny)
		if !ok || deny.Kind() != DecisionKindDeny || deny.Code() != tc.wantCode {
			t.Fatalf("%s: 期望 *DecisionDeny(%q)，实际=%#v", tc.name, tc.wantCode, d)
		}
	}

	// 有效 EmptyNodeOverrides 对合法单/多目标绑定正常退化至全局阈值。
	if d := empty.EvaluateBinding(RiskModerate, RiskSafe, mustBinding(t, "app-01", "app-02")); d.Kind() != DecisionKindAllow {
		t.Fatalf("EmptyNodeOverrides 多目标 Safe < Moderate 期望 Allow，实际=%v", d.Kind())
	}
	if d := empty.EvaluateBinding(RiskModerate, RiskDangerous, mustBinding(t, "app-01", "app-02")); d.Kind() != DecisionKindNeedApproval {
		t.Fatalf("EmptyNodeOverrides 多目标 Dangerous >= Moderate 期望 NeedApproval，实际=%v", d.Kind())
	}
}
