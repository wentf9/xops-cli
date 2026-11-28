package secutil

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// RiskLevel 底层连续编码与有效边界常量，由父包 security.RiskLevel 单源派生。
const (
	RiskUnknownCode uint8 = iota
	RiskSafeCode
	RiskModerateCode
	RiskDangerousCode

	RiskMinValidCode = RiskSafeCode
	RiskMaxValidCode = RiskDangerousCode
)

// DecisionKind 底层连续编码与有效边界常量，由父包 security.DecisionKind 单源派生。
const (
	DecisionDenyCode uint8 = iota
	DecisionNeedApprovalCode
	DecisionAllowCode

	DecisionMinValidCode = DecisionDenyCode
	DecisionMaxValidCode = DecisionAllowCode
)

// EscalationReason 底层连续编码与有效边界常量，由父包 security.EscalationReason 单源派生。
const (
	EscalationUnknownCode uint8 = iota
	EscalationInvalidInputCode
	EscalationCapabilityDriftCode
	EscalationTargetNodeDriftCode
	EscalationEndpointDriftCode
	EscalationVerdictTightenedCode
	EscalationRiskIncreasedCode
	EscalationDecisionTightenedCode
	EscalationDecisionRiskIncrCode
	EscalationProtectedTransitionCode
	EscalationProtectedRedirectCode
	EscalationRecursiveExpandedCode
	EscalationPathPresenceDriftCode

	EscalationMinValidCode = EscalationInvalidInputCode
	EscalationMaxValidCode = EscalationPathPresenceDriftCode
)

// RiskLevelName 返回 RiskLevel 底层编码对应的规范小写文本；越界值回退 "unknown"。
func RiskLevelName(code uint8) string {
	names := [RiskMaxValidCode + 1]string{
		RiskUnknownCode:   "unknown",
		RiskSafeCode:      "safe",
		RiskModerateCode:  "moderate",
		RiskDangerousCode: "dangerous",
	}
	if int(code) < len(names) {
		return names[code]
	}
	return names[RiskUnknownCode]
}

// DecisionKindName 返回 DecisionKind 底层编码对应的规范小写文本；越界值回退 "deny(invalid)"。
func DecisionKindName(code uint8) string {
	names := [DecisionMaxValidCode + 1]string{
		DecisionDenyCode:         "deny",
		DecisionNeedApprovalCode: "need_approval",
		DecisionAllowCode:        "allow",
	}
	if int(code) < len(names) {
		return names[code]
	}
	return "deny(invalid)"
}

// EscalationReasonName 返回 EscalationReason 底层编码对应的规范小写文本；越界值回退 "unknown"。
func EscalationReasonName(code uint8) string {
	names := [EscalationMaxValidCode + 1]string{
		EscalationUnknownCode:             "unknown",
		EscalationInvalidInputCode:        "invalid_input",
		EscalationCapabilityDriftCode:     "capability_drift",
		EscalationTargetNodeDriftCode:     "target_node_drift",
		EscalationEndpointDriftCode:       "endpoint_drift",
		EscalationVerdictTightenedCode:    "verdict_tightened",
		EscalationRiskIncreasedCode:       "risk_increased",
		EscalationDecisionTightenedCode:   "decision_tightened",
		EscalationDecisionRiskIncrCode:    "decision_risk_increased",
		EscalationProtectedTransitionCode: "protected_transition",
		EscalationProtectedRedirectCode:   "protected_redirect",
		EscalationRecursiveExpandedCode:   "recursive_expanded",
		EscalationPathPresenceDriftCode:   "path_presence_drift",
	}
	if int(code) < len(names) {
		return names[code]
	}
	return names[EscalationUnknownCode]
}

// OverrideRuleEntry 表示供无状态规则匹配折叠使用的不可变规则投影。
type OverrideRuleEntry struct {
	Pattern           string
	ApprovalThreshold uint8
	DecisionFloor     uint8
}

// MatchOverrideRules 对规则列表执行节点通配匹配，并按最严阈值（min 有效风险）与最严决策下限（min 有效决策）折叠结果。
func MatchOverrideRules(rules []OverrideRuleEntry, nodeID string, overrideErr, globErr error) (matchedAny bool, threshold, floor uint8, err error) {
	if !IsValidNodeID(nodeID) {
		return false, RiskUnknownCode, DecisionDenyCode, domi18n.EF(overrideErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "node_id"), domi18n.BoundStr("value", nodeID))
	}
	threshold, floor = RiskMaxValidCode, DecisionMaxValidCode
	for _, rule := range rules {
		matched, matchErr := MatchGlob(rule.Pattern, nodeID, globErr)
		if matchErr != nil {
			return false, RiskUnknownCode, DecisionDenyCode, domi18n.WrapSentinel(overrideErr, matchErr)
		}
		if matched {
			threshold = strictestThresholdCode(threshold, rule.ApprovalThreshold)
			floor = joinDecisionKindCode(floor, rule.DecisionFloor)
			matchedAny = true
		}
	}
	return matchedAny, threshold, floor, nil
}

func strictestThresholdCode(a, b uint8) uint8 {
	if a >= RiskMinValidCode && a <= RiskMaxValidCode && b >= RiskMinValidCode && b <= RiskMaxValidCode {
		return min(a, b)
	}
	return RiskUnknownCode
}

func joinDecisionKindCode(a, b uint8) uint8 {
	if a <= DecisionMaxValidCode && b <= DecisionMaxValidCode {
		return min(a, b)
	}
	return DecisionDenyCode
}

// ResolveThresholdForNode 计算单节点在规则集上的有效审批阈值编码；空 nodeID 走全局 baseThreshold。
func ResolveThresholdForNode(rules []OverrideRuleEntry, baseThreshold uint8, nodeID string, overrideErr, riskErr, globErr error) (uint8, error) {
	if baseThreshold < RiskMinValidCode || baseThreshold > RiskMaxValidCode {
		return RiskUnknownCode, riskErr
	}
	if nodeID == "" {
		return baseThreshold, nil
	}
	matchedAny, strictest, _, err := MatchOverrideRules(rules, nodeID, overrideErr, globErr)
	if err != nil {
		return RiskUnknownCode, err
	}
	if matchedAny {
		return strictest, nil
	}
	return baseThreshold, nil
}

// ResolveBatchThresholdForNodes 对批量节点执行从全局 baseThreshold 起步的单调严苛阈值折叠。
func ResolveBatchThresholdForNodes(rules []OverrideRuleEntry, baseThreshold uint8, nodeIDs []string, overrideErr, riskErr, globErr error) (uint8, error) {
	acc, err := ResolveThresholdForNode(rules, baseThreshold, "", overrideErr, riskErr, globErr)
	if err != nil {
		return RiskUnknownCode, err
	}
	for _, nodeID := range nodeIDs {
		resolved, err := ResolveThresholdForNode(rules, baseThreshold, nodeID, overrideErr, riskErr, globErr)
		if err != nil {
			return RiskUnknownCode, err
		}
		acc = strictestThresholdCode(acc, resolved)
	}
	return acc, nil
}

// ScopeCompareInput 承载 ScopeSnapshot 跨阶段对比所需的纯值投影（零接口与循环依赖）。
type ScopeCompareInput struct {
	Capability         uint8
	TargetNode         string
	EndpointEqual      bool
	VerdictCompare     int
	RiskCompare        int
	DecisionCompare    int
	ApprovalRiskHigher bool
	HasProtected       bool
	Paths              []PathRecord
}

// InspectScopeDiff 根据词法与规范快照的纯值投影计算确定性升级原因编码列表与新增受保护路径。
func InspectScopeDiff(lex, can ScopeCompareInput) ([]uint8, []string) {
	var reasons []uint8
	if lex.Capability != can.Capability {
		reasons = append(reasons, EscalationCapabilityDriftCode)
	}
	if lex.TargetNode != can.TargetNode {
		reasons = append(reasons, EscalationTargetNodeDriftCode)
	}
	if !lex.EndpointEqual {
		reasons = append(reasons, EscalationEndpointDriftCode)
	}
	if lex.VerdictCompare < 0 {
		reasons = append(reasons, EscalationVerdictTightenedCode)
	}
	if lex.RiskCompare > 0 {
		reasons = append(reasons, EscalationRiskIncreasedCode)
	}
	if lex.DecisionCompare > 0 {
		reasons = append(reasons, EscalationDecisionTightenedCode)
	}
	if lex.ApprovalRiskHigher {
		reasons = append(reasons, EscalationDecisionRiskIncrCode)
	}
	if (len(lex.Paths) == 0) != (len(can.Paths) == 0) {
		reasons = append(reasons, EscalationPathPresenceDriftCode)
	}
	if !lex.HasProtected && can.HasProtected {
		reasons = append(reasons, EscalationProtectedTransitionCode)
	}
	addedProtected, recursiveExpanded := DiffScopedPaths(lex.Paths, can.Paths)
	if len(addedProtected) > 0 {
		reasons = append(reasons, EscalationProtectedRedirectCode)
	}
	if recursiveExpanded {
		reasons = append(reasons, EscalationRecursiveExpandedCode)
	}
	return reasons, addedProtected
}

// ValidateEscalationWire 校验反序列化后的 ScopeEscalationResult 内部一致性（原因非空去重、路径规范化）。
func ValidateEscalationWire(escalated bool, rawReasons []uint8, rawAdded []string, baseErr error) ([]uint8, []string, error) {
	if !escalated {
		if len(rawReasons) > 0 || len(rawAdded) > 0 {
			return nil, nil, domi18n.EF(baseErr, domi18n.KeySecurityEscalationReasons)
		}
		return nil, nil, nil
	}
	if len(rawReasons) == 0 {
		return nil, nil, domi18n.EF(baseErr, domi18n.KeySecurityEscalationReasons)
	}
	reasons := make([]uint8, 0, len(rawReasons))
	for _, r := range rawReasons {
		if r < EscalationMinValidCode || r > EscalationMaxValidCode || slices.Contains(reasons, r) {
			return nil, nil, domi18n.EF(baseErr, domi18n.KeySecurityEscalationReasons)
		}
		reasons = append(reasons, r)
	}
	added, err := CanonicalizeUniqueStrings(rawAdded, "added_protected_paths", baseErr)
	if err != nil {
		return nil, nil, err
	}
	return reasons, added, nil
}
