package secutil

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// 与父包 security 对齐的枚举编码常量，供无状态规则折叠与作用域升级对比使用。
const (
	RiskUnknownCode   uint8 = 0
	RiskSafeCode      uint8 = 1
	RiskDangerousCode uint8 = 3

	DecisionDenyCode         uint8 = 0
	DecisionNeedApprovalCode uint8 = 1
	DecisionAllowCode        uint8 = 2

	EscalationInvalidInputCode        uint8 = 1
	EscalationCapabilityDriftCode     uint8 = 2
	EscalationTargetNodeDriftCode     uint8 = 3
	EscalationEndpointDriftCode       uint8 = 4
	EscalationVerdictTightenedCode    uint8 = 5
	EscalationRiskIncreasedCode       uint8 = 6
	EscalationDecisionTightenedCode   uint8 = 7
	EscalationDecisionRiskIncrCode    uint8 = 8
	EscalationProtectedTransitionCode uint8 = 9
	EscalationProtectedRedirectCode   uint8 = 10
	EscalationRecursiveExpandedCode   uint8 = 11
	EscalationPathPresenceDriftCode   uint8 = 12
)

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
	threshold, floor = RiskDangerousCode, DecisionAllowCode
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
	if a >= RiskSafeCode && a <= RiskDangerousCode && b >= RiskSafeCode && b <= RiskDangerousCode {
		return min(a, b)
	}
	return RiskUnknownCode
}

func joinDecisionKindCode(a, b uint8) uint8 {
	if a <= DecisionAllowCode && b <= DecisionAllowCode {
		return min(a, b)
	}
	return DecisionDenyCode
}

// ResolveThresholdForNode 计算单节点在规则集上的有效审批阈值编码；空 nodeID 走全局 baseThreshold。
func ResolveThresholdForNode(rules []OverrideRuleEntry, baseThreshold uint8, nodeID string, overrideErr, riskErr, globErr error) (uint8, error) {
	if baseThreshold < RiskSafeCode || baseThreshold > RiskDangerousCode {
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
		if r < EscalationInvalidInputCode || r > EscalationPathPresenceDriftCode || slices.Contains(reasons, r) {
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
