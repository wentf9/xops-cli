package security

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

//xops:opaque
//xops:failclosed
type NodeOverrideRule struct {
	pattern           string
	approvalThreshold RiskLevel
	decisionFloor     DecisionKind
	valid             bool
}

func NewNodeOverrideRule(pattern string, approvalThreshold RiskLevel) (NodeOverrideRule, error) {
	return NewNodeOverrideRuleWithFloor(pattern, approvalThreshold, DecisionKindAllow)
}

func NewNodeOverrideRuleWithFloor(pattern string, approvalThreshold RiskLevel, decisionFloor DecisionKind) (NodeOverrideRule, error) {
	if err := ValidateGlob(pattern); err != nil {
		return NodeOverrideRule{}, domi18n.WrapSentinel(ErrInvalidNodeOverride, err)
	}
	if !approvalThreshold.IsValid() {
		return NodeOverrideRule{}, domi18n.WrapSentinel(ErrInvalidNodeOverride, ErrInvalidRiskLevel)
	}
	if !decisionFloor.IsValid() {
		return NodeOverrideRule{}, domi18n.WrapSentinel(ErrInvalidNodeOverride, ErrInvalidDecision)
	}
	return NodeOverrideRule{pattern: pattern, approvalThreshold: approvalThreshold, decisionFloor: decisionFloor, valid: true}, nil
}

func (r NodeOverrideRule) IsValid() bool {
	return r.valid && r.pattern != "" && r.approvalThreshold.IsValid() && r.decisionFloor.IsValid()
}

func (r NodeOverrideRule) IsZero() bool { return !r.IsValid() }

func (r NodeOverrideRule) Pattern() string { return r.pattern }

func (r NodeOverrideRule) ApprovalThreshold() RiskLevel {
	if !r.IsValid() {
		return RiskUnknown
	}
	return r.approvalThreshold
}

func (r NodeOverrideRule) DecisionFloor() DecisionKind {
	if !r.IsValid() {
		return DecisionKindDeny
	}
	return r.decisionFloor
}

func (r NodeOverrideRule) Equal(other NodeOverrideRule) bool {
	return r.IsValid() && other.IsValid() && r.pattern == other.pattern &&
		r.approvalThreshold == other.approvalThreshold && r.decisionFloor == other.decisionFloor
}

func (r NodeOverrideRule) CombineSamePattern(other NodeOverrideRule) NodeOverrideRule {
	if !r.IsValid() || !other.IsValid() || r.pattern != other.pattern {
		return NodeOverrideRule{}
	}
	th, fl := r.approvalThreshold.StrictestThreshold(other.approvalThreshold), r.decisionFloor.Join(other.decisionFloor)
	if !th.IsValid() || !fl.IsValid() {
		return NodeOverrideRule{}
	}
	return NodeOverrideRule{pattern: r.pattern, approvalThreshold: th, decisionFloor: fl, valid: true}
}

type nodeOverrideRuleWire struct {
	Pattern           algebraic.Option[string]       `json:"pattern"`
	ApprovalThreshold algebraic.Option[RiskLevel]    `json:"approval_threshold"`
	DecisionFloor     algebraic.Option[DecisionKind] `json:"decision_floor"`
}

func (r NodeOverrideRule) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !r.IsValid() {
		return ErrInvalidNodeOverride
	}
	return jsonv2.MarshalEncode(enc, nodeOverrideRuleWire{
		Pattern: algebraic.Some(r.pattern), ApprovalThreshold: algebraic.Some(r.approvalThreshold),
		DecisionFloor: algebraic.Some(r.decisionFloor),
	})
}

func (r *NodeOverrideRule) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(r, dec, ErrInvalidNodeOverride, func(w nodeOverrideRuleWire) (NodeOverrideRule, error) {
		pat, okP := w.Pattern.Get()
		th, okT := w.ApprovalThreshold.Get()
		fl, okF := w.DecisionFloor.Get()
		if !okP || !okT || !okF {
			return NodeOverrideRule{}, domi18n.EF(ErrInvalidNodeOverride, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", "pattern/approval_threshold/decision_floor"))
		}
		return NewNodeOverrideRuleWithFloor(pat, th, fl)
	})
}

//xops:opaque
//xops:failclosed
type NodeOverrides struct {
	rules []NodeOverrideRule
	valid bool
}

func EmptyNodeOverrides() NodeOverrides { return NodeOverrides{valid: true} }

func NewNodeOverrides(rules ...NodeOverrideRule) (NodeOverrides, error) {
	if len(rules) == 0 {
		return EmptyNodeOverrides(), nil
	}
	cloned := make([]NodeOverrideRule, len(rules))
	for i, rule := range rules {
		if !rule.IsValid() {
			return NodeOverrides{}, domi18n.EF(ErrInvalidNodeOverride, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "rules"), domi18n.Int("index", i))
		}
		cloned[i] = rule
	}
	return NodeOverrides{rules: sortAndMergeByKey(cloned, NodeOverrideRule.Pattern, NodeOverrideRule.CombineSamePattern), valid: true}, nil
}

func NewNodeOverridesFromMap(entries map[string]RiskLevel) (NodeOverrides, error) {
	if len(entries) == 0 {
		return EmptyNodeOverrides(), nil
	}
	rules := make([]NodeOverrideRule, 0, len(entries))
	for _, pattern := range slices.Sorted(maps.Keys(entries)) {
		rule, err := NewNodeOverrideRule(pattern, entries[pattern])
		if err != nil {
			return NodeOverrides{}, err
		}
		rules = append(rules, rule)
	}
	return NodeOverrides{rules: rules, valid: true}, nil
}

func (o NodeOverrides) IsValid() bool {
	return o.valid && !slices.ContainsFunc(o.rules, NodeOverrideRule.IsZero)
}

func (o NodeOverrides) IsZero() bool { return !o.IsValid() }

func (o NodeOverrides) Len() int { return algebraic.OrZero(o.IsValid(), len(o.rules)) }

func (o NodeOverrides) Rules() []NodeOverrideRule {
	if !o.IsValid() {
		return nil
	}
	return slices.Clone(o.rules)
}

func (o NodeOverrides) Equal(other NodeOverrides) bool {
	return o.IsValid() && other.IsValid() && slices.EqualFunc(o.rules, other.rules, NodeOverrideRule.Equal)
}

func (o NodeOverrides) Join(other NodeOverrides) NodeOverrides {
	if !o.IsValid() || !other.IsValid() {
		return NodeOverrides{}
	}
	merged := append(slices.Clone(o.rules), other.rules...)
	return NodeOverrides{rules: sortAndMergeByKey(merged, NodeOverrideRule.Pattern, NodeOverrideRule.CombineSamePattern), valid: true}
}

func (o NodeOverrides) matchRules(nodeID string) (matchedAny bool, threshold RiskLevel, floor DecisionKind, err error) {
	if !IsValidNodeID(nodeID) {
		return false, RiskUnknown, DecisionKindDeny, domi18n.EF(ErrInvalidNodeOverride, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "node_id"), domi18n.BoundStr("value", nodeID))
	}
	threshold, floor = RiskDangerous, DecisionKindAllow
	for _, rule := range o.rules {
		matched, matchErr := MatchGlob(rule.pattern, nodeID)
		if matchErr != nil {
			return false, RiskUnknown, DecisionKindDeny, domi18n.WrapSentinel(ErrInvalidNodeOverride, matchErr)
		}
		if matched {
			threshold = threshold.StrictestThreshold(rule.approvalThreshold)
			floor = floor.Join(rule.decisionFloor)
			matchedAny = true
		}
	}
	return matchedAny, threshold, floor, nil
}

func (o NodeOverrides) ResolveThreshold(baseThreshold RiskLevel, nodeID string) (RiskLevel, error) {
	if !o.IsValid() {
		return RiskUnknown, ErrInvalidNodeOverride
	}
	if !baseThreshold.IsValid() {
		return RiskUnknown, ErrInvalidRiskLevel
	}
	if nodeID == "" {
		return baseThreshold, nil
	}
	matchedAny, strictest, _, err := o.matchRules(nodeID)
	if err != nil {
		return RiskUnknown, err
	}
	if matchedAny {
		return strictest, nil
	}
	return baseThreshold, nil
}

func (o NodeOverrides) ResolveBatchThreshold(baseThreshold RiskLevel, nodeIDs ...string) (RiskLevel, error) {
	if !o.IsValid() {
		return RiskUnknown, ErrInvalidNodeOverride
	}
	acc, err := o.ResolveThreshold(baseThreshold, "")
	if err != nil {
		return RiskUnknown, err
	}
	for _, nodeID := range nodeIDs {
		resolved, err := o.ResolveThreshold(baseThreshold, nodeID)
		if err != nil {
			return RiskUnknown, err
		}
		acc = acc.StrictestThreshold(resolved)
	}
	return acc, nil
}

func (o NodeOverrides) EvaluateNode(baseThreshold, opRisk RiskLevel, nodeID string) GuardrailDecision {
	if !o.IsValid() {
		return NewDecisionDenyWithCode("invalid_overrides", "node overrides set is uninitialized or invalid")
	}
	if !baseThreshold.IsValid() || !opRisk.IsValid() || nodeID == "" {
		return EvaluateThreshold(opRisk, baseThreshold)
	}
	matchedAny, strictest, floor, err := o.matchRules(nodeID)
	if err != nil {
		return NewDecisionDenyWithCode("invalid_node_id", err.Error())
	}
	if !matchedAny {
		return EvaluateThreshold(opRisk, baseThreshold)
	}
	return JoinDecisions(EvaluateThreshold(opRisk, strictest), decisionFromFloor(floor, opRisk))
}

func (o NodeOverrides) EvaluateBatch(baseThreshold, opRisk RiskLevel, nodeIDs ...string) GuardrailDecision {
	acc := o.EvaluateNode(baseThreshold, opRisk, "")
	if !o.IsValid() || !baseThreshold.IsValid() || !opRisk.IsValid() {
		return acc
	}
	for _, nodeID := range nodeIDs {
		acc = JoinDecisions(acc, o.EvaluateNode(baseThreshold, opRisk, nodeID))
	}
	return acc
}

func (o NodeOverrides) EvaluateBinding(baseThreshold, opRisk RiskLevel, binding OperationBinding) GuardrailDecision {
	if !o.IsValid() {
		return NewDecisionDenyWithCode("invalid_overrides", "node overrides set is uninitialized or invalid")
	}
	if !binding.IsValid() {
		return NewDecisionDenyWithCode("invalid_binding", "operation binding is uninitialized or invalid")
	}
	if !baseThreshold.IsValid() || !opRisk.IsValid() {
		return EvaluateThreshold(opRisk, baseThreshold)
	}
	if len(binding.nodeIDs) == 0 {
		return o.EvaluateNode(baseThreshold, opRisk, binding.nodeID)
	}
	if binding.nodeID == "" {
		return o.EvaluateBatch(baseThreshold, opRisk, binding.nodeIDs...)
	}
	all := make([]string, 0, len(binding.nodeIDs)+1)
	all = append(all, binding.nodeID)
	all = append(all, binding.nodeIDs...)
	return o.EvaluateBatch(baseThreshold, opRisk, all...)
}

func decisionFromFloor(floor DecisionKind, opRisk RiskLevel) GuardrailDecision {
	switch floor {
	case DecisionKindAllow:
		return NewDecisionAllow("node override permits threshold evaluation")
	case DecisionKindNeedApproval:
		if !opRisk.IsValid() {
			return NewDecisionDenyWithCode("unknown_risk", "node override approval floor with unknown risk")
		}
		return &DecisionNeedApproval{risk: opRisk, reason: "node override requires explicit approval", valid: true}
	default:
		return NewDecisionDenyWithCode("node_override_deny", "node override denies operation")
	}
}

func (o NodeOverrides) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !o.IsValid() {
		return ErrInvalidNodeOverride
	}
	rules := o.rules
	if rules == nil {
		rules = []NodeOverrideRule{}
	}
	return jsonv2.MarshalEncode(enc, rules)
}

func (o *NodeOverrides) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(o, dec, ErrInvalidNodeOverride, func(rules []NodeOverrideRule) (NodeOverrides, error) {
		return NewNodeOverrides(rules...)
	})
}
