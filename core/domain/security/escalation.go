package security

import (
	"cmp"
	"slices"
)

//xops:opaque
//xops:failclosed
type EscalationReason uint8

const (
	EscalationUnknown EscalationReason = iota
	EscalationInvalidInput
	EscalationCapabilityDrift
	EscalationTargetNodeDrift
	EscalationEndpointDrift
	EscalationVerdictTightened
	EscalationRiskIncreased
	EscalationDecisionTightened
	EscalationDecisionRiskIncreased
	EscalationProtectedTransition
	EscalationProtectedRedirect
	EscalationRecursiveExpanded
	EscalationPathPresenceDrift
)

func (r EscalationReason) IsValid() bool {
	return r >= EscalationInvalidInput && r <= EscalationPathPresenceDrift
}

func (r EscalationReason) String() string {
	return enumName(
		uint8(r),
		"unknown",
		"unknown",
		"invalid_input",
		"capability_drift",
		"target_node_drift",
		"endpoint_drift",
		"verdict_tightened",
		"risk_increased",
		"decision_tightened",
		"decision_risk_increased",
		"protected_transition",
		"protected_redirect",
		"recursive_expanded",
		"path_presence_drift",
	)
}

func ParseEscalationReason(raw string) (EscalationReason, error) {
	return parseEnumByName(raw, EscalationInvalidInput, EscalationPathPresenceDrift, EscalationUnknown, EscalationReason.String, ErrInvalidScopeSnapshot)
}

func (r EscalationReason) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, r.IsValid(), r.String(), ErrInvalidScopeSnapshot, uint8(r))
}

func (r EscalationReason) MarshalText() ([]byte, error) { return r.AppendText(nil) }

func (r *EscalationReason) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(r, EscalationUnknown, text, ParseEscalationReason)
}

//xops:opaque
//xops:failclosed
type ScopeEscalationResult struct {
	escalated           bool
	reasons             []EscalationReason
	addedProtectedPaths []string
	valid               bool
}

func (r ScopeEscalationResult) IsValid() bool { return r.valid }

func (r ScopeEscalationResult) IsZero() bool { return !r.valid }

func (r ScopeEscalationResult) Escalated() bool { return !r.valid || r.escalated }

func (r ScopeEscalationResult) Equal(other ScopeEscalationResult) bool {
	return r.valid && other.valid && r.escalated == other.escalated &&
		slices.Equal(r.reasons, other.reasons) && slices.Equal(r.addedProtectedPaths, other.addedProtectedPaths)
}

func (r ScopeEscalationResult) Reasons() []EscalationReason {
	if !r.valid {
		return []EscalationReason{EscalationInvalidInput}
	}
	return slices.Clone(r.reasons)
}

func (r ScopeEscalationResult) AddedProtectedPaths() []string {
	if !r.valid {
		return nil
	}
	return slices.Clone(r.addedProtectedPaths)
}

func (r ScopeEscalationResult) HasReason(target EscalationReason) bool {
	if !r.valid {
		return target == EscalationInvalidInput
	}
	return slices.Contains(r.reasons, target)
}

func CanonicalScopeEscalated(lexical, canonical ScopeSnapshot) bool {
	return InspectScopeEscalation(lexical, canonical).Escalated()
}

func InspectScopeEscalation(lexical, canonical ScopeSnapshot) ScopeEscalationResult {
	if !lexical.IsValid() || !canonical.IsValid() {
		return ScopeEscalationResult{escalated: true, reasons: []EscalationReason{EscalationInvalidInput}, valid: true}
	}
	var reasons []EscalationReason
	if lexical.capability != canonical.capability {
		reasons = append(reasons, EscalationCapabilityDrift)
	}
	if lexical.targetNode != canonical.targetNode {
		reasons = append(reasons, EscalationTargetNodeDrift)
	}
	if !equalOpt(lexical.endpoint, canonical.endpoint) {
		reasons = append(reasons, EscalationEndpointDrift)
	}
	if canonical.verdict.Compare(lexical.verdict) < 0 {
		reasons = append(reasons, EscalationVerdictTightened)
	}
	if canonical.risk.CompareSeverity(lexical.risk) > 0 {
		reasons = append(reasons, EscalationRiskIncreased)
	}
	if canonical.decision.Kind().CompareStrictness(lexical.decision.Kind()) > 0 {
		reasons = append(reasons, EscalationDecisionTightened)
	}
	if decisionApprovalRiskIncreased(lexical.decision, canonical.decision) {
		reasons = append(reasons, EscalationDecisionRiskIncreased)
	}
	if (len(lexical.paths) == 0) != (len(canonical.paths) == 0) {
		reasons = append(reasons, EscalationPathPresenceDrift)
	}
	if !lexical.HasProtectedPath() && canonical.HasProtectedPath() {
		reasons = append(reasons, EscalationProtectedTransition)
	}
	addedProtected, recursiveExpanded := diffScopedPaths(lexical.paths, canonical.paths)
	if len(addedProtected) > 0 {
		reasons = append(reasons, EscalationProtectedRedirect)
	}
	if recursiveExpanded {
		reasons = append(reasons, EscalationRecursiveExpanded)
	}
	return ScopeEscalationResult{escalated: len(reasons) > 0, reasons: reasons, addedProtectedPaths: addedProtected, valid: true}
}

func decisionApprovalRiskIncreased(lexical, canonical GuardrailDecision) bool {
	lexNA, okL := lexical.(*DecisionNeedApproval)
	canNA, okC := canonical.(*DecisionNeedApproval)
	return okL && okC && lexNA.IsValid() && canNA.IsValid() && canNA.risk.CompareSeverity(lexNA.risk) > 0
}

func diffScopedPaths(lexical, canonical []ScopedPath) (addedProtected []string, recursiveExpanded bool) {
	unmatchedCanRec := 0
	for _, cp := range canonical {
		isAddedProt, samePathFlip, unmatchedRec := classifyCanonicalScopedPath(lexical, cp)
		if isAddedProt {
			addedProtected = append(addedProtected, cp.path)
		}
		recursiveExpanded = recursiveExpanded || samePathFlip
		if unmatchedRec {
			unmatchedCanRec++
		}
	}
	return addedProtected, recursiveExpanded || unmatchedCanRec > countDisappearedRecursivePaths(lexical, canonical)
}

func classifyCanonicalScopedPath(lexical []ScopedPath, cp ScopedPath) (addedProtected, samePathFlip, unmatchedRec bool) {
	lp, matched := findScopedPath(lexical, cp.path)
	isProt := len(cp.protectedZones) > 0
	if !matched {
		return isProt, false, cp.recursive
	}
	return isProt && !isSubsetSortedStrings(cp.protectedZones, lp.protectedZones), cp.recursive && !lp.recursive, false
}

func countDisappearedRecursivePaths(lexical, canonical []ScopedPath) int {
	count := 0
	for _, lp := range lexical {
		if _, exists := findScopedPath(canonical, lp.path); lp.recursive && !exists {
			count++
		}
	}
	return count
}

func findScopedPath(sorted []ScopedPath, target string) (ScopedPath, bool) {
	idx, found := slices.BinarySearchFunc(sorted, target, func(item ScopedPath, key string) int {
		return cmp.Compare(item.path, key)
	})
	if !found {
		return ScopedPath{}, false
	}
	return sorted[idx], true
}

func isSubsetSortedStrings(sub, sup []string) bool {
	i, j := 0, 0
	for i < len(sub) && j < len(sup) {
		switch cmp.Compare(sub[i], sup[j]) {
		case 0:
			i, j = i+1, j+1
		case 1:
			j++
		default:
			return false
		}
	}
	return i == len(sub)
}
