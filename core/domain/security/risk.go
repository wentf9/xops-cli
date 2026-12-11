package security

import (
	"cmp"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
)

//xops:opaque
//xops:failclosed
type RiskLevel uint8

const (
	RiskUnknown RiskLevel = iota
	RiskSafe
	RiskModerate
	RiskDangerous
)

func ParseRiskLevel(raw string) (RiskLevel, error) {
	return parseEnumByName(raw, RiskSafe, RiskDangerous, RiskUnknown, RiskLevel.String, ErrInvalidRiskLevel)
}

func (r RiskLevel) IsValid() bool { return r >= RiskSafe && r <= RiskDangerous }

func (r RiskLevel) IsZero() bool { return r == RiskUnknown }

func (r RiskLevel) Normalize() RiskLevel {
	if !r.IsValid() {
		return RiskUnknown
	}
	return r
}

func (r RiskLevel) SeverityRank() uint8 {
	if !r.IsValid() {
		return 4
	}
	return uint8(r)
}

func (r RiskLevel) ThresholdStrictnessRank() uint8 {
	if !r.IsValid() {
		return 4
	}
	return 4 - uint8(r)
}

func (r RiskLevel) CompareSeverity(other RiskLevel) int {
	return cmp.Compare(r.SeverityRank(), other.SeverityRank())
}

func (r RiskLevel) CompareThresholdStrictness(other RiskLevel) int {
	return cmp.Compare(r.ThresholdStrictnessRank(), other.ThresholdStrictnessRank())
}

func (r RiskLevel) Join(other RiskLevel) RiskLevel {
	if r.IsValid() && other.IsValid() {
		return max(r, other)
	}
	return RiskUnknown
}

func (r RiskLevel) StrictestThreshold(other RiskLevel) RiskLevel {
	if r.IsValid() && other.IsValid() {
		return min(r, other)
	}
	return RiskUnknown
}

func (r RiskLevel) String() string {
	return enumName(uint8(r), "unknown", "unknown", "safe", "moderate", "dangerous")
}

func (r RiskLevel) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, r.IsValid(), r.String(), ErrInvalidRiskLevel, uint8(r))
}

func (r RiskLevel) MarshalText() ([]byte, error) { return r.AppendText(nil) }

func (r *RiskLevel) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(r, RiskUnknown, text, ParseRiskLevel)
}

func EnforceMinRisk(minRisk RiskLevel, reqRisk algebraic.Option[RiskLevel]) RiskLevel {
	if !minRisk.IsValid() {
		return RiskUnknown
	}
	r, ok := reqRisk.Get()
	if !ok {
		return minRisk
	}
	if !r.IsValid() {
		return RiskUnknown
	}
	return minRisk.Join(r)
}

func FoldRisks(levels ...RiskLevel) RiskLevel {
	return foldRiskLevels(levels, RiskSafe, RiskLevel.Join)
}

func FoldThresholds(thresholds ...RiskLevel) RiskLevel {
	return foldRiskLevels(thresholds, RiskDangerous, RiskLevel.StrictestThreshold)
}

func foldRiskLevels(items []RiskLevel, identity RiskLevel, combine func(RiskLevel, RiskLevel) RiskLevel) RiskLevel {
	if len(items) == 0 {
		return RiskUnknown
	}
	acc := identity
	for _, lv := range items {
		if acc = combine(acc, lv); acc == RiskUnknown {
			return RiskUnknown
		}
	}
	return acc
}

func EvaluateThreshold(opRisk, threshold RiskLevel) GuardrailDecision {
	if !opRisk.IsValid() {
		return NewDecisionDenyWithCode("unknown_risk", "operation risk level is unknown or invalid")
	}
	if !threshold.IsValid() {
		return NewDecisionDenyWithCode("invalid_threshold", "approval threshold is unknown or invalid")
	}
	if opRisk.CompareSeverity(threshold) >= 0 {
		return &DecisionNeedApproval{risk: opRisk, reason: "operation risk meets or exceeds approval threshold", valid: true}
	}
	return NewDecisionAllow("operation risk is below approval threshold")
}
