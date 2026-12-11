package security

import (
	"encoding"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var (
	_ encoding.TextAppender    = PolicyProfileInvalid
	_ encoding.TextMarshaler   = PolicyProfileInvalid
	_ encoding.TextUnmarshaler = (*PolicyProfile)(nil)
)

var ErrInvalidPolicyProfile = domi18n.Sentinel(domi18n.KeyCommonValueInvalid)

//xops:failclosed
type PolicyProfile uint8

const (
	PolicyProfileInvalid PolicyProfile = iota
	PolicyProfileDirectOperator
	PolicyProfileStrictOperator
	PolicyProfileStrictAgent
)

func ParsePolicyProfile(raw string) (PolicyProfile, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "direct_operator":
		return PolicyProfileDirectOperator, nil
	case "strict", "strict_operator":
		return PolicyProfileStrictOperator, nil
	case "strict_agent":
		return PolicyProfileStrictAgent, nil
	default:
		return PolicyProfileInvalid, domi18n.EF(ErrInvalidPolicyProfile, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
	}
}

func (p PolicyProfile) IsValid() bool {
	return p >= PolicyProfileDirectOperator && p <= PolicyProfileStrictAgent
}

func (p PolicyProfile) IsZero() bool { return p == PolicyProfileInvalid }

func (p PolicyProfile) EnforcesGuardrailThresholds() bool {
	return p != PolicyProfileDirectOperator
}

func (p PolicyProfile) HaltsOnAuditPostWriteError() bool {
	return p == PolicyProfileStrictAgent || !p.IsValid()
}

func (p PolicyProfile) String() string {
	switch p {
	case PolicyProfileDirectOperator:
		return "direct_operator"
	case PolicyProfileStrictOperator:
		return "strict_operator"
	case PolicyProfileStrictAgent:
		return "strict_agent"
	default:
		return "invalid"
	}
}

func (p PolicyProfile) AppendText(b []byte) ([]byte, error) {
	if !p.IsValid() {
		return nil, domi18n.EF(ErrInvalidPolicyProfile, domi18n.KeyCommonValueInvalid, domi18n.Uint64("value", uint64(p)))
	}
	return append(b, p.String()...), nil
}

func (p PolicyProfile) MarshalText() ([]byte, error) { return p.AppendText(nil) }

func (p *PolicyProfile) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(p, PolicyProfileInvalid, text, ParsePolicyProfile)
}
