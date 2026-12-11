package gate

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
)

type PolicyProfileKind = security.PolicyProfile

const (
	PolicyProfileInvalid        PolicyProfileKind = security.PolicyProfileInvalid
	PolicyProfileDirectOperator PolicyProfileKind = security.PolicyProfileDirectOperator
	PolicyProfileStrictOperator PolicyProfileKind = security.PolicyProfileStrictOperator
	PolicyProfileStrictAgent    PolicyProfileKind = security.PolicyProfileStrictAgent
)

func ParsePolicyProfileKind(raw string) (PolicyProfileKind, error) {
	v, err := security.ParsePolicyProfile(raw)
	if err != nil {
		return PolicyProfileInvalid, domi18n.WrapSentinel(ErrInvalidProfile, err)
	}
	return v, nil
}
