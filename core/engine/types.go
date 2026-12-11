package engine

import (
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
)

type (
	PolicyProfile  = assembly.PolicyProfile
	RequestTTYMode = engineutil.RequestTTYMode
	SSHPolicyPlan  = assembly.SSHPolicyPlan
	HaltInfo       = assembly.HaltInfo
	OnHaltFunc     = assembly.OnHaltFunc
)

const (
	PolicyProfileInvalid        = assembly.PolicyProfileInvalid
	PolicyProfileDirectOperator = assembly.PolicyProfileDirectOperator
	PolicyProfileStrictOperator = assembly.PolicyProfileStrictOperator
	PolicyProfileStrictAgent    = assembly.PolicyProfileStrictAgent

	RequestTTYUnset = engineutil.RequestTTYUnset
	RequestTTYAuto  = engineutil.RequestTTYAuto
	RequestTTYYes   = engineutil.RequestTTYYes
	RequestTTYNo    = engineutil.RequestTTYNo
	RequestTTYForce = engineutil.RequestTTYForce
)

func ParsePolicyProfile(raw string) (PolicyProfile, error) { return assembly.ParsePolicyProfile(raw) }
func ParseRequestTTYMode(raw string) (RequestTTYMode, error) {
	return engineutil.ParseRequestTTYMode(raw)
}
