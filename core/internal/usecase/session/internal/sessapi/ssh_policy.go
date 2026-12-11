package sessapi

import (
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type SSHPolicyPlan struct {
	data  sessplan.SSHPolicyPlanData
	valid bool
}

func PlanSSHPolicyActivation(policy option.EffectivePolicy, hasExplicitCommand bool) (SSHPolicyPlan, error) {
	data, err := sessplan.BuildSSHPolicyPlan(policy, hasExplicitCommand, algebraic.None[plan.HopSpec](), nil)
	if err != nil {
		return SSHPolicyPlan{}, err
	}
	return SSHPolicyPlan{data: data, valid: true}, nil
}

func (p SSHPolicyPlan) IsValid() bool { return p.valid }
func (p SSHPolicyPlan) IsZero() bool  { return !p.valid }
func (p SSHPolicyPlan) Forwards() []ports.ForwardSpec {
	if !p.valid || len(p.data.Forwards) == 0 {
		return nil
	}
	return slices.Clone(p.data.Forwards)
}
func (p SSHPolicyPlan) RemoteCommand() algebraic.Option[string] {
	if !p.valid {
		return algebraic.None[string]()
	}
	return p.data.RemoteCommand
}
func (p SSHPolicyPlan) RequestTTY() RequestTTYMode {
	if !p.valid {
		return RequestTTYUnset
	}
	return p.data.RequestTTY
}
func (p SSHPolicyPlan) SessionType() option.SessionTypeMode {
	if !p.valid {
		return option.SessionTypeUnset
	}
	return p.data.SessionType
}

func (p SSHPolicyPlan) EscapeChar() option.EscapeCharSpec {
	if !p.valid {
		return algebraic.Zero[option.EscapeCharSpec]()
	}
	return p.data.EscapeChar
}
func (p SSHPolicyPlan) SetEnv() map[string]string {
	if !p.valid || len(p.data.SetEnv) == 0 {
		return nil
	}
	return maps.Clone(p.data.SetEnv)
}
func (p SSHPolicyPlan) StdinNull() bool            { return p.valid && p.data.StdinNull }
func (p SSHPolicyPlan) ExitOnForwardFailure() bool { return p.valid && p.data.ExitOnForwardFailure }

func (p SSHPolicyPlan) ForkAfterAuth() bool { return p.valid && p.data.ForkAfterAuth }

func (p SSHPolicyPlan) AutoSpawnControlMaster() bool {
	return p.valid && p.data.AutoSpawnControlMaster
}

//xops:opaque
//xops:failclosed
type ForwardActivationFailure struct {
	spec  ports.ForwardSpec
	err   error
	valid bool
}

func (f ForwardActivationFailure) IsValid() bool { return f.valid && f.spec.IsValid() && f.err != nil }

func (f ForwardActivationFailure) IsZero() bool { return !f.IsValid() }

func (f ForwardActivationFailure) Spec() ports.ForwardSpec {
	if !f.IsValid() {
		return algebraic.Zero[ports.ForwardSpec]()
	}
	return f.spec
}

func (f ForwardActivationFailure) Err() error {
	if !f.IsValid() {
		return nil
	}
	return f.err
}

func NewForwardActivationFailure(spec ports.ForwardSpec, err error) ForwardActivationFailure {
	return ForwardActivationFailure{spec: spec, err: err, valid: true}
}

//xops:opaque
//xops:failclosed
type SSHForwardsActivationResult struct {
	started []ForwardInfo
	failed  []ForwardActivationFailure
	valid   bool
}

func (r SSHForwardsActivationResult) IsValid() bool { return r.valid }

func (r SSHForwardsActivationResult) IsZero() bool { return !r.IsValid() }

func (r SSHForwardsActivationResult) Started() []ForwardInfo {
	if !r.valid || len(r.started) == 0 {
		return nil
	}
	return slices.Clone(r.started)
}

func (r SSHForwardsActivationResult) Failed() []ForwardActivationFailure {
	if !r.valid || len(r.failed) == 0 {
		return nil
	}
	return slices.Clone(r.failed)
}

func NewSSHForwardsActivationResult(started []ForwardInfo, failed []ForwardActivationFailure) SSHForwardsActivationResult {
	return SSHForwardsActivationResult{started: started, failed: failed, valid: true}
}
