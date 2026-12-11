package assembly

import (
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type PolicyProfile = security.PolicyProfile

const (
	PolicyProfileInvalid        PolicyProfile = security.PolicyProfileInvalid
	PolicyProfileDirectOperator PolicyProfile = security.PolicyProfileDirectOperator
	PolicyProfileStrictOperator PolicyProfile = security.PolicyProfileStrictOperator
	PolicyProfileStrictAgent    PolicyProfile = security.PolicyProfileStrictAgent
)

func ParsePolicyProfile(raw string) (PolicyProfile, error) {
	p, err := security.ParsePolicyProfile(raw)
	if err != nil {
		return PolicyProfileInvalid, domi18n.WrapSentinel(engineutil.ErrInvalidProfile, err)
	}
	return p, nil
}

//xops:opaque
//xops:failclosed
type SSHPolicyPlan struct {
	inner ucsess.SSHPolicyPlan
	valid bool
}

func SSHPolicyPlanFromSession(p ucsess.SSHPolicyPlan) SSHPolicyPlan {
	if !p.IsValid() {
		return SSHPolicyPlan{}
	}
	return SSHPolicyPlan{inner: p, valid: true}
}

func (p SSHPolicyPlan) IsValid() bool { return p.valid && p.inner.IsValid() }
func (p SSHPolicyPlan) IsZero() bool  { return !p.IsValid() }
func (p SSHPolicyPlan) Forwards() []ports.ForwardSpec {
	return algebraic.OrZero(p.IsValid(), p.inner.Forwards())
}
func (p SSHPolicyPlan) RemoteCommand() algebraic.Option[string] {
	return algebraic.OrZero(p.IsValid(), p.inner.RemoteCommand())
}
func (p SSHPolicyPlan) RequestTTY() engineutil.RequestTTYMode {
	if !p.IsValid() {
		return engineutil.RequestTTYUnset
	}
	return engineutil.RequestTTYFromSession(p.inner.RequestTTY())
}
func (p SSHPolicyPlan) SessionType() option.SessionTypeMode {
	if !p.IsValid() {
		return option.SessionTypeUnset
	}
	return p.inner.SessionType()
}
func (p SSHPolicyPlan) EscapeChar() option.EscapeCharSpec {
	if !p.IsValid() {
		return algebraic.Zero[option.EscapeCharSpec]()
	}
	return p.inner.EscapeChar()
}
func (p SSHPolicyPlan) SetEnv() map[string]string {
	return algebraic.OrZero(p.IsValid(), p.inner.SetEnv())
}
func (p SSHPolicyPlan) StdinNull() bool { return p.IsValid() && p.inner.StdinNull() }
func (p SSHPolicyPlan) ExitOnForwardFailure() bool {
	return p.IsValid() && p.inner.ExitOnForwardFailure()
}
func (p SSHPolicyPlan) ForkAfterAuth() bool { return p.IsValid() && p.inner.ForkAfterAuth() }
func (p SSHPolicyPlan) AutoSpawnControlMaster() bool {
	return p.IsValid() && p.inner.AutoSpawnControlMaster()
}

//xops:opaque
//xops:failclosed
type HaltInfo struct {
	inner gate.HaltInfo
	valid bool
}

type OnHaltFunc func(info HaltInfo)

func HaltInfoFromGate(info gate.HaltInfo) HaltInfo {
	if !info.IsValid() {
		return HaltInfo{}
	}
	return HaltInfo{inner: info, valid: true}
}

func (h HaltInfo) IsValid() bool { return h.valid && h.inner.IsValid() }
func (h HaltInfo) IsZero() bool  { return !h.IsValid() }
func (h HaltInfo) ProcessID() string {
	return algebraic.OrZero(h.IsValid(), h.inner.ProcessID().String())
}
func (h HaltInfo) Reason() string { return algebraic.OrZero(h.IsValid(), h.inner.Reason()) }
func (h HaltInfo) Cause() error   { return algebraic.OrZero(h.IsValid(), h.inner.Cause()) }
func (h HaltInfo) HaltedAt() time.Time {
	return algebraic.OrZero(h.IsValid(), h.inner.HaltedAt())
}
func (h HaltInfo) OperationID() algebraic.Option[security.OperationID] {
	return algebraic.OrZero(h.IsValid(), h.inner.OperationID())
}
