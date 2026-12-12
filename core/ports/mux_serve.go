package ports

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
)

// 零值安全默认：HopCount==0 归一为 1；ForwardAgentEnabled/ForwardX11Enabled/ForwardX11Trusted/DisallowNativeMux 默认 false；ForwardBindOptions 为 None 继承最严默认。
type MuxServeOptionsSpec struct {
	NodeID              string
	TargetBinding       algebraic.Option[plan.TargetPolicyBinding]
	Endpoint            netaddr.Endpoint
	PlanDigest          algebraic.Option[plan.PlanDigest]
	User                algebraic.Option[option.Username]
	HopCount            uint32
	Persist             option.ControlPersistSpec
	ForwardAgentEnabled bool
	ForwardAgentBound   algebraic.Option[inventory.AgentSpec]
	ForwardX11Enabled   bool
	ForwardX11Trusted   bool
	DisallowNativeMux   bool
	ForwardBindOptions  algebraic.Option[ForwardBindOptions]
}

//xops:opaque
//xops:failclosed
type MuxServeOptions struct {
	s     MuxServeOptionsSpec
	valid bool
}

func DefaultMuxServeOptions() MuxServeOptions {
	return MuxServeOptions{
		s:     MuxServeOptionsSpec{HopCount: 1},
		valid: true,
	}
}

func NewMuxServeOptions(spec MuxServeOptionsSpec) (MuxServeOptions, error) {
	fb, hasFB := spec.ForwardBindOptions.Get()
	nodeID, normHops, err := validateMuxServeOptions(
		spec.NodeID, spec.PlanDigest, spec.User, spec.HopCount, spec.Persist,
		spec.ForwardAgentEnabled, spec.ForwardAgentBound,
		spec.ForwardX11Enabled, spec.ForwardX11Trusted,
		hasFB, fb.IsValid(),
	)
	if err != nil {
		return MuxServeOptions{}, err
	}
	if tb, ok := spec.TargetBinding.Get(); ok {
		if !tb.IsValid() || (nodeID != "" && nodeID != tb.SlotID()) {
			return MuxServeOptions{}, fieldErr(ErrInvalidArgument, "target_binding")
		}
		if nodeID == "" {
			nodeID = tb.SlotID()
		}
	}
	spec.NodeID = nodeID
	spec.HopCount = normHops
	return MuxServeOptions{s: spec, valid: true}, nil
}

func (o MuxServeOptions) IsValid() bool {
	if tb, ok := o.s.TargetBinding.Get(); ok && (!tb.IsValid() || (o.s.NodeID != "" && o.s.NodeID != tb.SlotID())) {
		return false
	}
	fb, hasFB := o.s.ForwardBindOptions.Get()
	return isValidMuxServeOptions(
		o.valid, o.s.PlanDigest, o.s.User, o.s.HopCount, o.s.Persist,
		o.s.ForwardAgentEnabled, o.s.ForwardAgentBound,
		o.s.ForwardX11Enabled, o.s.ForwardX11Trusted,
		hasFB, fb.IsValid(),
	)
}
func (o MuxServeOptions) IsZero() bool { return !o.IsValid() }
func (o MuxServeOptions) NodeID() string {
	return algebraic.OrZero(o.IsValid(), o.s.NodeID)
}

func (o MuxServeOptions) TargetBinding() algebraic.Option[plan.TargetPolicyBinding] {
	return algebraic.OrZero(o.IsValid(), o.s.TargetBinding)
}
func (o MuxServeOptions) Endpoint() netaddr.Endpoint {
	return algebraic.OrZero(o.IsValid(), o.s.Endpoint)
}
func (o MuxServeOptions) PlanDigest() algebraic.Option[plan.PlanDigest] {
	return algebraic.OrZero(o.IsValid(), o.s.PlanDigest)
}
func (o MuxServeOptions) User() algebraic.Option[option.Username] {
	return algebraic.OrZero(o.IsValid(), o.s.User)
}
func (o MuxServeOptions) HopCount() uint32 {
	return algebraic.OrZero(o.IsValid(), o.s.HopCount)
}
func (o MuxServeOptions) Persist() option.ControlPersistSpec {
	return algebraic.OrZero(o.IsValid(), o.s.Persist)
}
func (o MuxServeOptions) ForwardAgentEnabled() bool {
	return o.IsValid() && o.s.ForwardAgentEnabled
}
func (o MuxServeOptions) ForwardAgentBound() algebraic.Option[inventory.AgentSpec] {
	return algebraic.OrZero(o.IsValid(), o.s.ForwardAgentBound)
}
func (o MuxServeOptions) ForwardX11Enabled() bool {
	return o.IsValid() && o.s.ForwardX11Enabled
}
func (o MuxServeOptions) ForwardX11Trusted() bool {
	return o.IsValid() && o.s.ForwardX11Enabled && o.s.ForwardX11Trusted
}
func (o MuxServeOptions) DisallowNativeMux() bool {
	return o.IsValid() && o.s.DisallowNativeMux
}
func (o MuxServeOptions) ForwardBindOptions() algebraic.Option[ForwardBindOptions] {
	return algebraic.OrZero(o.IsValid(), o.s.ForwardBindOptions)
}
func (o MuxServeOptions) Equal(other MuxServeOptions) bool {
	epEq := (o.s.Endpoint.IsZero() && other.s.Endpoint.IsZero()) || o.s.Endpoint.Equal(other.s.Endpoint)
	return o.IsValid() && other.IsValid() &&
		o.s.NodeID == other.s.NodeID && epEq &&
		optEqualFunc(o.s.TargetBinding, other.s.TargetBinding, plan.TargetPolicyBinding.Equal) &&
		optEqualFunc(o.s.PlanDigest, other.s.PlanDigest, plan.PlanDigest.Equal) &&
		optEqualFunc(o.s.User, other.s.User, option.Username.Equal) &&
		o.s.HopCount == other.s.HopCount &&
		o.s.Persist.Equal(other.s.Persist) &&
		o.s.ForwardAgentEnabled == other.s.ForwardAgentEnabled &&
		optEqualFunc(o.s.ForwardAgentBound, other.s.ForwardAgentBound, inventory.AgentSpec.Equal) &&
		o.s.ForwardX11Enabled == other.s.ForwardX11Enabled &&
		o.s.ForwardX11Trusted == other.s.ForwardX11Trusted &&
		o.s.DisallowNativeMux == other.s.DisallowNativeMux &&
		optEqualFunc(o.s.ForwardBindOptions, other.s.ForwardBindOptions, ForwardBindOptions.Equal)
}
