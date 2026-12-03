package ports

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// MuxServeOptionsSpec 是构造不可变 MuxServeOptions 的显式入参规格（ADR-019 v2.2 S3-Q1）。
// 全部可选维度保持零值安全默认：HopCount 为 0 时归一为 1；ForwardAgentEnabled 默认 false；
// DisallowNativeMux 默认 false；ForwardBindOptions 为 None 时继承适配器最严默认策略。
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
	DisallowNativeMux   bool
	ForwardBindOptions  algebraic.Option[ForwardBindOptions]
}

// MuxServeOptions 封装单个 ControlMaster 监听实例的不可变运行时策略、目标身份、-O conninfo 元数据
// 与动态转发绑定上限；零值恒无效（fail-closed）。
//
//xops:opaque
//xops:failclosed
type MuxServeOptions struct {
	s     MuxServeOptionsSpec
	valid bool
}

// DefaultMuxServeOptions 返回最严合法默认单实例服务选项（ForwardAgentEnabled=false、HopCount=1、有效态）。
func DefaultMuxServeOptions() MuxServeOptions {
	return MuxServeOptions{
		s:     MuxServeOptionsSpec{HopCount: 1},
		valid: true,
	}
}

// NewMuxServeOptions 校验全部字段不变量（HopCount 0 归一为 1、禁用 ForwardAgent 时禁设 ForwardAgentBound、
// 可选 PlanDigest/User/Persist/ForwardBindOptions 均合法）并构造不可变 MuxServeOptions。
func NewMuxServeOptions(spec MuxServeOptionsSpec) (MuxServeOptions, error) {
	fb, hasFB := spec.ForwardBindOptions.Get()
	nodeID, normHops, err := pc.ValidateMuxServeOptions(
		spec.NodeID, spec.PlanDigest, spec.User, spec.HopCount, spec.Persist,
		spec.ForwardAgentEnabled, spec.ForwardAgentBound, hasFB, fb.IsValid(), ErrInvalidArgument,
	)
	if err != nil {
		return MuxServeOptions{}, err
	}
	if tb, ok := spec.TargetBinding.Get(); ok {
		if !tb.IsValid() || (nodeID != "" && nodeID != tb.SlotID()) {
			return MuxServeOptions{}, pc.FieldErr(ErrInvalidArgument, "target_binding")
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
	return pc.IsValidMuxServeOptions(
		o.valid, o.s.PlanDigest, o.s.User, o.s.HopCount, o.s.Persist,
		o.s.ForwardAgentEnabled, o.s.ForwardAgentBound, hasFB, fb.IsValid(),
	)
}
func (o MuxServeOptions) IsZero() bool { return !o.IsValid() }
func (o MuxServeOptions) NodeID() string {
	return pc.OrZero(o.IsValid(), o.s.NodeID)
}

// TargetBinding 返回可选目标策略主体绑定投影（用于入站原生 OpenSSH Mux 授权透传完整 PolicySubjects）；无效零值返回 None。
func (o MuxServeOptions) TargetBinding() algebraic.Option[plan.TargetPolicyBinding] {
	return pc.OrZero(o.IsValid(), o.s.TargetBinding)
}
func (o MuxServeOptions) Endpoint() netaddr.Endpoint {
	return pc.OrZero(o.IsValid(), o.s.Endpoint)
}
func (o MuxServeOptions) PlanDigest() algebraic.Option[plan.PlanDigest] {
	return pc.OrZero(o.IsValid(), o.s.PlanDigest)
}
func (o MuxServeOptions) User() algebraic.Option[option.Username] {
	return pc.OrZero(o.IsValid(), o.s.User)
}
func (o MuxServeOptions) HopCount() uint32 {
	return pc.OrZero(o.IsValid(), o.s.HopCount)
}
func (o MuxServeOptions) Persist() option.ControlPersistSpec {
	return pc.OrZero(o.IsValid(), o.s.Persist)
}
func (o MuxServeOptions) ForwardAgentEnabled() bool {
	return o.IsValid() && o.s.ForwardAgentEnabled
}
func (o MuxServeOptions) ForwardAgentBound() algebraic.Option[inventory.AgentSpec] {
	return pc.OrZero(o.IsValid(), o.s.ForwardAgentBound)
}
func (o MuxServeOptions) DisallowNativeMux() bool {
	return o.IsValid() && o.s.DisallowNativeMux
}
func (o MuxServeOptions) ForwardBindOptions() algebraic.Option[ForwardBindOptions] {
	return pc.OrZero(o.IsValid(), o.s.ForwardBindOptions)
}
func (o MuxServeOptions) Equal(other MuxServeOptions) bool {
	epEq := (o.s.Endpoint.IsZero() && other.s.Endpoint.IsZero()) || o.s.Endpoint.Equal(other.s.Endpoint)
	return o.IsValid() && other.IsValid() &&
		o.s.NodeID == other.s.NodeID && epEq &&
		pc.OptEqualFunc(o.s.TargetBinding, other.s.TargetBinding, plan.TargetPolicyBinding.Equal) &&
		pc.OptEqualFunc(o.s.PlanDigest, other.s.PlanDigest, plan.PlanDigest.Equal) &&
		pc.OptEqualFunc(o.s.User, other.s.User, option.Username.Equal) &&
		o.s.HopCount == other.s.HopCount &&
		o.s.Persist.Equal(other.s.Persist) &&
		o.s.ForwardAgentEnabled == other.s.ForwardAgentEnabled &&
		pc.OptEqualFunc(o.s.ForwardAgentBound, other.s.ForwardAgentBound, inventory.AgentSpec.Equal) &&
		o.s.DisallowNativeMux == other.s.DisallowNativeMux &&
		pc.OptEqualFunc(o.s.ForwardBindOptions, other.s.ForwardBindOptions, ForwardBindOptions.Equal)
}
