package sessrt

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// MuxServeOptionsInput 聚合构建单实例 ControlMaster 服务策略（ports.MuxServeOptions）所需的显式规划输入（ADR-019 v2.2 S3-Q1）。
type MuxServeOptionsInput struct {
	Plan                        plan.SealedConnectionPlan
	TargetHop                   plan.HopSpec
	NodeID                      string
	Policy                      algebraic.Option[option.EffectivePolicy]
	ForwardAgent                algebraic.Option[option.ForwardAgentSpec]
	IdentityAgent               algebraic.Option[option.IdentityAgentSpec]
	ExplicitForwardAgent        bool
	ForwardBindOptions          algebraic.Option[ports.ForwardBindOptions]
	ForcedMuxForwardBindOptions algebraic.Option[ports.ForwardBindOptions]
	DisallowForwardAgent        bool
	DisallowNativeMux           bool
	EffPersist                  option.ControlPersistSpec
	Env                         ports.EnvPort
}

// BuildMuxServeOptions 解析单实例 ControlMaster 的 ForwardAgent 策略（含 $ENV/${ENV}/~/% 展开与
// default/SSH_AUTH_SOCK/$SSH_AUTH_SOCK 归一为未绑定）、-O conninfo 元数据、门控身份与 ForwardBindOptions 上限；
// 同步返回 ForwardAgentResolution 供调用方执行 RiskDangerous 单调抬升与无锁裁剪诊断输出。
func BuildMuxServeOptions(in MuxServeOptionsInput) (ports.MuxServeOptions, sessplan.ForwardAgentResolution, error) {
	if pol, hasPol := in.Policy.Get(); hasPol && !pol.IsValid() {
		return sessplan.ZeroVal[ports.MuxServeOptions](), sessplan.ForwardAgentResolution{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "EffectivePolicy"))
	}
	faSpec, iaSpec := resolveMuxAgentInputs(in.Policy, in.ForwardAgent, in.IdentityAgent, in.TargetHop)
	faRes, err := sessplan.ResolveForwardAgent(faSpec, iaSpec, in.DisallowForwardAgent, in.ExplicitForwardAgent, false, in.TargetHop, in.Env)
	if err != nil {
		return sessplan.ZeroVal[ports.MuxServeOptions](), faRes, err
	}
	bindOpts, err := resolveMuxForwardBindOptions(in.ForcedMuxForwardBindOptions, in.ForwardBindOptions)
	if err != nil {
		return sessplan.ZeroVal[ports.MuxServeOptions](), faRes, err
	}
	var userOpt algebraic.Option[option.Username]
	if u := in.TargetHop.Username(); u.IsValid() {
		userOpt = algebraic.Some(u)
	}
	targetBinding, err := plan.DeriveTargetPolicyBinding(in.NodeID, in.Plan)
	if err != nil {
		return sessplan.ZeroVal[ports.MuxServeOptions](), faRes, domi18n.WrapSentinel(sessplan.ErrInvalidRequest, err)
	}
	opts, err := ports.NewMuxServeOptions(ports.MuxServeOptionsSpec{
		NodeID:              targetBinding.SlotID(),
		TargetBinding:       algebraic.Some(targetBinding),
		Endpoint:            in.TargetHop.Endpoint(),
		PlanDigest:          algebraic.Some(in.Plan.PlanDigest()),
		User:                userOpt,
		HopCount:            uint32(in.Plan.Len()),
		Persist:             in.EffPersist,
		ForwardAgentEnabled: faRes.Enabled,
		ForwardAgentBound:   normalizeMuxBoundAgent(faRes),
		DisallowNativeMux:   in.DisallowNativeMux,
		ForwardBindOptions:  bindOpts,
	})
	if err != nil {
		return sessplan.ZeroVal[ports.MuxServeOptions](), faRes, domi18n.WrapSentinel(sessplan.ErrInvalidRequest, err)
	}
	return opts, faRes, nil
}

func resolveMuxAgentInputs(
	polOpt algebraic.Option[option.EffectivePolicy],
	reqFA algebraic.Option[option.ForwardAgentSpec],
	reqIA algebraic.Option[option.IdentityAgentSpec],
	targetHop plan.HopSpec,
) (option.ForwardAgentSpec, option.IdentityAgentSpec) {
	faSpec := reqFA.OrElse(option.UnsetForwardAgent())
	if reqFA.IsNone() {
		if pol, ok := polOpt.Get(); ok && pol.ForwardAgentSpec().IsValid() {
			faSpec = pol.ForwardAgentSpec()
		} else if targetHop.Transport().ForwardAgent() {
			faSpec = option.DefaultForwardAgent()
		}
	}
	iaSpec := reqIA.OrElse(sessplan.ZeroVal[option.IdentityAgentSpec]())
	if reqIA.IsNone() {
		if pol, ok := polOpt.Get(); ok && pol.IdentityAgent().IsSome() {
			iaSpec = pol.IdentityAgent().OrElse(sessplan.ZeroVal[option.IdentityAgentSpec]())
		} else {
			iaSpec = targetHop.Transport().IdentityAgent().OrElse(sessplan.ZeroVal[option.IdentityAgentSpec]())
		}
	}
	return faSpec, iaSpec
}

func normalizeMuxBoundAgent(faRes sessplan.ForwardAgentResolution) algebraic.Option[inventory.AgentSpec] {
	if !faRes.Enabled {
		return algebraic.None[inventory.AgentSpec]()
	}
	ag, ok := faRes.AgentSpec.Get()
	if !ok || !ag.IsValid() || sessplan.IsDefaultAgentSpec(ag) {
		return algebraic.None[inventory.AgentSpec]()
	}
	return algebraic.Some(ag)
}

func resolveMuxForwardBindOptions(
	forced algebraic.Option[ports.ForwardBindOptions],
	caller algebraic.Option[ports.ForwardBindOptions],
) (algebraic.Option[ports.ForwardBindOptions], error) {
	if f, ok := forced.Get(); ok {
		if !f.IsValid() {
			return algebraic.None[ports.ForwardBindOptions](), domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForcedMuxForwardBindOptions"))
		}
		return algebraic.Some(f), nil
	}
	if c, ok := caller.Get(); ok {
		if !c.IsValid() {
			return algebraic.None[ports.ForwardBindOptions](), domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForwardBindOptions"))
		}
		return algebraic.Some(c), nil
	}
	return algebraic.None[ports.ForwardBindOptions](), nil
}
