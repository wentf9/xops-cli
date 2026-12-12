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

type MuxServeOptionsInput struct {
	Plan                        plan.SealedConnectionPlan
	TargetHop                   plan.HopSpec
	NodeID                      string
	Policy                      algebraic.Option[option.EffectivePolicy]
	ForwardAgent                algebraic.Option[option.ForwardAgentSpec]
	IdentityAgent               algebraic.Option[option.IdentityAgentSpec]
	ExplicitForwardAgent        bool
	ForwardX11                  algebraic.Option[bool]
	ForwardX11Trusted           algebraic.Option[bool]
	ExplicitForwardX11          bool
	ForwardBindOptions          algebraic.Option[ports.ForwardBindOptions]
	ForcedMuxForwardBindOptions algebraic.Option[ports.ForwardBindOptions]
	DisallowForwardAgent        bool
	DisallowForwardX11          bool
	DisallowNativeMux           bool
	EffPersist                  option.ControlPersistSpec
	Env                         ports.EnvPort
}

type MuxServeOptionsResult struct {
	Options      ports.MuxServeOptions
	ForwardAgent sessplan.ForwardAgentResolution
	ForwardX11   sessplan.ForwardX11Resolution
}

func BuildMuxServeOptions(in MuxServeOptionsInput) (MuxServeOptionsResult, error) {
	var res MuxServeOptionsResult
	if pol, hasPol := in.Policy.Get(); hasPol && !pol.IsValid() {
		return res, domi18n.EF(
			sessplan.ErrInvalidRequest,
			domi18n.KeyCommonFieldValueInvalid,
			domi18n.Str("field", "EffectivePolicy"),
		)
	}
	faSpec, iaSpec := resolveMuxAgentInputs(in.Policy, in.ForwardAgent, in.IdentityAgent, in.TargetHop)
	faRes, err := sessplan.ResolveForwardAgent(faSpec, iaSpec, in.DisallowForwardAgent, in.ExplicitForwardAgent, false, in.TargetHop, in.Env)
	res.ForwardAgent = faRes
	if err != nil {
		return res, err
	}
	x11Enabled, x11Trusted := resolveMuxX11Inputs(in.Policy, in.ForwardX11, in.ForwardX11Trusted, in.TargetHop)
	fx11Res, err := sessplan.ResolveMuxMasterForwardX11(x11Enabled, x11Trusted, in.DisallowForwardX11, in.ExplicitForwardX11)
	res.ForwardX11 = fx11Res
	if err != nil {
		return res, err
	}
	bindOpts, err := resolveMuxForwardBindOptions(in.ForcedMuxForwardBindOptions, in.ForwardBindOptions)
	if err != nil {
		return res, err
	}
	var userOpt algebraic.Option[option.Username]
	if u := in.TargetHop.Username(); u.IsValid() {
		userOpt = algebraic.Some(u)
	}
	targetBinding, err := plan.DeriveTargetPolicyBinding(in.NodeID, in.Plan)
	if err != nil {
		return res, domi18n.WrapSentinel(sessplan.ErrInvalidRequest, err)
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
		ForwardX11Enabled:   fx11Res.Enabled,
		ForwardX11Trusted:   fx11Res.Trusted,
		DisallowNativeMux:   in.DisallowNativeMux,
		ForwardBindOptions:  bindOpts,
	})
	if err != nil {
		return res, domi18n.WrapSentinel(sessplan.ErrInvalidRequest, err)
	}
	res.Options = opts
	return res, nil
}

func resolveMuxX11Inputs(
	polOpt algebraic.Option[option.EffectivePolicy],
	reqFX11 algebraic.Option[bool],
	reqFX11Trusted algebraic.Option[bool],
	targetHop plan.HopSpec,
) (enabled, trusted bool) {
	if v, ok := reqFX11.Get(); ok {
		enabled = v
	} else if pol, ok := polOpt.Get(); ok && pol.IsValid() {
		enabled = pol.ForwardX11()
	} else {
		enabled = targetHop.Transport().ForwardX11()
	}
	if !enabled {
		return false, false
	}
	if v, ok := reqFX11Trusted.Get(); ok {
		trusted = v
	} else if pol, ok := polOpt.Get(); ok && pol.IsValid() {
		trusted = pol.ForwardX11Trusted()
	} else {
		trusted = targetHop.Transport().ForwardX11Trusted()
	}
	return enabled, trusted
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
	iaSpec := reqIA.OrElse(algebraic.Zero[option.IdentityAgentSpec]())
	if reqIA.IsNone() {
		if pol, ok := polOpt.Get(); ok && pol.IdentityAgent().IsSome() {
			iaSpec = pol.IdentityAgent().OrElse(algebraic.Zero[option.IdentityAgentSpec]())
		} else {
			iaSpec = targetHop.Transport().IdentityAgent().OrElse(algebraic.Zero[option.IdentityAgentSpec]())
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
