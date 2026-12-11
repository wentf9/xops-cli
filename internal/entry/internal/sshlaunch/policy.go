package sshlaunch

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

func ResolveTargetPolicy(
	ctx context.Context,
	resolver any,
	targetSpec string,
	cliOpts option.OptionLayer,
) (res engine.ResolvedTarget, pol option.EffectivePolicy, err error) {
	req := engine.ResolveTargetRequest{
		Target:          targetSpec,
		CLIOptions:      cliOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	}
	if tpr, ok := resolver.(TargetPolicyResolver); ok {
		resolved, resolvedPol, rErr := tpr.ResolveTargetPolicy(ctx, req)
		if rErr != nil {
			return res, pol, rErr
		}
		if resolvedPol.IsValid() {
			return resolved, resolvedPol, nil
		}
		return resolved, resolved.Policy(), nil
	}
	tr, ok := resolver.(TargetResolver)
	if !ok {
		return res, pol, nil
	}
	resolved, rErr := tr.ResolveTarget(ctx, req)
	if rErr != nil {
		return res, pol, rErr
	}
	return resolved, resolved.Policy(), nil
}

func PlanPolicy(pol option.EffectivePolicy, hasExplicitCmd bool) (engine.SSHPolicyPlan, error) {
	return engine.PlanSSHPolicyActivation(pol, hasExplicitCmd)
}

func NeedsLocalCommand(pol option.EffectivePolicy) bool {
	return pol.IsValid() && pol.PermitLocalCommand() && pol.LocalCommand().IsSome()
}

// FilterForwardsByClearAll 遵循 OpenSSH ClearAllForwardings=yes 约定，清空端口/Unix 转发但保留 -w TUN 转发。
func FilterForwardsByClearAll(specs []engine.ForwardSpec, clearAll bool) []engine.ForwardSpec {
	if !clearAll || len(specs) == 0 {
		return slices.Clone(specs)
	}
	kept := make([]engine.ForwardSpec, 0, len(specs))
	for _, spec := range specs {
		switch spec.Direction() {
		case engine.ForwardTUN:
			kept = append(kept, spec)
		case engine.ForwardLocal, engine.ForwardRemote, engine.ForwardDynamic, engine.ForwardDirectionInvalid:
		default:
		}
	}
	return kept
}

func BuildCLIForwardBindOptions(layer option.OptionLayer) (algebraic.Option[engine.ForwardBindOptions], error) {
	gp, hasGP := layer.GatewayPorts().Get()
	unlinkOpt := layer.StreamLocalBindUnlink()
	maskOpt := layer.StreamLocalBindMask()
	if !hasGP && unlinkOpt.IsNone() && maskOpt.IsNone() {
		return algebraic.None[engine.ForwardBindOptions](), nil
	}
	opts, err := engine.NewForwardBindOptions(engine.ForwardBindOptionsSpec{
		GatewayPorts:          gp,
		StreamLocalBindUnlink: unlinkOpt,
		StreamLocalBindMask:   maskOpt,
	})
	if err != nil {
		return algebraic.None[engine.ForwardBindOptions](), err
	}
	return algebraic.Some(opts), nil
}

func BuildForwardBindOptions(pol option.EffectivePolicy, cliOpts option.OptionLayer) (algebraic.Option[engine.ForwardBindOptions], error) {
	if pol.IsValid() {
		bo, err := engine.ForwardBindOptionsFromPolicy(pol)
		if err != nil {
			return algebraic.None[engine.ForwardBindOptions](), err
		}
		return algebraic.Some(bo), nil
	}
	return BuildCLIForwardBindOptions(cliOpts)
}

func BuildPreResolvedRemoteCall(
	resolved engine.ResolvedTarget,
	targetSpec string,
	cliOpts option.OptionLayer,
	callOpts engine.CallOptions,
) engine.RemoteCall {
	if resolved.IsValid() {
		return engine.RemoteCall{
			TargetInput: engine.TargetInput{Target: resolved},
			CallOptions: callOpts,
		}
	}
	return engine.RemoteCall{
		TargetInput: engine.TargetInput{
			TargetSpec:      targetSpec,
			CLIOptions:      cliOpts,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		},
		CallOptions: callOpts,
	}
}

// OpenSSHNoTUNDevice is the OpenSSH %T sentinel when no TUN device is bound.
const OpenSSHNoTUNDevice = "NONE"

func FirstTUNDeviceName(groups ...[]engine.ForwardInfo) string {
	for _, infos := range groups {
		for _, info := range infos {
			if info.IsValid() && info.Spec().Direction() == engine.ForwardTUN && info.BoundAddr() != "" {
				return info.BoundAddr()
			}
		}
	}
	return OpenSSHNoTUNDevice
}

func FirstTUNBoundAddr[T TUNBoundAddrProvider](items []T) string {
	for _, item := range items {
		if any(item) == nil {
			continue
		}
		if item.Spec().Direction() == engine.ForwardTUN && item.BoundAddr() != "" {
			return item.BoundAddr()
		}
	}
	return OpenSSHNoTUNDevice
}
