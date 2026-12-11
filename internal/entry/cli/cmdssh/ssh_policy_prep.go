package cmdssh

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/sshlaunch"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type targetPolicyResolver = sshlaunch.PolicyResolveFunc

type sshLaunchContext struct {
	resolved    engine.ResolvedTarget
	policy      option.EffectivePolicy
	hasPolicy   bool
	sshPlan     engine.SSHPolicyPlan
	rc          engine.RemoteCall
	cliForwards []engine.ForwardSpec
	bindOpts    algebraic.Option[engine.ForwardBindOptions]
}

type tunnelLaunchContext struct {
	rc       engine.RemoteCall
	forwards []engine.ForwardSpec
	bindOpts algebraic.Option[engine.ForwardBindOptions]
}

func resolveViaTargetResolver(resolver targetResolverClient) targetPolicyResolver {
	return func(ctx context.Context, req engine.ResolveTargetRequest) (res engine.ResolvedTarget, pol option.EffectivePolicy, err error) {
		resolved, err := resolver.ResolveTarget(ctx, req)
		if err != nil {
			return res, pol, err
		}
		return resolved, resolved.Policy(), nil
	}
}

func prepareSSHLaunchContext(
	ctx context.Context,
	clients clikit.EngineClients,
	parsed SSHCommandArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) (sshLaunchContext, int, error) {
	if resolveFn == nil {
		if resolver, ok := clikit.OptionalCap[targetResolverClient](clients.Session); ok {
			resolveFn = resolveViaTargetResolver(resolver)
		}
	}
	if resolveFn != nil {
		resolved, pol, err := resolveFn(ctx, engine.ResolveTargetRequest{
			Target:          parsed.TargetSpec,
			CLIOptions:      parsed.CLIOptions,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		})
		if err != nil {
			return sshLaunchContext{}, clikit.ExitSSHError, err
		}
		if pol.IsValid() {
			return buildPolicySSHLaunchContext(resolved, pol, parsed, jsonOut)
		}
	}
	return buildFallbackSSHLaunchContext(parsed, jsonOut)
}

func buildPolicySSHLaunchContext(
	resolved engine.ResolvedTarget,
	pol option.EffectivePolicy,
	parsed SSHCommandArgs,
	jsonOut bool,
) (sshLaunchContext, int, error) {
	hasExplicitCmd := !parsed.NoCommand && len(parsed.CommandArgs) > 0
	sshPlan, err := sshlaunch.PlanPolicy(pol, hasExplicitCmd)
	if err != nil {
		return sshLaunchContext{}, clikit.ExitSSHError, err
	}
	cliForwards := sshlaunch.FilterForwardsByClearAll(parsed.Forwards, pol.ClearAllForwardings())
	if code, vErr := validateSSHLaunchPreconditions(parsed, pol, sshPlan, cliForwards, jsonOut); vErr != nil {
		return sshLaunchContext{}, code, vErr
	}
	bindOpts, err := sshlaunch.BuildForwardBindOptions(pol, parsed.CLIOptions)
	if err != nil {
		return sshLaunchContext{}, clikit.ExitSSHError, err
	}
	return sshLaunchContext{
		resolved:    resolved,
		policy:      pol,
		hasPolicy:   true,
		sshPlan:     sshPlan,
		rc:          buildPreResolvedRemoteCall(resolved, parsed.TargetSpec, parsed.CLIOptions, parsed.Remember),
		cliForwards: cliForwards,
		bindOpts:    bindOpts,
	}, clikit.ExitOK, nil
}

func buildFallbackSSHLaunchContext(parsed SSHCommandArgs, jsonOut bool) (sshLaunchContext, int, error) {
	cliForwards := sshlaunch.FilterForwardsByClearAll(parsed.Forwards, parsed.CLIOptions.ClearAllForwardings().OrElse(false))
	if parsed.NoCommand && len(cliForwards) == 0 && parsed.MasterCount == 0 {
		return sshLaunchContext{}, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHNoCmdRequiresForward)
	}
	if !parsed.NoCommand && jsonOut &&
		((len(parsed.CommandArgs) == 0 && !parsed.Subsystem) || sshfmt.HasExplicitSSHJSONTTYConflict(parsed)) {
		return sshLaunchContext{}, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "ssh"))
	}
	bindOpts, err := sshlaunch.BuildCLIForwardBindOptions(parsed.CLIOptions)
	if err != nil {
		return sshLaunchContext{}, clikit.ExitSSHError, err
	}
	rc := engine.RemoteCall{
		TargetInput: engine.TargetInput{
			TargetSpec:      parsed.TargetSpec,
			CLIOptions:      parsed.CLIOptions,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		},
		CallOptions: clikit.RememberCallOptions(parsed.Remember).CallOptions(),
	}
	return sshLaunchContext{
		rc:          rc,
		cliForwards: cliForwards,
		bindOpts:    bindOpts,
	}, clikit.ExitOK, nil
}

func validateSSHLaunchPreconditions(
	parsed SSHCommandArgs,
	pol option.EffectivePolicy,
	sshPlan engine.SSHPolicyPlan,
	cliForwards []engine.ForwardSpec,
	jsonOut bool,
) (int, error) {
	hasKeepAlive := len(cliForwards) > 0 || parsed.MasterCount > 0 || len(sshPlan.Forwards()) > 0
	if sshPlan.ForkAfterAuth() {
		return validateForkAfterAuthPreconditions(parsed, pol, sshPlan, hasKeepAlive)
	}
	if parsed.NoCommand {
		if !hasKeepAlive {
			return clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHNoCmdRequiresForward)
		}
		return clikit.ExitOK, nil
	}
	hasExplicitCmd := len(parsed.CommandArgs) > 0
	if err := validateLaunchSessionType(sshPlan.SessionType(), hasExplicitCmd, hasKeepAlive); err != nil {
		return clikit.ExitSSHError, err
	}
	if jsonOut && hasSSHJSONInteractiveConflict(parsed, pol, sshPlan, hasExplicitCmd) {
		return clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "ssh"))
	}
	return clikit.ExitOK, nil
}

func hasSSHJSONInteractiveConflict(
	parsed SSHCommandArgs,
	pol option.EffectivePolicy,
	sshPlan engine.SSHPolicyPlan,
	hasExplicitCmd bool,
) bool {
	if sshPlan.SessionType() == option.SessionTypeNone {
		return false
	}
	if !hasExplicitCmd && sshPlan.RemoteCommand().IsNone() && sshPlan.SessionType() != option.SessionTypeSubsystem {
		return true
	}
	return sshfmt.IsEffectiveSSHTTYEnabled(parsed.RequestTTY, pol.RequestTTY())
}

func validateForkAfterAuthPreconditions(
	parsed SSHCommandArgs,
	pol option.EffectivePolicy,
	sshPlan engine.SSHPolicyPlan,
	hasKeepAlive bool,
) (int, error) {
	if parsed.Remember.Enabled {
		return clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIRememberConflictFlag, i18n.Str("flag", "ForkAfterAuthentication=yes"))
	}
	hasMaster := pol.Control().IsEnabled() && pol.Control().EffectiveMaster() != option.ControlMasterNo
	hasCmd := len(parsed.CommandArgs) > 0 || sshPlan.RemoteCommand().IsSome() || parsed.Subsystem
	if !parsed.NoCommand && !hasKeepAlive && !hasCmd && !hasMaster {
		return clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHBgRequiresForward)
	}
	return clikit.ExitOK, nil
}

func validateLaunchSessionType(st option.SessionTypeMode, hasExplicitCmd, hasKeepAlive bool) error {
	switch st {
	case option.SessionTypeUnset, option.SessionTypeDefault, option.SessionTypeSubsystem:
		return nil
	case option.SessionTypeNone:
		if !hasExplicitCmd && hasKeepAlive {
			return nil
		}
		return domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "start_session"), domi18n.Str("state", "session_type_none"))
	default:
		return domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SessionType"))
	}
}

func prepareTunnelLaunchContext(
	ctx context.Context,
	clients clikit.EngineClients,
	parsed tunnelArgs,
	resolveFn targetPolicyResolver,
) (tunnelLaunchContext, int, error) {
	if resolveFn == nil {
		resolver, err := clikit.RequireCap[targetResolverClient](clients.Session, "TargetResolverClient")
		if err != nil {
			return tunnelLaunchContext{}, clikit.ExitSSHError, err
		}
		resolveFn = resolveViaTargetResolver(resolver)
	}
	resolved, pol, err := resolveFn(ctx, engine.ResolveTargetRequest{
		Target:          parsed.Target,
		CLIOptions:      parsed.CLIOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	})
	if err != nil {
		return tunnelLaunchContext{}, clikit.ExitSSHError, err
	}
	clearAll := parsed.CLIOpts.ClearAllForwardings().OrElse(false)
	if pol.IsValid() {
		clearAll = pol.ClearAllForwardings()
	}
	bindOpts, bErr := sshlaunch.BuildForwardBindOptions(pol, parsed.CLIOpts)
	if bErr != nil {
		return tunnelLaunchContext{}, clikit.ExitSSHError, bErr
	}
	forwards := sshlaunch.FilterForwardsByClearAll(parsed.Forwards, clearAll)
	if len(forwards) == 0 {
		return tunnelLaunchContext{}, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLITunnelRequiresForward)
	}
	return tunnelLaunchContext{
		rc:       buildPreResolvedRemoteCall(resolved, parsed.Target, parsed.CLIOpts, parsed.Remember),
		forwards: forwards,
		bindOpts: bindOpts,
	}, clikit.ExitOK, nil
}

func buildPreResolvedRemoteCall(resolved engine.ResolvedTarget, targetSpec string, cliOpts option.OptionLayer, remFlags clikit.RememberFlags) engine.RemoteCall {
	return sshlaunch.BuildPreResolvedRemoteCall(resolved, targetSpec, cliOpts, clikit.RememberCallOptions(remFlags).CallOptions())
}

func requireSSHActivationClients(clients clikit.EngineClients, parsed SSHCommandArgs) error {
	if len(parsed.Forwards) > 0 {
		if _, err := clikit.RequireCap[tunnelClient](clients.Session, "TunnelClient"); err != nil {
			return err
		}
	}
	if parsed.MasterCount > 0 {
		if _, err := clikit.RequireCap[muxClient](clients.Session, "MuxClient"); err != nil {
			return err
		}
	}
	_, hasTunnel := clikit.OptionalCap[tunnelClient](clients.Session)
	_, hasMux := clikit.OptionalCap[muxClient](clients.Session)
	_, hasResolver := clikit.OptionalCap[targetResolverClient](clients.Session)
	if parsed.NoCommand && !hasTunnel && !hasMux && !hasResolver {
		_, err := clikit.RequireCap[tunnelClient](clients.Session, "TunnelClient")
		return err
	}
	return nil
}
