package muxdaemon

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/sshlaunch"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func applyDaemonPolicyResolved(ctx context.Context, backend daemonBackend, cfg Config, plan *muxStartPlan) (pol option.EffectivePolicy, err error) {
	if plan.rc.Target.IsZero() {
		plan.rc.AllowDNSResolve = true
		plan.rc.AllowAdHocRules = true
	}
	pol, err = resolveDaemonPolicy(ctx, backend, cfg, plan)
	if err != nil {
		return pol, err
	}
	if err := applyResolvedForwardsAndBindOpts(cfg, pol, plan); err != nil {
		return pol, err
	}
	hasFwds, err := effectiveHasPolicyForwards(pol)
	if err != nil {
		return pol, err
	}
	hasCmd, err := effectiveHasDetachedCommandWork(cfg, pol)
	if err != nil {
		return pol, err
	}
	hasWork := len(plan.forwards) > 0 || (!cfg.MasterOnly && (hasFwds || hasCmd))
	plan.skipMaster = plan.skipMaster || plan.explicitMuxDisabled
	plan.allowFwdOnlyFB = hasWork && !plan.explicitMuxRequested && !cfg.MasterOnly
	if daemonHasNoWork(cfg, *plan, pol, hasWork) {
		return pol, checkDaemonNoWorkError(cfg, *plan)
	}
	return pol, nil
}

func checkDaemonNoWorkError(cfg Config, plan muxStartPlan) error {
	if len(cfg.Forwards) == 0 && len(cfg.CommandArgs) == 0 && strings.TrimSpace(cfg.Subsystem) == "" && !cfg.MasterOnly && !plan.explicitMuxRequested && !plan.explicitMuxDisabled {
		if cfg.NoCommand {
			return i18n.EF(engine.ErrInvalidRequest, i18n.KeyCLISSHNoCmdRequiresForward)
		}
		return i18n.EF(engine.ErrInvalidRequest, i18n.KeyCLISSHBgRequiresForward)
	}
	return engine.ErrControlMasterDisabled
}

func daemonHasNoWork(cfg Config, plan muxStartPlan, pol option.EffectivePolicy, hasWork bool) bool {
	if !cfg.MasterOnly && hasWork {
		return false
	}
	if plan.skipMaster {
		return true
	}
	if pol.IsValid() {
		if !pol.Control().IsEnabled() {
			return true
		}
		if !cfg.MasterOnly && !plan.explicitMuxRequested && pol.Control().EffectiveMaster() == option.ControlMasterAuto {
			return true
		}
	}
	return false
}

func effectiveHasPolicyForwards(pol option.EffectivePolicy) (bool, error) {
	if !pol.IsValid() {
		return false, nil
	}
	sshPlan, err := sshlaunch.PlanPolicy(pol, false)
	if err != nil {
		return false, err
	}
	return len(sshPlan.Forwards()) > 0, nil
}

func effectiveHasDetachedCommandWork(cfg Config, pol option.EffectivePolicy) (bool, error) {
	if cfg.MasterOnly || cfg.NoCommand {
		return false, nil
	}
	if len(cfg.CommandArgs) > 0 || strings.TrimSpace(cfg.Subsystem) != "" {
		return true, nil
	}
	if !pol.IsValid() {
		return false, nil
	}
	sshPlan, err := sshlaunch.PlanPolicy(pol, false)
	if err != nil {
		return false, err
	}
	return sshPlan.RemoteCommand().IsSome(), nil
}

func resolveDaemonPolicy(
	ctx context.Context,
	backend daemonBackend,
	cfg Config,
	plan *muxStartPlan,
) (pol option.EffectivePolicy, err error) {
	if p := cfg.Target.Policy(); p.IsValid() {
		return p, nil
	}
	resolver, ok := backend.(backendPolicyResolver)
	if !ok {
		return pol, nil
	}
	resolved, resolvedPol, err := resolver.ResolveTargetPolicy(ctx, engine.ResolveTargetRequest{
		Target:          plan.rc.TargetSpec,
		CLIOptions:      plan.rc.CLIOptions,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	})
	if err != nil {
		return pol, err
	}
	if resolvedPol.IsValid() {
		return resolvedPol, nil
	}
	return resolved.Policy(), nil
}

func applyResolvedForwardsAndBindOpts(cfg Config, pol option.EffectivePolicy, plan *muxStartPlan) error {
	if cfg.MasterOnly {
		plan.forwards = nil
	} else {
		clearAll := cfg.CLIOptions.ClearAllForwardings().OrElse(false)
		if pol.IsValid() {
			clearAll = pol.ClearAllForwardings()
		}
		plan.forwards = sshlaunch.FilterForwardsByClearAll(cfg.Forwards, clearAll)
	}
	bindOpts, err := sshlaunch.BuildForwardBindOptions(pol, cfg.CLIOptions)
	if err != nil {
		return err
	}
	plan.bindOpts = bindOpts
	return nil
}
