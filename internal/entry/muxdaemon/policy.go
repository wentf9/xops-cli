package muxdaemon

import (
	"context"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// applyDaemonPolicy 在启动 ControlMaster 与转发前解析目标四层策略（启用 AllowDNSResolve 与 AllowFullAdHocTier4），
// 按 ClearAllForwardings 过滤非 TUN 转发（保留 -w TUN）并构造覆盖 Tier-1..4 的 ForwardBindOptions；
// 同步保留显式 ControlMaster=no / ControlPath=none 约束，当过滤后既无剩余转发也无可用主控时在拨号前 fail-closed。
func applyDaemonPolicy(ctx context.Context, backend daemonBackend, cfg Config, plan *muxStartPlan) error {
	_, err := applyDaemonPolicyResolved(ctx, backend, cfg, plan)
	return err
}

func applyDaemonPolicyResolved(ctx context.Context, backend daemonBackend, cfg Config, plan *muxStartPlan) (pol option.EffectivePolicy, err error) {
	if plan.rc.Target.IsZero() {
		plan.rc.AllowDNSResolve = true
		plan.rc.AllowFullAdHocTier4 = true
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
	// ClearAllForwardings=yes 清空转发后绝不可将 skipMaster 翻回 false，必须严守显式 ControlMaster=no / ControlPath=none。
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
	sshPlan, err := engine.PlanSSHPolicyActivation(pol, false)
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
	sshPlan, err := engine.PlanSSHPolicyActivation(pol, false)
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
		Target:              plan.rc.TargetSpec,
		CLIOptions:          plan.rc.CLIOptions,
		AllowDNSResolve:     true,
		AllowFullAdHocTier4: true,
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
	}
	if pol.IsValid() {
		if !cfg.MasterOnly {
			plan.forwards = filterForwardsByClearAll(cfg.Forwards, pol.ClearAllForwardings())
		}
		bindOpts, err := engine.ForwardBindOptionsFromPolicy(pol)
		if err != nil {
			return err
		}
		plan.bindOpts = algebraic.Some(bindOpts)
		return nil
	}
	if !cfg.MasterOnly {
		plan.forwards = filterForwardsByClearAll(cfg.Forwards, cfg.CLIOptions.ClearAllForwardings().OrElse(false))
	}
	bindOpts, err := buildCLIForwardBindOptions(cfg.CLIOptions)
	if err != nil {
		return err
	}
	plan.bindOpts = bindOpts
	return nil
}

func filterForwardsByClearAll(specs []engine.ForwardSpec, clearAll bool) []engine.ForwardSpec {
	if !clearAll || len(specs) == 0 {
		return slices.Clone(specs)
	}
	kept := make([]engine.ForwardSpec, 0, len(specs))
	for _, spec := range specs {
		switch spec.Direction() {
		case engine.ForwardTUN:
			kept = append(kept, spec)
		case engine.ForwardLocal, engine.ForwardRemote, engine.ForwardDynamic, engine.ForwardDirectionInvalid:
			// ClearAllForwardings=yes 清空所有端口与 Unix 转发（含非法零值失败关闭丢弃）。
		default:
			// 失败关闭：未知转发方向一律不放行。
		}
	}
	return kept
}

func buildCLIForwardBindOptions(layer option.OptionLayer) (algebraic.Option[engine.ForwardBindOptions], error) {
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
