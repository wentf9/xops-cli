package muxdaemon

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

// applyDaemonPolicy 在启动 ControlMaster 与转发前解析目标四层策略（若 cfg.Target 尚未携带有效策略且后端支持），
// 按 ClearAllForwardings 过滤非 TUN 转发（保留 -w TUN）并构造覆盖 Tier-1..4 的 ForwardBindOptions；
// 同步保留显式 ControlMaster=no / ControlPath=none 约束，当过滤后既无剩余转发也无可用主控时在拨号前 fail-closed。
func applyDaemonPolicy(ctx context.Context, backend daemonBackend, cfg Config, plan *muxStartPlan) error {
	pol, err := resolveDaemonPolicy(ctx, backend, cfg, plan)
	if err != nil {
		return err
	}
	if err := applyResolvedForwardsAndBindOpts(cfg, pol, plan); err != nil {
		return err
	}
	hasForwards := len(plan.forwards) > 0
	// ClearAllForwardings=yes 清空转发后绝不可将 skipMaster 翻回 false，必须严守显式 ControlMaster=no / ControlPath=none。
	plan.skipMaster = plan.skipMaster || plan.explicitMuxDisabled
	plan.allowFwdOnlyFB = hasForwards && !plan.explicitMuxRequested
	if daemonHasNoWork(*plan, pol) {
		return engine.ErrControlMasterDisabled
	}
	return nil
}

func daemonHasNoWork(plan muxStartPlan, pol option.EffectivePolicy) bool {
	if len(plan.forwards) > 0 {
		return false
	}
	if plan.skipMaster {
		return true
	}
	return pol.IsValid() && pol.Control().EffectiveMaster() == option.ControlMasterNo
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
		Target:     plan.rc.TargetSpec,
		CLIOptions: plan.rc.CLIOptions,
	})
	if err != nil {
		return pol, err
	}
	if resolved.IsValid() {
		plan.rc = engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}}
	}
	return resolvedPol, nil
}

func applyResolvedForwardsAndBindOpts(cfg Config, pol option.EffectivePolicy, plan *muxStartPlan) error {
	if pol.IsValid() {
		plan.forwards = filterForwardsByClearAll(cfg.Forwards, pol.ClearAllForwardings())
		bindOpts, err := engine.ForwardBindOptionsFromPolicy(pol)
		if err != nil {
			return err
		}
		plan.bindOpts = algebraic.Some(bindOpts)
		return nil
	}
	plan.forwards = filterForwardsByClearAll(cfg.Forwards, cfg.CLIOptions.ClearAllForwardings().OrElse(false))
	bindOpts, err := buildCLIForwardBindOptions(cfg.CLIOptions)
	if err != nil {
		return err
	}
	plan.bindOpts = bindOpts
	return nil
}

// filterForwardsByClearAll 依 OpenSSH ClearAllForwardings 语义过滤后台守护转发列表：
// clearAll==true 时清空端口/Unix 转发（ForwardLocal/ForwardRemote/ForwardDynamic），仅保留 -w TUN 转发。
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
