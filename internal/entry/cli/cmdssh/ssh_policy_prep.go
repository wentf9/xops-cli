package cmdssh

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// targetPolicyResolver 抽象单次目标解析及其 4 槽策略折叠结果读取（ADR-021：CLI > Node > Fold(Profiles) > Global > Default）；
// 生产路径直接委托 clikit.SSHClient.ResolveTarget，包内白盒测试可注入真实 option.EffectivePolicy。
type targetPolicyResolver func(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, option.EffectivePolicy, error)

// sshLaunchContext 封装拨号、ControlMaster 与转发启动前已完成求解和前置校验的不可变启动上下文。
type sshLaunchContext struct {
	resolved    engine.ResolvedTarget
	policy      option.EffectivePolicy
	hasPolicy   bool
	sshPlan     engine.SSHPolicyPlan
	rc          engine.RemoteCall
	cliForwards []engine.ForwardSpec
	bindOpts    algebraic.Option[engine.ForwardBindOptions]
}

// tunnelLaunchContext 封装 `xops tunnel` 拨号前已折叠过滤的目标、转发清单与 4 槽策略折叠绑定参数。
type tunnelLaunchContext struct {
	rc       engine.RemoteCall
	forwards []engine.ForwardSpec
	bindOpts algebraic.Option[engine.ForwardBindOptions]
}

func resolveViaSSHClient(client clikit.SSHClient) targetPolicyResolver {
	return func(ctx context.Context, req engine.ResolveTargetRequest) (res engine.ResolvedTarget, pol option.EffectivePolicy, err error) {
		resolved, err := client.ResolveTarget(ctx, req)
		if err != nil {
			return res, pol, err
		}
		return resolved, resolved.Policy(), nil
	}
}

// prepareSSHLaunchContext 在 StartControlMaster、任何 StartForward 与会话拨号之前完成 ADR-021 4 槽策略折叠与前置校验：
//  1. 显式 CLI 路径默认启用 AllowDNSResolve=true 与 AllowAdHocRules=true（ADR-021 R-B4）；
//  2. 立即调用 engine.PlanSSHPolicyActivation 与会话类型校验（放行 SessionTypeSubsystem 与 ForkAfterAuth）；
//  3. 依据 ClearAllForwardings 过滤 CLI 端口/Unix 转发（保留 -w TUN），并前置校验 -N 空转发与 --json 交互冲突；
//  4. 经 engine.ForwardBindOptionsFromPolicy 构造覆盖 ADR-021 4 槽策略折叠（CLI > Node > Fold(Profiles) > Global > Default）的 ForwardBindOptions（非 SSHClient 桩回退 CLI 层）。
func prepareSSHLaunchContext(
	ctx context.Context,
	runner clikit.SessionRunner,
	parsed SSHCommandArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) (sshLaunchContext, int, error) {
	if resolveFn == nil {
		if client, ok := runner.(clikit.SSHClient); ok {
			resolveFn = resolveViaSSHClient(client)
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
	sshPlan, err := engine.PlanSSHPolicyActivation(pol, hasExplicitCmd)
	if err != nil {
		return sshLaunchContext{}, clikit.ExitSSHError, err
	}
	cliForwards := filterCLIForwardsByPolicy(parsed.Forwards, pol.ClearAllForwardings())
	if code, vErr := validateSSHLaunchPreconditions(parsed, pol, sshPlan, cliForwards, jsonOut); vErr != nil {
		return sshLaunchContext{}, code, vErr
	}
	bindOpts, err := engine.ForwardBindOptionsFromPolicy(pol)
	if err != nil {
		return sshLaunchContext{}, clikit.ExitSSHError, err
	}
	return sshLaunchContext{
		resolved:    resolved,
		policy:      pol,
		hasPolicy:   true,
		sshPlan:     sshPlan,
		rc:          buildPreResolvedRemoteCall(resolved, parsed.TargetSpec, parsed.CLIOptions),
		cliForwards: cliForwards,
		bindOpts:    algebraic.Some(bindOpts),
	}, clikit.ExitOK, nil
}

func buildFallbackSSHLaunchContext(parsed SSHCommandArgs, jsonOut bool) (sshLaunchContext, int, error) {
	cliForwards := filterCLIForwardsByPolicy(parsed.Forwards, parsed.CLIOptions.ClearAllForwardings().OrElse(false))
	if parsed.NoCommand && len(cliForwards) == 0 && parsed.MasterCount == 0 {
		return sshLaunchContext{}, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHNoCmdRequiresForward)
	}
	if !parsed.NoCommand && jsonOut &&
		((len(parsed.CommandArgs) == 0 && !parsed.Subsystem) || sshfmt.HasExplicitSSHJSONTTYConflict(parsed)) {
		return sshLaunchContext{}, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "ssh"))
	}
	bindOpts, err := buildCLIForwardBindOptions(parsed.CLIOptions)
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

// prepareTunnelLaunchContext 为 `xops tunnel` 在启动任何转发前先解析目标策略、
// 按 ClearAllForwardings 过滤非 TUN 转发并经 ForwardBindOptionsFromPolicy 构造 4 槽策略折叠绑定参数。
func prepareTunnelLaunchContext(
	ctx context.Context,
	client clikit.SSHClient,
	parsed tunnelArgs,
	resolveFn targetPolicyResolver,
) (tunnelLaunchContext, int, error) {
	if resolveFn == nil {
		resolveFn = resolveViaSSHClient(client)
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
	var bindOpts algebraic.Option[engine.ForwardBindOptions]
	if pol.IsValid() {
		clearAll = pol.ClearAllForwardings()
		bo, bErr := engine.ForwardBindOptionsFromPolicy(pol)
		if bErr != nil {
			return tunnelLaunchContext{}, clikit.ExitSSHError, bErr
		}
		bindOpts = algebraic.Some(bo)
	} else {
		var bErr error
		if bindOpts, bErr = buildCLIForwardBindOptions(parsed.CLIOpts); bErr != nil {
			return tunnelLaunchContext{}, clikit.ExitSSHError, bErr
		}
	}
	forwards := filterCLIForwardsByPolicy(parsed.Forwards, clearAll)
	if len(forwards) == 0 {
		return tunnelLaunchContext{}, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLITunnelRequiresForward)
	}
	return tunnelLaunchContext{
		rc:       buildPreResolvedRemoteCall(resolved, parsed.Target, parsed.CLIOpts),
		forwards: forwards,
		bindOpts: bindOpts,
	}, clikit.ExitOK, nil
}

// filterCLIForwardsByPolicy 依 OpenSSH ClearAllForwardings 语义过滤命令行显式转发列表：
// 当 clearAll 为 true 时仅清空 ForwardLocal / ForwardRemote / ForwardDynamic（含端口与 Unix 套接字转发），
// 严格保留 ForwardTUN（-w），并对无效或未知方向默认失败关闭丢弃。
func filterCLIForwardsByPolicy(specs []engine.ForwardSpec, clearAll bool) []engine.ForwardSpec {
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

func buildPreResolvedRemoteCall(resolved engine.ResolvedTarget, targetSpec string, cliOpts option.OptionLayer) engine.RemoteCall {
	if resolved.IsValid() {
		return engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}}
	}
	return engine.RemoteCall{TargetInput: engine.TargetInput{
		TargetSpec:      targetSpec,
		CLIOptions:      cliOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	}}
}

func firstTUNDeviceName(groups ...[]engine.ForwardInfo) string {
	for _, infos := range groups {
		for _, info := range infos {
			if info.IsValid() && info.Spec().Direction() == engine.ForwardTUN && info.BoundAddr() != "" {
				return info.BoundAddr()
			}
		}
	}
	return "NONE"
}

func optionalOrRequiredSSHClient(runner clikit.SessionRunner, required bool) (clikit.SSHClient, error) {
	if required {
		return requireSSHClient(runner)
	}
	if client, ok := runner.(clikit.SSHClient); ok {
		return client, nil
	}
	return nil, nil
}
