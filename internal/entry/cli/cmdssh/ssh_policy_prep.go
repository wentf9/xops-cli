package cmdssh

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// targetPolicyResolver 抽象单次目标解析及其折叠后的四层策略读取；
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

// tunnelLaunchContext 封装 `xops tunnel` 拨号前已折叠过滤的目标、转发清单与四层绑定参数。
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

// prepareSSHLaunchContext 在 StartControlMaster、任何 StartForward 与会话拨号之前完成四层策略折叠与前置校验：
//  1. 只要 runner 实现 clikit.SSHClient（或注入 resolver），即先调用 ResolveTarget 获取折叠四层策略；
//  2. 立即调用 engine.PlanSSHPolicyActivation 与会话类型校验，遇 ForkAfterAuthentication=yes 或非法 SessionType 零拨号失败关闭；
//  3. 依据 ClearAllForwardings 过滤 CLI 端口/Unix 转发（保留 -w TUN），并前置校验 -N 空转发与 --json 交互冲突；
//  4. 经 engine.ForwardBindOptionsFromPolicy 构造覆盖 Tier-1..4 的 ForwardBindOptions（非 SSHClient 桩回退 Tier-1）。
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
			Target:     parsed.TargetSpec,
			CLIOptions: parsed.CLIOptions,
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
	if code, vErr := validateSSHLaunchPreconditions(parsed, sshPlan, cliForwards, jsonOut); vErr != nil {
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
	if !parsed.NoCommand && jsonOut && len(parsed.CommandArgs) == 0 {
		return sshLaunchContext{}, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "ssh"))
	}
	bindOpts, err := buildCLIForwardBindOptions(parsed.CLIOptions)
	if err != nil {
		return sshLaunchContext{}, clikit.ExitSSHError, err
	}
	rc := engine.RemoteCall{
		TargetInput: engine.TargetInput{TargetSpec: parsed.TargetSpec, CLIOptions: parsed.CLIOptions},
	}
	return sshLaunchContext{
		rc:          rc,
		cliForwards: cliForwards,
		bindOpts:    bindOpts,
	}, clikit.ExitOK, nil
}

func validateSSHLaunchPreconditions(
	parsed SSHCommandArgs,
	sshPlan engine.SSHPolicyPlan,
	cliForwards []engine.ForwardSpec,
	jsonOut bool,
) (int, error) {
	hasKeepAlive := len(cliForwards) > 0 || parsed.MasterCount > 0 || len(sshPlan.Forwards()) > 0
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
	if jsonOut && !hasExplicitCmd && sshPlan.RemoteCommand().IsNone() && sshPlan.SessionType() != option.SessionTypeNone {
		return clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "ssh"))
	}
	return clikit.ExitOK, nil
}

func validateLaunchSessionType(st option.SessionTypeMode, hasExplicitCmd, hasKeepAlive bool) error {
	switch st {
	case option.SessionTypeUnset, option.SessionTypeDefault:
		return nil
	case option.SessionTypeNone:
		if !hasExplicitCmd && hasKeepAlive {
			return nil
		}
		return domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "start_session"), domi18n.Str("state", "session_type_none"))
	case option.SessionTypeSubsystem:
		return domi18n.WrapS(engine.ErrInvalidRequest, engine.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "session_type_subsystem"))
	default:
		return domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SessionType"))
	}
}

// prepareTunnelLaunchContext 为 `xops tunnel` 在启动任何转发前先解析目标策略、
// 按 ClearAllForwardings 过滤非 TUN 转发并经 ForwardBindOptionsFromPolicy 构造四层绑定参数。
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
		Target:     parsed.target,
		CLIOptions: parsed.cliOpts,
	})
	if err != nil {
		return tunnelLaunchContext{}, clikit.ExitSSHError, err
	}
	if pol.IsValid() {
		forwards := filterCLIForwardsByPolicy(parsed.forwards, pol.ClearAllForwardings())
		if len(forwards) == 0 {
			return tunnelLaunchContext{}, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLITunnelRequiresForward)
		}
		bindOpts, bErr := engine.ForwardBindOptionsFromPolicy(pol)
		if bErr != nil {
			return tunnelLaunchContext{}, clikit.ExitSSHError, bErr
		}
		return tunnelLaunchContext{
			rc:       buildPreResolvedRemoteCall(resolved, parsed.target, parsed.cliOpts),
			forwards: forwards,
			bindOpts: algebraic.Some(bindOpts),
		}, clikit.ExitOK, nil
	}
	forwards := filterCLIForwardsByPolicy(parsed.forwards, parsed.cliOpts.ClearAllForwardings().OrElse(false))
	if len(forwards) == 0 {
		return tunnelLaunchContext{}, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLITunnelRequiresForward)
	}
	bindOpts, err := buildCLIForwardBindOptions(parsed.cliOpts)
	if err != nil {
		return tunnelLaunchContext{}, clikit.ExitSSHError, err
	}
	rc := engine.RemoteCall{
		TargetInput: engine.TargetInput{TargetSpec: parsed.target, CLIOptions: parsed.cliOpts},
	}
	return tunnelLaunchContext{rc: rc, forwards: forwards, bindOpts: bindOpts}, clikit.ExitOK, nil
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
	return engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: targetSpec, CLIOptions: cliOpts}}
}
