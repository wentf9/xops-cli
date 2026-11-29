package cmdssh

import (
	"bytes"
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RunSSH 执行 `xops ssh` 全量路径：交互/命令会话、-O 多路复用控制、-M/-N 隧道常驻与 -f 守护移交。
func RunSSH(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := ParseSSHArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("ssh", args)), err)
	}
	if parsed.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, SSHHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.JSON)
	if parsed.StdioForward.IsSome() {
		return rt.Fail(clikit.ExitSSHError, jsonOut, i18n.EF(engine.ErrUnsupported, i18n.KeyCLISSHStdioFwdUnsupported))
	}
	if parsed.Background {
		return runSSHBackground(ctx, rt, parsed, jsonOut)
	}
	initOpts := rt.EffectiveInitOptions(parsed.ConfigFile, parsed.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitSSHError, jsonOut, func(runner clikit.SessionRunner) int {
		return dispatchSSHRunner(ctx, rt, runner, parsed, jsonOut)
	})
}

func dispatchSSHRunner(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, parsed SSHCommandArgs, jsonOut bool) int {
	return dispatchSSHRunnerWith(ctx, rt, runner, parsed, jsonOut, nil)
}

func dispatchSSHRunnerWith(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	parsed SSHCommandArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) int {
	if parsed.MuxAction.IsValid() {
		return runSSHMuxControl(ctx, rt, runner, parsed, jsonOut)
	}
	if parsed.NoCommand {
		return runSSHNoCommand(ctx, rt, runner, parsed, jsonOut, resolveFn)
	}
	return runSSHSessionPath(ctx, rt, runner, parsed, jsonOut, resolveFn)
}

func runSSHNoCommand(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	parsed SSHCommandArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) (exitCode int) {
	client, err := requireSSHClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	launch, failCode, err := prepareSSHLaunchContext(ctx, runner, parsed, jsonOut, resolveFn)
	if err != nil {
		return rt.Fail(failCode, jsonOut, err)
	}
	var masterPtr *engine.ControlMasterInfo
	if parsed.MasterCount > 0 {
		cm, mErr := client.StartControlMaster(ctx, engine.ControlMasterRequest{RemoteCall: launch.rc})
		if mErr != nil {
			return rt.Fail(clikit.ExitSSHError, jsonOut, mErr)
		}
		masterPtr = &cm
		defer func() { sshfmt.ReportCleanupError(rt, stopControlMaster(ctx, client, cm), &exitCode) }()
	}
	policyForwards, err := activatePreparedPolicyForwards(ctx, rt, runner, launch)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	defer func() { sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, policyForwards), &exitCode) }()
	cliForwards, err := startForwardsWithBindOptions(ctx, client, launch.rc, launch.cliForwards, launch.bindOpts)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	defer func() { sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, cliForwards), &exitCode) }()
	allForwards := append(append([]engine.ForwardInfo(nil), policyForwards...), cliForwards...)
	return waitActiveSSHSession(ctx, rt, jsonOut, parsed.TargetSpec, allForwards, masterPtr)
}

func activatePreparedPolicyForwards(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	launch sshLaunchContext,
) ([]engine.ForwardInfo, error) {
	if !launch.hasPolicy || len(launch.sshPlan.Forwards()) == 0 {
		return nil, nil
	}
	policyClient, ok := runner.(clikit.SSHPolicyClient)
	if !ok {
		return nil, nil
	}
	actRes, err := policyClient.ActivateSSHPolicyForwards(ctx, engine.ActivateSSHForwardsRequest{
		RemoteCall:  launch.rc,
		ExplicitCLI: true,
		Policy:      algebraic.Some(launch.policy),
	})
	if err != nil {
		return nil, err
	}
	sshfmt.ReportPolicyForwardFailures(rt, actRes.Failed())
	return actRes.Started(), nil
}

func runSSHSessionPath(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	parsed SSHCommandArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) (exitCode int) {
	client, err := optionalOrRequiredSSHClient(runner, len(parsed.Forwards) > 0 || parsed.MasterCount > 0)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	launch, failCode, err := prepareSSHLaunchContext(ctx, runner, parsed, jsonOut, resolveFn)
	if err != nil {
		return rt.Fail(failCode, jsonOut, err)
	}
	var masterPtr *engine.ControlMasterInfo
	if parsed.MasterCount > 0 {
		cm, mErr := client.StartControlMaster(ctx, engine.ControlMasterRequest{RemoteCall: launch.rc})
		if mErr != nil {
			return rt.Fail(clikit.ExitSSHError, jsonOut, mErr)
		}
		masterPtr = &cm
		defer func() { sshfmt.ReportCleanupError(rt, stopControlMaster(ctx, client, cm), &exitCode) }()
	}
	cliForwards, err := startForwardsWithBindOptions(ctx, client, launch.rc, launch.cliForwards, launch.bindOpts)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	defer func() { sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, cliForwards), &exitCode) }()
	if policyClient, ok := runner.(clikit.SSHPolicyClient); ok && launch.hasPolicy {
		return runPolicyActivatedSSHSession(ctx, rt, policyClient, launch, parsed, jsonOut, cliForwards, masterPtr)
	}
	if launch.hasPolicy && launch.sshPlan.SessionType() == option.SessionTypeNone && len(parsed.CommandArgs) == 0 {
		return waitActiveSSHSession(ctx, rt, jsonOut, parsed.TargetSpec, cliForwards, masterPtr)
	}
	return runFallbackSSHSession(ctx, rt, runner, launch, parsed, jsonOut)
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

func runFallbackSSHSession(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
	jsonOut bool,
) int {
	var outBuf, errBuf bytes.Buffer
	stdout, stderr := rt.Stdout, rt.Stderr
	if jsonOut {
		stdout, stderr = &outBuf, &errBuf
	}
	outcome, runErr := runner.RunSSH(ctx, engine.RunSSHRequest{
		Target:      launch.rc.Target,
		TargetSpec:  launch.rc.TargetSpec,
		CLIOptions:  launch.rc.CLIOptions,
		CommandArgs: parsed.CommandArgs,
		Stdin:       rt.Stdin,
		Stdout:      stdout,
		Stderr:      stderr,
		RequestTTY:  parsed.RequestTTY,
	})
	return sshfmt.FinishExecOutcome(rt, outcome, runErr, outBuf.String(), errBuf.String(), jsonOut)
}

func runPolicyActivatedSSHSession(
	ctx context.Context,
	rt *clikit.Runtime,
	client clikit.SSHPolicyClient,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
	jsonOut bool,
	cliForwards []engine.ForwardInfo,
	masterPtr *engine.ControlMasterInfo,
) (exitCode int) {
	// 边界说明：EscapeChar 已完成四层 OpenSSH 策略解析、折叠与 SSHPolicyPlan.EscapeChar() 投影；
	// 当前 TerminalPort.Relay 采用透明原始字节流转发，不拦截本地 "~" 转义序列。
	started, actErr := activatePreparedPolicyForwards(ctx, rt, client, launch)
	if actErr != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, actErr)
	}
	defer func() { sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, started), &exitCode) }()
	if launch.sshPlan.SessionType() == option.SessionTypeNone && len(parsed.CommandArgs) == 0 {
		allForwards := append(append([]engine.ForwardInfo(nil), started...), cliForwards...)
		if len(allForwards) > 0 || masterPtr != nil {
			return waitActiveSSHSession(ctx, rt, jsonOut, parsed.TargetSpec, allForwards, masterPtr)
		}
	}
	var outBuf, errBuf bytes.Buffer
	stdout, stderr := rt.Stdout, rt.Stderr
	if jsonOut {
		stdout, stderr = &outBuf, &errBuf
	}
	outcome, runErr := client.RunExplicitSSHSession(ctx, engine.ExplicitSSHSessionRequest{
		ExplicitCLI: true,
		Target:      launch.rc.Target,
		TargetSpec:  launch.rc.TargetSpec,
		CLIOptions:  launch.rc.CLIOptions,
		Policy:      algebraic.Some(launch.policy),
		CommandArgs: parsed.CommandArgs,
		Stdin:       rt.Stdin,
		Stdout:      stdout,
		Stderr:      stderr,
		RequestTTY:  parsed.RequestTTY,
	})
	return sshfmt.FinishExecOutcome(rt, outcome, runErr, outBuf.String(), errBuf.String(), jsonOut)
}

func waitActiveSSHSession(
	ctx context.Context,
	rt *clikit.Runtime,
	jsonOut bool,
	targetSpec string,
	forwards []engine.ForwardInfo,
	masterPtr *engine.ControlMasterInfo,
) int {
	sshfmt.AnnounceActiveSession(rt, jsonOut, targetSpec, forwards, masterPtr)
	if err := waitForwards(ctx, forwards, masterPtr); err != nil {
		return sshfmt.FailAfterAnnounce(rt, jsonOut, err)
	}
	return clikit.ExitOK
}
