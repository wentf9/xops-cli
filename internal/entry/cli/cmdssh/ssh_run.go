package cmdssh

import (
	"bytes"
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
)

// RunSSH 执行 `xops ssh` 全量路径：`-G` 展开配置、`-W` Stdio 转发、`-O` 多路复用控制、
// `-s` 子系统、`-f`/`ForkAfterAuthentication` 跨进程脱离、`ControlMaster=auto+ControlPersist` 自动后台拉起、
// `LocalCommand` 受控执行与交互/命令/`-N` 会话。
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
	if parsed.Background {
		return runSSHBackground(ctx, rt, parsed, parsed.CLIOptions.BatchMode().OrElse(false), jsonOut)
	}
	initOpts := rt.EffectiveInitOptions(parsed.ConfigFile, parsed.Policy)
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.Diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, runner clikit.SessionRunner) int {
		return dispatchSSHRunner(ctx, scopedRT, runner, parsed, jsonOut)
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
	if parsed.DumpConfig {
		return runSSHConfigDump(ctx, rt, runner, parsed, jsonOut, resolveFn)
	}
	if parsed.StdioForward != "" {
		return runSSHStdioForward(ctx, rt, runner, parsed, jsonOut)
	}
	if parsed.MuxAction.IsValid() {
		return runSSHMuxControl(ctx, rt, runner, parsed, jsonOut)
	}
	return runSSHActivated(ctx, rt, runner, parsed, jsonOut, resolveFn)
}

func runSSHConfigDump(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	parsed SSHCommandArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) int {
	if resolveFn == nil {
		client, err := requireSSHClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitSSHError, jsonOut, err)
		}
		resolveFn = resolveViaSSHClient(client)
	}
	cliOpts, err := mergeSSHConfigDumpCLIOptions(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	resolved, _, err := resolveFn(ctx, engine.ResolveTargetRequest{
		Target:              parsed.TargetSpec,
		CLIOptions:          cliOpts,
		AllowDNSResolve:     true,
		AllowFullAdHocTier4: true,
	})
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	if !resolved.IsValid() {
		return rt.Fail(clikit.ExitSSHError, jsonOut, domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "resolved_target")))
	}
	return sshfmt.RenderSSHConfigDump(rt, resolved, jsonOut)
}

func mergeSSHConfigDumpCLIOptions(parsed SSHCommandArgs) (option.OptionLayer, error) {
	opts := parsed.CLIOptions
	switch parsed.RequestTTY {
	case engine.RequestTTYYes:
		opts = opts.WithRequestTTY(option.RequestTTYYes)
	case engine.RequestTTYForce:
		opts = opts.WithRequestTTY(option.RequestTTYForce)
	case engine.RequestTTYNo:
		opts = opts.WithRequestTTY(option.RequestTTYNo)
	}
	if parsed.NoCommand {
		opts = opts.WithSessionType(option.SessionTypeNone)
	}
	if parsed.Subsystem {
		opts = opts.WithSessionType(option.SessionTypeSubsystem)
	}
	return applySSHConfigDumpForwards(opts, parsed.Forwards)
}

func applySSHConfigDumpForwards(opts option.OptionLayer, forwards []engine.ForwardSpec) (option.OptionLayer, error) {
	for _, fwd := range forwards {
		var err error
		switch fwd.Direction() {
		case engine.ForwardLocal:
			err = clikit.ApplyOptionKV(&opts, "LocalForward", fwd.BindAddr()+" "+fwd.TargetAddr(), "-L")
		case engine.ForwardRemote:
			raw := fwd.BindAddr()
			if fwd.TargetAddr() != "" {
				raw = raw + " " + fwd.TargetAddr()
			}
			err = clikit.ApplyOptionKV(&opts, "RemoteForward", raw, "-R")
		case engine.ForwardDynamic:
			err = clikit.ApplyOptionKV(&opts, "DynamicForward", fwd.BindAddr(), "-D")
		case engine.ForwardTUN:
			opts = opts.WithTunnel(option.TunnelPointToPoint)
			rawDev := fwd.BindAddr() + ":" + fwd.TargetAddr()
			if tunDev, tErr := option.ParseTunnelDevice(rawDev); tErr == nil {
				opts = opts.WithTunnelDevice(tunDev)
			}
		}
		if err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func runSSHStdioForward(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, parsed SSHCommandArgs, jsonOut bool) int {
	compat, err := requireSSHCompatClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	var outBuf bytes.Buffer
	stdout := rt.Stdout
	if jsonOut {
		stdout = &outBuf
	}
	outcome, runErr := compat.RunStdioForward(ctx, engine.StdioForwardRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec:          parsed.TargetSpec,
				CLIOptions:          parsed.CLIOptions,
				AllowDNSResolve:     true,
				AllowFullAdHocTier4: true,
			},
		},
		TargetTemplate: parsed.StdioForward,
		Stdin:          rt.Stdin,
		Stdout:         stdout,
	})
	if runErr != nil && outcome == nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, runErr)
	}
	return sshfmt.FinishExecOutcome(rt, outcome, runErr, outBuf.String(), "", jsonOut)
}

type sshActiveResources struct {
	masterPtr      *engine.ControlMasterInfo
	policyForwards []engine.ForwardInfo
	cliForwards    []engine.ForwardInfo
	ranLocalCmd    bool
}

func (r *sshActiveResources) allForwards() []engine.ForwardInfo {
	if len(r.policyForwards) == 0 && len(r.cliForwards) == 0 {
		return nil
	}
	all := make([]engine.ForwardInfo, 0, len(r.policyForwards)+len(r.cliForwards))
	all = append(all, r.policyForwards...)
	all = append(all, r.cliForwards...)
	return all
}

func (r *sshActiveResources) cleanup(ctx context.Context, rt *clikit.Runtime, client clikit.SSHClient, exitCode *int) {
	if client == nil {
		return
	}
	sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, r.cliForwards), exitCode)
	sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, r.policyForwards), exitCode)
	if r.masterPtr != nil {
		sshfmt.ReportCleanupError(rt, stopControlMaster(ctx, client, *r.masterPtr), exitCode)
	}
}

func runSSHActivated(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	parsed SSHCommandArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) (exitCode int) {
	needSSHClient := parsed.NoCommand || len(parsed.Forwards) > 0 || parsed.MasterCount > 0
	client, err := optionalOrRequiredSSHClient(runner, needSSHClient)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	launch, failCode, err := prepareSSHLaunchContext(ctx, runner, parsed, jsonOut, resolveFn)
	if err != nil {
		return rt.Fail(failCode, jsonOut, err)
	}
	if launch.hasPolicy && launch.sshPlan.ForkAfterAuth() {
		return runSSHBackground(ctx, rt, parsed, launch.policy.BatchMode(), jsonOut)
	}
	var res sshActiveResources
	defer res.cleanup(ctx, rt, client, &exitCode)
	if err := activateSSHResources(ctx, rt, runner, client, launch, parsed, &res); err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	if parsed.NoCommand {
		return waitActiveSSHSession(ctx, rt, jsonOut, parsed.TargetSpec, res.allForwards(), res.masterPtr)
	}
	if launch.hasPolicy && launch.sshPlan.SessionType() == option.SessionTypeNone && len(parsed.CommandArgs) == 0 {
		allForwards := res.allForwards()
		if len(allForwards) > 0 || res.masterPtr != nil {
			return waitActiveSSHSession(ctx, rt, jsonOut, parsed.TargetSpec, allForwards, res.masterPtr)
		}
	}
	if policyClient, ok := runner.(clikit.SSHPolicyClient); ok && launch.hasPolicy {
		return runPolicyActivatedSSHSession(ctx, rt, policyClient, launch, parsed, res.ranLocalCmd, jsonOut)
	}
	return runFallbackSSHSession(ctx, rt, runner, launch, parsed, jsonOut)
}

// activateSSHResources 在显式 CLI ssh 路径上统一编排自动后台拉起 ControlMaster（ADR-019 D1）、
// ControlMaster/配置转发/CLI 转发/TUN 激活以及受控 LocalCommand（ADR-019 C2，严守 gate 包裹 pool.WithLease）。
func activateSSHResources(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	client clikit.SSHClient,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
	res *sshActiveResources,
) error {
	autoSpawned, err := maybeAutoSpawnControlMaster(ctx, rt, client, launch, parsed)
	if err != nil {
		return err
	}
	startupFn := func(authCtx context.Context) (string, error) {
		return startSSHMasterAndForwards(authCtx, rt, runner, client, launch, parsed, autoSpawned, res)
	}
	willStartMaster := parsed.MasterCount > 0 && client != nil
	hasAnyForward := len(launch.cliForwards) > 0 || len(launch.sshPlan.Forwards()) > 0

	if needsLocalCommand(launch) && (willStartMaster || hasAnyForward) {
		if compat, ok := runner.(clikit.SSHCompatClient); ok {
			procRes, lcErr := compat.ExecuteLocalCommand(ctx, engine.LocalCommandRequest{
				RemoteCall:   launch.rc,
				ExplicitCLI:  true,
				Policy:       algebraic.Some(launch.policy),
				OnAuthorized: startupFn,
			})
			if lcErr != nil {
				return lcErr
			}
			res.ranLocalCmd = true
			sshfmt.ReportLocalCommandResult(rt, procRes)
			return nil
		}
	}
	_, err = startupFn(ctx)
	return err
}

func needsLocalCommand(launch sshLaunchContext) bool {
	return launch.hasPolicy && launch.policy.PermitLocalCommand() && launch.policy.LocalCommand().IsSome()
}

func maybeAutoSpawnControlMaster(
	ctx context.Context,
	rt *clikit.Runtime,
	client clikit.SSHClient,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
) (bool, error) {
	if !launch.hasPolicy || !launch.sshPlan.AutoSpawnControlMaster() || rt.Hooks.SpawnDetachedMux == nil {
		return false, nil
	}
	sockOpt, err := parseOptionalControlSocket(parsed.ControlSocket)
	if err != nil {
		return false, err
	}
	if client != nil {
		probeReq := engine.MuxControlRequest{RemoteCall: launch.rc, SocketPath: sockOpt, Action: engine.MuxActionCheck}
		if resp, pErr := client.ProbeMux(ctx, probeReq); pErr == nil && resp.Alive() {
			return true, nil
		}
	}
	initOpts := rt.EffectiveInitOptions(parsed.ConfigFile, parsed.Policy)
	initOpts.Quiet = parsed.Diag.Quiet
	if _, err := rt.Hooks.SpawnDetachedMux(ctx, clikit.DetachedMuxSpawnRequest{
		InitOptions: initOpts, Locale: rt.EffectiveLocale(), TargetSpec: parsed.TargetSpec,
		CLIOptions: parsed.CLIOptions, SocketPath: sockOpt, NoCommand: true, MasterOnly: true,
		ExplicitForwardAgent: parsed.ExplicitForwardAgent, BatchMode: launch.policy.BatchMode(),
		VerboseLevel: parsed.Diag.Verbosity, Stdin: rt.Stdin, Stdout: rt.Stdout, Stderr: rt.Stderr,
	}); err != nil {
		return false, err
	}
	return true, nil
}

func startSSHMasterAndForwards(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	client clikit.SSHClient,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
	autoSpawned bool,
	res *sshActiveResources,
) (string, error) {
	if !autoSpawned && parsed.MasterCount > 0 && client != nil {
		cm, err := client.StartControlMaster(ctx, engine.ControlMasterRequest{
			RemoteCall:           launch.rc,
			ExplicitForwardAgent: parsed.ExplicitForwardAgent,
			ForwardBindOptions:   launch.bindOpts,
		})
		if err != nil {
			return "", err
		}
		res.masterPtr = &cm
	}
	pAct, err := activatePreparedPolicyForwards(ctx, rt, runner, launch)
	if err != nil {
		return "", err
	}
	res.policyForwards = pAct.started
	if client != nil && len(launch.cliForwards) > 0 {
		cliForwards, fErr := startForwardsWithBindOptions(ctx, client, launch.rc, launch.cliForwards, launch.bindOpts)
		if fErr != nil {
			return "", fErr
		}
		res.cliForwards = cliForwards
	}
	if !autoSpawned && res.masterPtr == nil && len(res.policyForwards) == 0 && len(res.cliForwards) == 0 && pAct.firstFail != nil {
		return "", pAct.firstFail
	}
	return firstTUNDeviceName(res.policyForwards, res.cliForwards), nil
}

type policyForwardActivation struct {
	started   []engine.ForwardInfo
	firstFail error
}

func activatePreparedPolicyForwards(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	launch sshLaunchContext,
) (policyForwardActivation, error) {
	if !launch.hasPolicy || len(launch.sshPlan.Forwards()) == 0 {
		return policyForwardActivation{}, nil
	}
	policyClient, ok := runner.(clikit.SSHPolicyClient)
	if !ok {
		return policyForwardActivation{}, nil
	}
	actRes, err := policyClient.ActivateSSHPolicyForwards(ctx, engine.ActivateSSHForwardsRequest{
		RemoteCall:  launch.rc,
		ExplicitCLI: true,
		Policy:      algebraic.Some(launch.policy),
	})
	if err != nil {
		return policyForwardActivation{}, err
	}
	failed := actRes.Failed()
	sshfmt.ReportPolicyForwardFailures(rt, failed)
	var firstFail error
	if len(failed) > 0 {
		firstFail = failed[0].Err()
	}
	return policyForwardActivation{started: actRes.Started(), firstFail: firstFail}, nil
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
	if parsed.Subsystem {
		compat, err := requireSSHCompatClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitSSHError, jsonOut, err)
		}
		escSpec := parsed.CLIOptions.EscapeChar().OrElse(option.DefaultEscapeCharSpec())
		subsystem, _ := splitSubsystemArgs(true, parsed.CommandArgs)
		outcome, runErr := compat.RunSubsystem(ctx, engine.SubsystemRequest{
			RemoteCall:           launch.rc,
			Subsystem:            subsystem,
			Stdin:                rt.Stdin,
			Stdout:               stdout,
			Stderr:               stderr,
			RequestTTY:           parsed.RequestTTY,
			EscapeChar:           algebraic.Some(escSpec),
			EscapeHelpText:       sshfmt.RenderEscapeHelp(rt.Loc(), escSpec),
			ExplicitForwardAgent: parsed.ExplicitForwardAgent,
		})
		return sshfmt.FinishExecOutcome(rt, outcome, runErr, outBuf.String(), errBuf.String(), jsonOut)
	}
	outcome, runErr := runner.RunSSH(ctx, engine.RunSSHRequest{
		Target:               launch.rc.Target,
		TargetSpec:           launch.rc.TargetSpec,
		CLIOptions:           launch.rc.CLIOptions,
		AllowDNSResolve:      true,
		AllowFullAdHocTier4:  true,
		CommandArgs:          parsed.CommandArgs,
		Stdin:                rt.Stdin,
		Stdout:               stdout,
		Stderr:               stderr,
		RequestTTY:           parsed.RequestTTY,
		ExplicitForwardAgent: parsed.ExplicitForwardAgent,
	})
	return sshfmt.FinishExecOutcome(rt, outcome, runErr, outBuf.String(), errBuf.String(), jsonOut)
}

func runPolicyActivatedSSHSession(
	ctx context.Context,
	rt *clikit.Runtime,
	client clikit.SSHPolicyClient,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
	ranLocalCmd bool,
	jsonOut bool,
) int {
	var outBuf, errBuf bytes.Buffer
	stdout, stderr := rt.Stdout, rt.Stderr
	if jsonOut {
		stdout, stderr = &outBuf, &errBuf
	}
	isSub := parsed.Subsystem || launch.sshPlan.SessionType() == option.SessionTypeSubsystem
	subsystem, cmdArgs := splitSubsystemArgs(isSub, parsed.CommandArgs)
	runLocalCmdPostAuth := needsLocalCommand(launch) && !ranLocalCmd

	outcome, runErr := client.RunExplicitSSHSession(ctx, engine.ExplicitSSHSessionRequest{
		ExplicitCLI:                 true,
		Target:                      launch.rc.Target,
		TargetSpec:                  launch.rc.TargetSpec,
		CLIOptions:                  launch.rc.CLIOptions,
		AllowDNSResolve:             true,
		AllowFullAdHocTier4:         true,
		Policy:                      algebraic.Some(launch.policy),
		Subsystem:                   subsystem,
		CommandArgs:                 cmdArgs,
		Stdin:                       rt.Stdin,
		Stdout:                      stdout,
		Stderr:                      stderr,
		RequestTTY:                  parsed.RequestTTY,
		EscapeHelpText:              sshfmt.RenderEscapeHelp(rt.Loc(), launch.sshPlan.EscapeChar()),
		ExplicitForwardAgent:        parsed.ExplicitForwardAgent,
		ExecutePostAuthLocalCommand: runLocalCmdPostAuth,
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
