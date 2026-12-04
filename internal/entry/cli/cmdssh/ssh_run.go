package cmdssh

import (
	"bytes"
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RunSSH 执行 `xops ssh` 全量路径：`-G` 展开配置、`-W` Stdio 转发、`-O` 多路复用控制、
// `-s` 子系统、`-f`/`ForkAfterAuthentication` 跨进程脱离、`ControlMaster=auto+ControlPersist` 自动后台拉起、
// `LocalCommand` 受控执行与交互/命令/`-N` 会话。
func RunSSH(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := ParseSSHArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.SSH(), args), err)
	}
	rt = rt.WithCommon(parsed.Common)
	if parsed.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, SSHHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(parsed.Common)
	if jsonOut && sshfmt.HasExplicitSSHJSONTTYConflict(parsed) {
		return rt.Fail(clikit.ExitUsage, true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "ssh")))
	}
	if parsed.Background {
		return runSSHBackground(ctx, rt, parsed, parsed.CLIOptions.BatchMode().OrElse(false), jsonOut)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.Common)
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
	cliOpts, err := sshfmt.MergeSSHConfigDumpCLIOptions(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	resolved, _, err := resolveFn(ctx, engine.ResolveTargetRequest{
		Target:          parsed.TargetSpec,
		CLIOptions:      cliOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	})
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	if !resolved.IsValid() {
		return rt.Fail(clikit.ExitSSHError, jsonOut, domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "resolved_target")))
	}
	return sshfmt.RenderSSHConfigDump(rt, resolved, jsonOut)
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
				TargetSpec:      parsed.TargetSpec,
				CLIOptions:      parsed.CLIOptions,
				AllowDNSResolve: true,
				AllowAdHocRules: true,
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
	return runActivatedSSHSessionWithRemember(ctx, rt, runner, launch, parsed, res.ranLocalCmd, jsonOut)
}

func runActivatedSSHSessionWithRemember(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
	ranLocalCmd, jsonOut bool,
) int {
	runRT := rt
	var bufferedJSON bytes.Buffer
	bufferJSON := jsonOut && parsed.Remember.Enabled
	if bufferJSON {
		copied := *rt
		copied.Stdout = &bufferedJSON
		runRT = &copied
	}
	var code int
	if policyClient, ok := runner.(clikit.SSHPolicyClient); ok && launch.hasPolicy {
		code = runPolicyActivatedSSHSession(ctx, runRT, policyClient, launch, parsed, ranLocalCmd, jsonOut)
	} else {
		code = runFallbackSSHSession(ctx, runRT, runner, launch, parsed, jsonOut)
	}
	return finalizeSSHRememberAndFlush(ctx, rt, runner, parsed, code, jsonOut, bufferJSON, bufferedJSON.Bytes())
}

func finalizeSSHRememberAndFlush(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	parsed SSHCommandArgs,
	code int,
	jsonOut, buffered bool,
	payload []byte,
) int {
	if code == clikit.ExitOK && parsed.Remember.Enabled {
		if _, err := clikit.RememberConnectedTarget(ctx, rt, runner, parsed.TargetSpec, parsed.CLIOptions, parsed.Remember, jsonOut); err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
	}
	if buffered && len(payload) > 0 {
		_, _ = rt.Stdout.Write(payload)
	}
	return code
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
		subsystem, _ := sshfmt.SplitSubsystemArgs(true, parsed.CommandArgs)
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
	if parsed.Privilege.IsActive() {
		return runFallbackPrivilegedSSHSession(ctx, rt, runner, launch, parsed, stdout, stderr, &outBuf, &errBuf, jsonOut)
	}
	outcome, runErr := runner.RunSSH(ctx, engine.RunSSHRequest{
		Target:               launch.rc.Target,
		TargetSpec:           launch.rc.TargetSpec,
		CLIOptions:           launch.rc.CLIOptions,
		AllowDNSResolve:      true,
		AllowAdHocRules:      true,
		CommandArgs:          parsed.CommandArgs,
		Stdin:                rt.Stdin,
		Stdout:               stdout,
		Stderr:               stderr,
		RequestTTY:           parsed.RequestTTY,
		ExplicitForwardAgent: parsed.ExplicitForwardAgent,
	})
	return sshfmt.FinishExecOutcome(rt, outcome, runErr, outBuf.String(), errBuf.String(), jsonOut)
}

func runFallbackPrivilegedSSHSession(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
	stdout, stderr io.Writer,
	outBuf, errBuf *bytes.Buffer,
	jsonOut bool,
) int {
	priv := clikit.ToSessionPrivilegeFields(parsed.Privilege)
	if len(parsed.CommandArgs) > 0 {
		client, err := requireSSHClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitSSHError, jsonOut, err)
		}
		cmdPlan, cErr := execution.NewCommandPlan(execution.CommandPlanSpec{
			Kind:    execution.PlanKindCommand,
			Profile: execution.DefaultServerLaunchProfile(),
			Command: strings.Join(parsed.CommandArgs, " "),
			PTY:     parsed.RequestTTY == engine.RequestTTYYes || parsed.RequestTTY == engine.RequestTTYForce,
		})
		if cErr != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, cErr, i18n.KeyCLIExecPlanFailed))
		}
		escSpec := parsed.CLIOptions.EscapeChar().OrElse(option.DefaultEscapeCharSpec())
		outcome, runErr := client.ExecPrivileged(ctx, engine.PrivilegeExecRequest{
			RemoteCall:     launch.rc,
			Policy:         priv.Policy,
			Command:        algebraic.Some(cmdPlan),
			TargetUser:     priv.TargetUser,
			Timeout:        priv.Timeout,
			PasswordRef:    priv.PasswordRef,
			PromptMode:     priv.PromptMode,
			Stdin:          rt.Stdin,
			Stdout:         stdout,
			Stderr:         stderr,
			RequestTTY:     parsed.RequestTTY,
			EscapeChar:     algebraic.Some(escSpec),
			EscapeHelpText: sshfmt.RenderEscapeHelp(rt.Loc(), escSpec),
		})
		return sshfmt.FinishExecOutcome(rt, outcome, runErr, outBuf.String(), errBuf.String(), jsonOut)
	}
	interClient, ok := runner.(clikit.InteractiveSSHClient)
	if !ok {
		return rt.Fail(clikit.ExitSSHError, jsonOut, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "InteractiveSSHClient")))
	}
	escSpec := parsed.CLIOptions.EscapeChar().OrElse(option.DefaultEscapeCharSpec())
	outcome, runErr := interClient.InteractiveSSH(ctx, engine.InteractiveSSHRequest{
		Target:               launch.rc.Target,
		TargetSpec:           launch.rc.TargetSpec,
		CLIOptions:           launch.rc.CLIOptions,
		AllowDNSResolve:      true,
		AllowAdHocRules:      true,
		Stdin:                rt.Stdin,
		Stdout:               stdout,
		Stderr:               stderr,
		RequestTTY:           parsed.RequestTTY,
		EscapeChar:           algebraic.Some(escSpec),
		EscapeHelpText:       sshfmt.RenderEscapeHelp(rt.Loc(), escSpec),
		ExplicitForwardAgent: parsed.ExplicitForwardAgent,
		PrivilegePolicy:      priv.Policy,
		PrivilegeTargetUser:  priv.TargetUser,
		PasswordRef:          priv.PasswordRef,
		PromptMode:           priv.PromptMode,
		PrivilegeTimeout:     priv.Timeout,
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
	subsystem, cmdArgs := sshfmt.SplitSubsystemArgs(isSub, parsed.CommandArgs)
	runLocalCmdPostAuth := needsLocalCommand(launch) && !ranLocalCmd

	priv := clikit.ToSessionPrivilegeFields(parsed.Privilege)
	outcome, runErr := client.RunExplicitSSHSession(ctx, engine.ExplicitSSHSessionRequest{
		ExplicitCLI:                 true,
		Target:                      launch.rc.Target,
		TargetSpec:                  launch.rc.TargetSpec,
		CLIOptions:                  launch.rc.CLIOptions,
		AllowDNSResolve:             true,
		AllowAdHocRules:             true,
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
		PrivilegePolicy:             priv.Policy,
		PrivilegeTargetUser:         priv.TargetUser,
		PasswordRef:                 priv.PasswordRef,
		PromptMode:                  priv.PromptMode,
		PrivilegeTimeout:            priv.Timeout,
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
