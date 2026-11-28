package cmdssh

import (
	"bytes"
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RunExec 执行 `xops exec`：自动依据目标选择路由至单机 Exec/ExecPrivileged 或多机并发 BatchExec。
func RunExec(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := parseExecArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("exec", args)), err)
	}
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, ExecHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.common.JSON)
	cmdPlan, execOverride, err := buildExecCommandPlan(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(parsed.common.ConfigFile, parsed.common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitSSHError, jsonOut, func(runner clikit.SessionRunner) int {
		if parsed.isBatch() {
			return runBatchExec(ctx, rt, runner, parsed, cmdPlan, execOverride, jsonOut)
		}
		return runSingleExec(ctx, rt, runner, parsed, cmdPlan, execOverride, jsonOut)
	})
}

func buildExecCommandPlan(parsed execArgs) (cp execution.CommandPlan, execOverride algebraic.Option[execution.LaunchProfile], err error) {
	execOverride, pErr := clikit.BuildOptionalLaunchProfile(parsed.dialect, parsed.interpreter, parsed.loginMode)
	if pErr != nil {
		return cp, execOverride, pErr
	}
	prof := execOverride.OrElse(execution.DefaultServerLaunchProfile())
	spec := execution.CommandPlanSpec{
		Kind:           execution.PlanKindCommand,
		Profile:        prof,
		WorkDir:        parsed.workDir,
		Env:            parsed.envVars,
		Timeout:        parsed.timeout,
		MaxOutputBytes: parsed.maxOutputBytes,
		PTY:            parsed.requestTTY == engine.RequestTTYYes || parsed.requestTTY == engine.RequestTTYForce,
	}
	if len(parsed.commandArgs) == 1 {
		spec.Command = parsed.commandArgs[0]
	} else {
		spec.Command = strings.Join(parsed.commandArgs, " ")
	}
	built, cErr := execution.NewCommandPlan(spec)
	if cErr != nil {
		return cp, algebraic.None[execution.LaunchProfile](), i18n.WrapS(clikit.ErrUsage, cErr, i18n.KeyCLIExecPlanFailed)
	}
	return built, execOverride, nil
}

func runSingleExec(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	parsed execArgs,
	cmdPlan execution.CommandPlan,
	execOverride algebraic.Option[execution.LaunchProfile],
	jsonOut bool,
) int {
	client, err := requireSSHClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	var outBuf, errBuf bytes.Buffer
	stdout, stderr := rt.Stdout, rt.Stderr
	if jsonOut {
		stdout, stderr = &outBuf, &errBuf
	}
	if parsed.privMethod.IsValid() || parsed.hasActivePrivilegePolicy() {
		return runPrivilegedExec(ctx, rt, client, parsed, cmdPlan, execOverride, stdout, stderr, &outBuf, &errBuf, jsonOut)
	}
	outcome, runErr := client.Exec(ctx, engine.ExecRequest{
		TargetSpec:        parsed.targets[0],
		CLIOptions:        parsed.cliOpts,
		CommandPlan:       algebraic.Some(cmdPlan),
		ExecutionOverride: execOverride,
		Stdin:             rt.Stdin,
		Stdout:            stdout,
		Stderr:            stderr,
		RequestTTY:        parsed.requestTTY,
	})
	return finishExecOutcome(rt, outcome, runErr, outBuf.String(), errBuf.String(), jsonOut)
}

func runPrivilegedExec(
	ctx context.Context,
	rt *clikit.Runtime,
	client clikit.SSHClient,
	parsed execArgs,
	cmdPlan execution.CommandPlan,
	execOverride algebraic.Option[execution.LaunchProfile],
	stdout, stderr io.Writer,
	outBuf, errBuf *bytes.Buffer,
	jsonOut bool,
) int {
	var targetUserOpt algebraic.Option[option.Username]
	if strings.TrimSpace(parsed.privUser) != "" {
		u, uErr := option.ParseUsername(parsed.privUser)
		if uErr != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, uErr, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--privilege-user"), i18n.BoundStr("value", parsed.privUser)))
		}
		targetUserOpt = algebraic.Some(u)
	}
	req := engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{TargetSpec: parsed.targets[0], CLIOptions: parsed.cliOpts},
		},
		ExecutionOverride: execOverride,
		PasswordRef:       parsed.privPasswordRef,
		PromptPassword:    parsed.promptPassword,
		Stdin:             rt.Stdin,
		Stdout:            stdout,
		Stderr:            stderr,
		RequestTTY:        parsed.requestTTY,
	}
	if parsed.privPolicy.IsSome() {
		req.Policy = parsed.privPolicy
		req.Command = algebraic.Some(cmdPlan)
		req.TargetUser = targetUserOpt
		req.Timeout = parsed.timeout
	} else {
		privReq, pErr := engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{
			Method:     parsed.privMethod,
			TargetUser: targetUserOpt,
			Command:    cmdPlan,
		})
		if pErr != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLIExecPlanFailed))
		}
		req.Privilege = privReq
	}
	outcome, runErr := client.ExecPrivileged(ctx, req)
	return finishExecOutcome(rt, outcome, runErr, outBuf.String(), errBuf.String(), jsonOut)
}

func finishExecOutcome(rt *clikit.Runtime, outcome execution.ExecutionOutcome, runErr error, stdoutText, stderrText string, jsonOut bool) int {
	loc := rt.Loc()
	if jsonOut {
		view, code, _ := clikit.BuildExecOutcomeViewLocalized(loc, outcome, runErr, stdoutText, stderrText)
		if mErr := clikit.WriteJSON(rt.Stdout, view); mErr != nil {
			rt.WriteErr(loc.T(i18n.KeyCLIMarshalJSONFailed, i18n.BoundStr("err", loc.RenderError(mErr))))
			return clikit.ExitGeneral
		}
		return code
	}
	code, diag, _ := clikit.MapOutcomeToExitLocalized(loc, outcome, runErr)
	if diag != "" {
		rt.WriteErr(diag)
	}
	return code
}
