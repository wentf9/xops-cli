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
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RunExec 执行 `xops exec`：自动依据目标选择路由至单机 Exec/ExecPrivileged 或多机并发 BatchExec。
func RunExec(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := parseExecArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("exec", args)), err)
	}
	if parsed.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, ExecHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.Common.JSON)
	cmdPlan, execOverride, err := buildExecCommandPlan(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(parsed.Common.ConfigFile, parsed.Common.Policy)
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.Diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, runner clikit.SessionRunner) int {
		if parsed.IsBatch() {
			return runBatchExec(ctx, scopedRT, runner, parsed, cmdPlan, execOverride, jsonOut)
		}
		return runSingleExec(ctx, scopedRT, runner, parsed, cmdPlan, execOverride, jsonOut)
	})
}

func buildExecCommandPlan(parsed execArgs) (cp execution.CommandPlan, execOverride algebraic.Option[execution.LaunchProfile], err error) {
	execOverride, pErr := clikit.BuildOptionalLaunchProfile(parsed.Dialect, parsed.Interpreter, parsed.LoginMode)
	if pErr != nil {
		return cp, execOverride, pErr
	}
	prof := execOverride.OrElse(execution.DefaultServerLaunchProfile())
	spec := execution.CommandPlanSpec{
		Kind:           execution.PlanKindCommand,
		Profile:        prof,
		WorkDir:        parsed.WorkDir,
		Env:            parsed.EnvVars,
		Timeout:        parsed.Timeout,
		MaxOutputBytes: parsed.MaxOutputBytes,
		PTY:            parsed.RequestTTY == engine.RequestTTYYes || parsed.RequestTTY == engine.RequestTTYForce,
	}
	if len(parsed.CommandArgs) == 1 {
		spec.Command = parsed.CommandArgs[0]
	} else {
		spec.Command = strings.Join(parsed.CommandArgs, " ")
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
	if parsed.PrivMethod.IsValid() || parsed.HasActivePrivilegePolicy() {
		return runPrivilegedExec(ctx, rt, client, parsed, cmdPlan, execOverride, stdout, stderr, &outBuf, &errBuf, jsonOut)
	}
	outcome, runErr := client.Exec(ctx, engine.ExecRequest{
		TargetSpec:          parsed.Targets[0],
		CLIOptions:          parsed.CLIOpts,
		AllowDNSResolve:     true,
		AllowFullAdHocTier4: true,
		CommandPlan:         algebraic.Some(cmdPlan),
		ExecutionOverride:   execOverride,
		Stdin:               rt.Stdin,
		Stdout:              stdout,
		Stderr:              stderr,
		RequestTTY:          parsed.RequestTTY,
	})
	return sshfmt.FinishExecOutcome(rt, outcome, runErr, outBuf.String(), errBuf.String(), jsonOut)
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
	if strings.TrimSpace(parsed.PrivUser) != "" {
		u, uErr := option.ParseUsername(parsed.PrivUser)
		if uErr != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, uErr, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--privilege-user"), i18n.BoundStr("value", parsed.PrivUser)))
		}
		targetUserOpt = algebraic.Some(u)
	}
	req := engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec:          parsed.Targets[0],
				CLIOptions:          parsed.CLIOpts,
				AllowDNSResolve:     true,
				AllowFullAdHocTier4: true,
			},
		},
		ExecutionOverride: execOverride,
		PasswordRef:       parsed.PrivPasswordRef,
		PromptPassword:    parsed.PromptPassword,
		Stdin:             rt.Stdin,
		Stdout:            stdout,
		Stderr:            stderr,
		RequestTTY:        parsed.RequestTTY,
	}
	if parsed.PrivPolicy.IsSome() {
		req.Policy = parsed.PrivPolicy
		req.Command = algebraic.Some(cmdPlan)
		req.TargetUser = targetUserOpt
		req.Timeout = parsed.Timeout
	} else {
		privReq, pErr := engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{
			Method:     parsed.PrivMethod,
			TargetUser: targetUserOpt,
			Command:    cmdPlan,
		})
		if pErr != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLIExecPlanFailed))
		}
		req.Privilege = privReq
	}
	outcome, runErr := client.ExecPrivileged(ctx, req)
	return sshfmt.FinishExecOutcome(rt, outcome, runErr, outBuf.String(), errBuf.String(), jsonOut)
}
