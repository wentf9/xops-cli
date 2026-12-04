package cmdssh

import (
	"bytes"
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RunExec 执行 `xops exec`：自动依据目标选择路由至单机 Exec/ExecPrivileged 或多机并发 BatchExec，
// 并完整支持 `--shell <file|-> -- <args...>`、`--symlink-policy`、无位置命令非 TTY stdin 自动脚本模式及批量提权（ADR-020 / ADR-022）。
func RunExec(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := parseExecArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.Exec(), args), err)
	}
	rt = rt.WithCommon(parsed.Common)
	if parsed.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, ExecHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(parsed.Common)
	if jsonOut && sshfmt.IsRequestTTYEnabled(parsed.RequestTTY) {
		return rt.Fail(clikit.ExitUsage, true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "exec")))
	}
	cmdPlan, execOverride, failCode, err := buildExecCommandPlan(ctx, rt, parsed)
	if err != nil {
		return rt.Fail(failCode, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.Common)
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.Diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, runner clikit.SessionRunner) int {
		if parsed.IsBatch() {
			return runBatchExec(ctx, scopedRT, runner, parsed, cmdPlan, execOverride, jsonOut)
		}
		return runSingleExec(ctx, scopedRT, runner, parsed, cmdPlan, execOverride, jsonOut)
	})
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
	// ADR-022 R-B8：PlanKindScript 独占远端标准输入传输脚本文本，显式置 Stdin=nil 不转发宿主 os.Stdin；
	// 其余单次命令（含 -t/-tt 及提权命令）均原样透传 rt.Stdin，
	// 由核心会话层按需经 TerminalPort.WrapCancelableStdin 管控可取消终端输入。
	stdin := rt.Stdin
	if cmdPlan.Kind() == execution.PlanKindScript {
		stdin = nil
	}
	if parsed.Privilege.IsActive() {
		return runPrivilegedExec(ctx, rt, client, parsed, cmdPlan, execOverride, stdin, stdout, stderr, &outBuf, &errBuf, jsonOut)
	}
	outcome, runErr := client.Exec(ctx, engine.ExecRequest{
		TargetSpec:        parsed.Targets[0],
		CLIOptions:        parsed.CLIOpts,
		AllowDNSResolve:   true,
		AllowAdHocRules:   true,
		CommandPlan:       algebraic.Some(cmdPlan),
		ExecutionOverride: execOverride,
		Stdin:             stdin,
		Stdout:            stdout,
		Stderr:            stderr,
		RequestTTY:        parsed.RequestTTY,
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
	stdin io.Reader,
	stdout, stderr io.Writer,
	outBuf, errBuf *bytes.Buffer,
	jsonOut bool,
) int {
	priv := clikit.ToSessionPrivilegeFields(parsed.Privilege)
	timeoutOpt := priv.Timeout
	if timeoutOpt.IsNone() {
		timeoutOpt = parsed.Timeout
	}
	req := engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec:      parsed.Targets[0],
				CLIOptions:      parsed.CLIOpts,
				AllowDNSResolve: true,
				AllowAdHocRules: true,
			},
		},
		ExecutionOverride: execOverride,
		PasswordRef:       priv.PasswordRef,
		PromptMode:        priv.PromptMode,
		Stdin:             stdin,
		Stdout:            stdout,
		Stderr:            stderr,
		RequestTTY:        parsed.RequestTTY,
	}
	// 仅在命令行显式传入 -o EscapeChar 时覆盖 req.EscapeChar，以保留引擎层对节点/Profile/全局策略 EscapeChar 的继承；
	// 同时始终基于命令行或默认转义符在展示边界预渲染本地化 EscapeHelpText（若策略继承非默认转义符，引擎层会自动清空防失配）。
	escSpec := parsed.CLIOpts.EscapeChar().OrElse(option.DefaultEscapeCharSpec())
	if esc, ok := parsed.CLIOpts.EscapeChar().Get(); ok {
		req.EscapeChar = algebraic.Some(esc)
	}
	req.EscapeHelpText = sshfmt.RenderEscapeHelp(rt.Loc(), escSpec)
	if parsed.Privilege.IsPlainShortcut() {
		privReq, pErr := engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{
			Method:     parsed.Privilege.Shortcut,
			TargetUser: priv.TargetUser,
			Command:    cmdPlan,
			Timeout:    timeoutOpt,
		})
		if pErr != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLIExecPlanFailed))
		}
		req.Privilege = privReq
	} else {
		req.Policy = priv.Policy
		req.Command = algebraic.Some(cmdPlan)
		req.TargetUser = priv.TargetUser
		req.Timeout = timeoutOpt
	}
	outcome, runErr := client.ExecPrivileged(ctx, req)
	return sshfmt.FinishExecOutcome(rt, outcome, runErr, outBuf.String(), errBuf.String(), jsonOut)
}
