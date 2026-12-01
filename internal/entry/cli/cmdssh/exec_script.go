package cmdssh

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const defaultMaxScriptBytes int64 = 1 << 20

// buildExecCommandPlan 严格按 ADR-020 §2.2.4 五态输入消歧矩阵构造 CommandPlan：
//  1. `--shell <path>`（位置命令必须为空）：经 OperatorReadFS 有界读取（<= 1 MiB）按 PlanKindScript 执行；
//  2. `--shell -`（位置命令必须为空）：从 stdin 有界读取按 PlanKindScript 执行；
//  3. 无 `--shell` 且位置命令非空：100% 保持既有 PlanKindCommand 与 stdin 透传行为；
//  4. 无 `--shell`、位置命令为空且 stdin 非 TTY（管道）：自动读取 stdin 进入 PlanKindScript 模式；
//  5. 无 `--shell`、位置命令为空且 stdin 为 TTY：返回 ErrUsage。
func buildExecCommandPlan(
	ctx context.Context,
	rt *clikit.Runtime,
	parsed execArgs,
) (cp execution.CommandPlan, execOverride algebraic.Option[execution.LaunchProfile], failCode int, err error) {
	execOverride, pErr := clikit.BuildOptionalLaunchProfile(parsed.Dialect, parsed.Interpreter, parsed.LoginMode)
	if pErr != nil {
		return cp, execOverride, clikit.ExitUsage, pErr
	}
	if parsed.HasShell {
		return buildExecScriptPlan(ctx, rt, parsed, parsed.ShellPath, execOverride)
	}
	if len(parsed.CommandArgs) > 0 {
		built, bErr := buildPositionalCommandPlan(parsed, execOverride)
		if bErr != nil {
			return cp, algebraic.None[execution.LaunchProfile](), clikit.ExitUsage, bErr
		}
		return built, execOverride, clikit.ExitOK, nil
	}
	if rt.IsStdinTTY() {
		return cp, algebraic.None[execution.LaunchProfile](), clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecMissingCommand)
	}
	if parsed.RequestTTY == engine.RequestTTYYes || parsed.RequestTTY == engine.RequestTTYForce {
		return cp, algebraic.None[execution.LaunchProfile](), clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecScriptNoPTY)
	}
	return buildExecScriptPlan(ctx, rt, parsed, "-", execOverride)
}

func buildPositionalCommandPlan(
	parsed execArgs,
	execOverride algebraic.Option[execution.LaunchProfile],
) (cp execution.CommandPlan, err error) {
	prof := execOverride.OrElse(execution.DefaultServerLaunchProfile())
	cmdText := parsed.CommandArgs[0]
	if len(parsed.CommandArgs) > 1 {
		cmdText = strings.Join(parsed.CommandArgs, " ")
	}
	built, cErr := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:           execution.PlanKindCommand,
		Profile:        prof,
		Command:        cmdText,
		WorkDir:        parsed.WorkDir,
		Env:            parsed.EnvVars,
		Timeout:        parsed.Timeout,
		MaxOutputBytes: parsed.MaxOutputBytes,
		PTY:            parsed.RequestTTY == engine.RequestTTYYes || parsed.RequestTTY == engine.RequestTTYForce,
	})
	if cErr != nil {
		return cp, i18n.WrapS(clikit.ErrUsage, cErr, i18n.KeyCLIExecPlanFailed)
	}
	return built, nil
}

func buildExecScriptPlan(
	ctx context.Context,
	rt *clikit.Runtime,
	parsed execArgs,
	sourcePath string,
	execOverride algebraic.Option[execution.LaunchProfile],
) (cp execution.CommandPlan, outOverride algebraic.Option[execution.LaunchProfile], failCode int, err error) {
	data, _, readErr := rt.ReadLocalInput(ctx, sourcePath, pathalg.SymlinkReject, defaultMaxScriptBytes)
	if readErr != nil {
		code := clikit.ExitGeneral
		if errors.Is(readErr, clikit.ErrUsage) {
			code = clikit.ExitUsage
		}
		return cp, outOverride, code, readErr
	}
	scriptText := string(data)
	if strings.TrimSpace(scriptText) == "" {
		return cp, outOverride, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecScriptEmpty)
	}
	prof, outOverride, pErr := resolveScriptLaunchProfile(scriptText, execOverride)
	if pErr != nil {
		return cp, outOverride, clikit.ExitUsage, pErr
	}
	built, cErr := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:           execution.PlanKindScript,
		Profile:        prof,
		Command:        scriptText,
		WorkDir:        parsed.WorkDir,
		Env:            parsed.EnvVars,
		Timeout:        parsed.Timeout,
		MaxOutputBytes: parsed.MaxOutputBytes,
		PTY:            false,
	})
	if cErr != nil {
		return cp, algebraic.None[execution.LaunchProfile](), clikit.ExitUsage, i18n.WrapS(clikit.ErrUsage, cErr, i18n.KeyCLIExecPlanFailed)
	}
	return built, outOverride, clikit.ExitOK, nil
}

func resolveScriptLaunchProfile(
	scriptText string,
	execOverride algebraic.Option[execution.LaunchProfile],
) (prof execution.LaunchProfile, outOverride algebraic.Option[execution.LaunchProfile], err error) {
	if ov, ok := execOverride.Get(); ok {
		return ov, execOverride, nil
	}
	shebangProf, ok, sErr := parseShebangLaunchProfile(scriptText)
	if sErr != nil {
		return prof, algebraic.None[execution.LaunchProfile](), i18n.WrapS(clikit.ErrUsage, sErr, i18n.KeyCLIInvalidLaunchProfile)
	}
	if ok {
		return shebangProf, algebraic.Some(shebangProf), nil
	}
	defProf, dErr := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectPOSIX),
		Interpreter: execution.InterpreterSH,
		Login:       execution.LoginModeDisabled,
	})
	if dErr != nil {
		return prof, algebraic.None[execution.LaunchProfile](), i18n.WrapS(clikit.ErrUsage, dErr, i18n.KeyCLIInvalidLaunchProfile)
	}
	return defProf, algebraic.None[execution.LaunchProfile](), nil
}

// parseShebangLaunchProfile 从脚本首行可选 `#!` 声明推导已知 Shell 解释器对应的 LaunchProfile。
func parseShebangLaunchProfile(scriptText string) (prof execution.LaunchProfile, matched bool, err error) {
	firstLine, _, _ := strings.Cut(scriptText, "\n")
	firstLine = strings.TrimSuffix(firstLine, "\r")
	if !strings.HasPrefix(firstLine, "#!") {
		return prof, false, nil
	}
	fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(firstLine, "#!")))
	if len(fields) == 0 {
		return prof, false, nil
	}
	token := path.Base(fields[0])
	if token == "env" {
		token = extractEnvShebangTarget(fields[1:])
	}
	return mapShebangTokenToProfile(strings.ToLower(token))
}

func extractEnvShebangTarget(args []string) string {
	for _, tok := range args {
		if tok == "" || strings.HasPrefix(tok, "-") || strings.Contains(tok, "=") {
			continue
		}
		return path.Base(tok)
	}
	return ""
}

func mapShebangTokenToProfile(token string) (prof execution.LaunchProfile, matched bool, err error) {
	var dialect execution.LaunchDialect
	var interp execution.Interpreter
	switch token {
	case "sh":
		dialect, interp = execution.DialectPOSIX, execution.InterpreterSH
	case "bash":
		dialect, interp = execution.DialectPOSIX, execution.InterpreterBash
	case "zsh":
		dialect, interp = execution.DialectPOSIX, execution.InterpreterZsh
	case "fish":
		dialect, interp = execution.DialectFish, execution.InterpreterFish
	case "csh":
		dialect, interp = execution.DialectCsh, execution.InterpreterCsh
	case "tcsh":
		dialect, interp = execution.DialectCsh, execution.InterpreterTcsh
	case "pwsh":
		dialect, interp = execution.DialectPowerShell, execution.InterpreterPwsh
	case "powershell":
		dialect, interp = execution.DialectPowerShell, execution.InterpreterPowerShell
	default:
		return prof, false, nil
	}
	built, bErr := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(dialect),
		Interpreter: interp,
		Login:       execution.LoginModeDisabled,
	})
	if bErr != nil {
		return prof, false, bErr
	}
	return built, true, nil
}
