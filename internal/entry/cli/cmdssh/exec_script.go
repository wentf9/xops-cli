package cmdssh

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const defaultMaxScriptBytes int64 = 1 << 20

// buildExecCommandPlan 严格按 ADR-020 §2.2.4 与 ADR-022 §5.2/§5.3 五态输入消歧矩阵构造 CommandPlan：
//  1. `--shell <path> [-- <args...>]`：按 parsed.SymlinkPolicy（默认 SymlinkReject）经 OperatorReadFS 有界读取（<= 1 MiB）按 PlanKindScript 执行；
//  2. `--shell - [-- <args...>]`：从 stdin 有界读取按 PlanKindScript 执行；
//  3. 无 `--shell` 且位置命令非空：100% 保持既有 PlanKindCommand 与 stdin 透传行为；
//  4. 无 `--shell`、无显式 `--`、位置命令为空且 stdin 非 TTY（管道）：自动读取 stdin 进入零参 PlanKindScript 模式；
//  5. 无 `--shell`、位置命令为空且 stdin 为 TTY：返回 ErrUsage。
func buildExecCommandPlan(
	ctx context.Context,
	rt *clikit.Runtime,
	parsed execArgs,
) (cp execution.CommandPlan, execOverride algebraic.Option[execution.LaunchProfile], failCode int, err error) {
	if parsed.HasShell {
		return buildExecScriptPlan(ctx, rt, parsed, parsed.ShellPath)
	}
	if len(parsed.CommandArgs) > 0 {
		execOverride, pErr := clikit.BuildOptionalLaunchProfile(parsed.Dialect, parsed.Interpreter, parsed.LoginMode)
		if pErr != nil {
			return cp, execOverride, clikit.ExitUsage, pErr
		}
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
	return buildExecScriptPlan(ctx, rt, parsed, "-")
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
) (cp execution.CommandPlan, outOverride algebraic.Option[execution.LaunchProfile], failCode int, err error) {
	data, _, readErr := rt.ReadLocalInput(ctx, sourcePath, parsed.SymlinkPolicy, defaultMaxScriptBytes)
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
	prof, outOverride, pErr := resolveScriptLaunchProfile(scriptText, parsed)
	if pErr != nil {
		return cp, algebraic.None[execution.LaunchProfile](), clikit.ExitUsage, pErr
	}
	built, cErr := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:           execution.PlanKindScript,
		Profile:        prof,
		Command:        scriptText,
		Argv:           parsed.ScriptArgs,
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

// resolveScriptLaunchProfile 按 ADR-022 R-M6 组装脚本执行启动配置与外层方言锁定开关：
//   - Interpreter：CLI --interpreter > 脚本首行 #! shebang >（仅传 --dialect 时对应默认解释器，否则 sh）；
//   - Dialect：CLI --dialect > 解释器默认方言；
//   - Login：CLI --login > disabled；
//   - outOverride：仅当 CLI 显式传入 --dialect 时返回 Some(prof) 锁定外层方言；未传 --dialect 时返回 None，
//     由核心层 sessplan/autoplan 自动继承 Node > Global 外层方言并保留脚本解释器与 Argv。
func resolveScriptLaunchProfile(
	scriptText string,
	parsed execArgs,
) (prof execution.LaunchProfile, outOverride algebraic.Option[execution.LaunchProfile], err error) {
	interp := resolveScriptInterpreter(scriptText, parsed)
	dialect := resolveScriptDialect(parsed.Dialect, interp)
	login := parsed.LoginMode
	if !login.IsValid() {
		login = execution.LoginModeDisabled
	}
	built, pErr := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     dialect,
		Interpreter: interp,
		Login:       login,
	})
	if pErr != nil {
		return prof, algebraic.None[execution.LaunchProfile](), i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLIInvalidLaunchProfile)
	}
	if parsed.Dialect.IsSome() {
		return built, algebraic.Some(built), nil
	}
	return built, algebraic.None[execution.LaunchProfile](), nil
}

func resolveScriptInterpreter(scriptText string, parsed execArgs) execution.Interpreter {
	if parsed.Interpreter.IsValid() {
		return parsed.Interpreter
	}
	if shebangInterp, ok := parseShebangInterpreter(scriptText); ok {
		return shebangInterp
	}
	if d, ok := parsed.Dialect.Get(); ok {
		return defaultScriptInterpreterForDialect(d)
	}
	return execution.InterpreterSH
}

func resolveScriptDialect(
	dialectOpt algebraic.Option[execution.LaunchDialect],
	interp execution.Interpreter,
) algebraic.Option[execution.LaunchDialect] {
	if dialectOpt.IsSome() {
		return dialectOpt
	}
	if d, ok := defaultDialectForInterpreter(interp); ok {
		return algebraic.Some(d)
	}
	return algebraic.None[execution.LaunchDialect]()
}

func defaultScriptInterpreterForDialect(d execution.LaunchDialect) execution.Interpreter {
	switch d {
	case execution.DialectPOSIX:
		return execution.InterpreterSH
	case execution.DialectFish:
		return execution.InterpreterFish
	case execution.DialectCsh:
		return execution.InterpreterCsh
	case execution.DialectPowerShell:
		return execution.InterpreterPowerShell
	case execution.DialectCmd:
		return execution.InterpreterCmd
	default:
		return execution.InterpreterServer
	}
}

func defaultDialectForInterpreter(interp execution.Interpreter) (execution.LaunchDialect, bool) {
	switch interp {
	case execution.InterpreterSH, execution.InterpreterBash, execution.InterpreterZsh:
		return execution.DialectPOSIX, true
	case execution.InterpreterFish:
		return execution.DialectFish, true
	case execution.InterpreterCsh, execution.InterpreterTcsh:
		return execution.DialectCsh, true
	case execution.InterpreterPowerShell, execution.InterpreterPwsh:
		return execution.DialectPowerShell, true
	case execution.InterpreterCmd:
		return execution.DialectCmd, true
	default:
		return execution.DialectUnknown, false
	}
}

// parseShebangInterpreter 从脚本首行可选 `#!` 声明推导已知 Shell 解释器。
func parseShebangInterpreter(scriptText string) (execution.Interpreter, bool) {
	firstLine, _, _ := strings.Cut(scriptText, "\n")
	firstLine = strings.TrimSuffix(firstLine, "\r")
	if !strings.HasPrefix(firstLine, "#!") {
		return execution.InterpreterInvalid, false
	}
	fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(firstLine, "#!")))
	if len(fields) == 0 {
		return execution.InterpreterInvalid, false
	}
	token := path.Base(fields[0])
	if token == "env" {
		token = extractEnvShebangTarget(fields[1:])
	}
	return mapShebangTokenToInterpreter(strings.ToLower(token))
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

func mapShebangTokenToInterpreter(token string) (execution.Interpreter, bool) {
	switch token {
	case "sh":
		return execution.InterpreterSH, true
	case "bash":
		return execution.InterpreterBash, true
	case "zsh":
		return execution.InterpreterZsh, true
	case "fish":
		return execution.InterpreterFish, true
	case "csh":
		return execution.InterpreterCsh, true
	case "tcsh":
		return execution.InterpreterTcsh, true
	case "pwsh":
		return execution.InterpreterPwsh, true
	case "powershell":
		return execution.InterpreterPowerShell, true
	default:
		return execution.InterpreterInvalid, false
	}
}
