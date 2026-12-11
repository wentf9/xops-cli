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

type builtExecCommand struct {
	plan         execution.CommandPlan
	intent       algebraic.Option[execution.CommandIntent]
	execOverride algebraic.Option[execution.LaunchProfile]
	kind         execution.PlanKind
}

func buildExecCommandPlan(
	ctx context.Context,
	rt *clikit.Runtime,
	parsed execArgs,
) (res builtExecCommand, failCode int, err error) {
	if parsed.HasShell {
		cp, ov, code, sErr := buildExecScriptPlan(ctx, rt, parsed, parsed.ShellPath)
		return builtExecCommand{plan: cp, execOverride: ov, kind: cp.Kind()}, code, sErr
	}
	if len(parsed.CommandArgs) > 0 {
		return buildPositionalExecCommand(parsed)
	}
	if rt.IsStdinTTY() {
		return res, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecMissingCommand)
	}
	if parsed.RequestTTY == engine.RequestTTYYes || parsed.RequestTTY == engine.RequestTTYForce {
		return res, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecScriptNoPTY)
	}
	cp, ov, code, sErr := buildExecScriptPlan(ctx, rt, parsed, "-")
	return builtExecCommand{plan: cp, execOverride: ov, kind: cp.Kind()}, code, sErr
}

func buildPositionalExecCommand(parsed execArgs) (res builtExecCommand, failCode int, err error) {
	execOverride, pErr := clikit.BuildOptionalLaunchProfile(parsed.Dialect, parsed.Interpreter, parsed.LoginMode)
	if pErr != nil {
		return res, clikit.ExitUsage, pErr
	}
	if execOverride.IsNone() && (parsed.WorkDir.IsSome() || len(parsed.EnvVars) > 0) {
		intent, iErr := buildPositionalCommandIntent(parsed)
		if iErr != nil {
			return res, clikit.ExitUsage, iErr
		}
		return builtExecCommand{intent: algebraic.Some(intent), kind: intent.Kind()}, clikit.ExitOK, nil
	}
	built, bErr := buildPositionalCommandPlan(parsed, execOverride)
	if bErr != nil {
		return res, clikit.ExitUsage, bErr
	}
	return builtExecCommand{plan: built, execOverride: execOverride, kind: built.Kind()}, clikit.ExitOK, nil
}

func buildPositionalCommandIntent(parsed execArgs) (zero execution.CommandIntent, err error) {
	cmdText := parsed.CommandArgs[0]
	if len(parsed.CommandArgs) > 1 {
		cmdText = strings.Join(parsed.CommandArgs, " ")
	}
	intent, iErr := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind:           execution.PlanKindCommand,
		Command:        cmdText,
		WorkDir:        parsed.WorkDir,
		Env:            parsed.EnvVars,
		Timeout:        parsed.Timeout,
		MaxOutputBytes: parsed.MaxOutputBytes,
		PTY:            parsed.RequestTTY == engine.RequestTTYYes || parsed.RequestTTY == engine.RequestTTYForce,
	})
	if iErr != nil {
		return zero, i18n.WrapS(clikit.ErrUsage, iErr, i18n.KeyCLIExecPlanFailed)
	}
	return intent, nil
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
