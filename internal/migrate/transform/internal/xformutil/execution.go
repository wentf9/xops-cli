package xformutil

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
)

// LaunchProfileWarning 描述旧版 execution 配置降级或忽略字段的纯数据告警信息。
type LaunchProfileWarning struct {
	Field   string
	First   string
	Second  string
	Value   string
	IsBlock bool
}

// BuildLaunchProfile 将旧版 LegacyExecutionConfig 规范化为合法不可变 execution.LaunchProfile，
// 同步返回非阻断告警（如 server/sh/csh 不支持 login=true 被忽略）或阻断字段诊断。
func BuildLaunchProfile(legacy *legacyschema.LegacyExecutionConfig) (algebraic.Option[execution.LaunchProfile], []LaunchProfileWarning) {
	if legacy == nil {
		return algebraic.None[execution.LaunchProfile](), nil
	}
	var warns []LaunchProfileWarning

	interpRaw := strings.ToLower(strings.TrimSpace(legacy.Interpreter))
	if interpRaw == "" {
		interpRaw = "server"
	}
	interp, err := execution.ParseInterpreter(interpRaw)
	if err != nil {
		warns = append(warns, LaunchProfileWarning{Field: "interpreter", Value: legacy.Interpreter, IsBlock: true})
		return algebraic.None[execution.LaunchProfile](), warns
	}

	dialectOpt, dWarn := resolveLaunchDialect(interp, legacy.LaunchDialect)
	if dWarn != nil {
		warns = append(warns, *dWarn)
		return algebraic.None[execution.LaunchProfile](), warns
	}

	loginMode, lWarn := resolveLaunchLoginMode(interp, legacy.Login)
	if lWarn != nil {
		warns = append(warns, *lWarn)
	}

	lp, lpErr := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     dialectOpt,
		Interpreter: interp,
		Login:       loginMode,
	})
	if lpErr != nil {
		warns = append(warns, LaunchProfileWarning{Field: "execution", IsBlock: true})
		return algebraic.None[execution.LaunchProfile](), warns
	}
	return algebraic.Some(lp), warns
}

func resolveLaunchDialect(interp execution.Interpreter, rawDialect string) (algebraic.Option[execution.LaunchDialect], *LaunchProfileWarning) {
	dRaw := strings.ToLower(strings.TrimSpace(rawDialect))
	if dRaw != "" && dRaw != "unknown" {
		d, err := execution.ParseLaunchDialect(dRaw)
		if err != nil {
			return algebraic.None[execution.LaunchDialect](), &LaunchProfileWarning{
				Field: "launch_dialect", Value: rawDialect, IsBlock: true,
			}
		}
		return algebraic.Some(d), nil
	}
	switch interp {
	case execution.InterpreterServer:
		return algebraic.None[execution.LaunchDialect](), nil
	case execution.InterpreterSH, execution.InterpreterBash, execution.InterpreterZsh:
		return algebraic.Some(execution.DialectPOSIX), nil
	case execution.InterpreterFish:
		return algebraic.Some(execution.DialectFish), nil
	case execution.InterpreterCsh, execution.InterpreterTcsh:
		return algebraic.Some(execution.DialectCsh), nil
	case execution.InterpreterPowerShell, execution.InterpreterPwsh:
		return algebraic.Some(execution.DialectPowerShell), nil
	case execution.InterpreterCmd:
		return algebraic.Some(execution.DialectCmd), nil
	default:
		return algebraic.None[execution.LaunchDialect](), nil
	}
}

func resolveLaunchLoginMode(interp execution.Interpreter, loginPtr *bool) (execution.LoginMode, *LaunchProfileWarning) {
	if loginPtr == nil {
		return execution.LoginModeInherit, nil
	}
	if interp == execution.InterpreterServer {
		return execution.LoginModeInherit, &LaunchProfileWarning{
			Field: "login", First: "server", Second: "login",
		}
	}
	if !*loginPtr {
		return execution.LoginModeDisabled, nil
	}
	if interp == execution.InterpreterBash || interp == execution.InterpreterZsh || interp == execution.InterpreterFish {
		return execution.LoginModeLogin, nil
	}
	return execution.LoginModeInherit, &LaunchProfileWarning{
		Field: "login", First: interp.String(), Second: "login",
	}
}
