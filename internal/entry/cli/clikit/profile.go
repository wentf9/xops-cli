package clikit

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit/internal/optkit"
)

// BuildLaunchProfile 依据 core/domain/execution 的组合约束矩阵补全合法的 execution.LaunchProfile。
func BuildLaunchProfile(
	dialectOpt algebraic.Option[execution.LaunchDialect],
	interp execution.Interpreter,
	login execution.LoginMode,
) (execution.LaunchProfile, error) {
	return optkit.BuildLaunchProfile(dialectOpt, interp, login)
}

// BuildOptionalLaunchProfile 当三者均未指定时返回 None，否则按 BuildLaunchProfile 矩阵推导并校验。
func BuildOptionalLaunchProfile(
	dialectOpt algebraic.Option[execution.LaunchDialect],
	interp execution.Interpreter,
	login execution.LoginMode,
) (algebraic.Option[execution.LaunchProfile], error) {
	return optkit.BuildOptionalLaunchProfile(dialectOpt, interp, login)
}

// BuildOptionalPrivilegePolicy 依据提权参数构造不可变持久化提权策略。
func BuildOptionalPrivilegePolicy(
	methodRaw string,
	nonInteractive bool,
	promptPatternRaw string,
) (algebraic.Option[inventory.PrivilegePolicy], error) {
	return optkit.BuildOptionalPrivilegePolicy(methodRaw, nonInteractive, promptPatternRaw)
}
