package clikit

import (
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit/internal/optkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ExecOutcomeView 描述单节点 SSH/Exec 在 `--json` 模式下的规范输出载荷（零裸 time.Duration）。
type ExecOutcomeView = optkit.ExecOutcomeView

// BuildExecOutcomeView 以规范英文穷尽投影 execution.ExecutionOutcome 与 runErr 为机器可读视图，保证零 fail-open。
func BuildExecOutcomeView(outcome execution.ExecutionOutcome, runErr error, stdoutText, stderrText string) (ExecOutcomeView, int, string) {
	return BuildExecOutcomeViewLocalized(nil, outcome, runErr, stdoutText, stderrText)
}

// BuildExecOutcomeViewLocalized 使用指定 Localizer 本地化 Diagnostic 字段并穷尽投影 execution.ExecutionOutcome。
func BuildExecOutcomeViewLocalized(loc *i18n.Localizer, outcome execution.ExecutionOutcome, runErr error, stdoutText, stderrText string) (ExecOutcomeView, int, string) {
	return optkit.BuildExecOutcomeViewLocalized(loc, outcome, runErr, stdoutText, stderrText, ClassifyErrorCode)
}

// MapOutcomeToExit 穷尽映射封闭和类型 execution.ExecutionOutcome 与可选运行期错误，返回退出码与英文诊断信息。
func MapOutcomeToExit(outcome execution.ExecutionOutcome, runErr error) (exitCode int, diagMsg string, mapErr error) {
	return MapOutcomeToExitLocalized(nil, outcome, runErr)
}

// MapOutcomeToExitLocalized 使用指定 Localizer 穷尽映射 execution.ExecutionOutcome 与可选运行期错误。
func MapOutcomeToExitLocalized(loc *i18n.Localizer, outcome execution.ExecutionOutcome, runErr error) (exitCode int, diagMsg string, mapErr error) {
	return optkit.MapOutcomeToExitLocalized(loc, outcome, runErr)
}

// NormalizeProcessExitCode 将远端退出码跨平台统一规整至 [0, 255]。
func NormalizeProcessExitCode(code int32) int {
	return optkit.NormalizeProcessExitCode(code)
}
