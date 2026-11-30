package autoplan

import (
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/playbook"
)

// ClassifyBatchRunError 按优先级折叠批量 exec 终态错误：OutcomeUnknown / 运行错误 / Gate Halted 优先，
// 其后任一节点失败即返回携带成功/失败计数的 ErrBatchFailed，全部成功返回 nil。
func ClassifyBatchRunError(firstUnknown execution.ExecutionOutcome, runErr error, halted bool, succeeded, failed int) error {
	if err, matched := ClassifyPrecedenceError(firstUnknown, runErr, halted); matched {
		return err
	}
	if failed > 0 {
		return domi18n.EF(ErrBatchFailed, domi18n.KeyUCAutoBatchCounts, domi18n.Int("succeeded", succeeded), domi18n.Int("failed", failed))
	}
	return nil
}

// BatchCompletedFields 计算批量 exec 顶层 OperationCompleted 终态事件的结果、成功标记、错误码与摘要文案。
func BatchCompletedFields(firstUnknown execution.ExecutionOutcome, gateErr error, panicked bool, failed int) (execution.ExecutionOutcome, bool, string, string) {
	if out, ok, code, msg, matched := CompletedTerminalPrefix(
		firstUnknown, gateErr, panicked,
		"batch exec panicked", "batch exec has unknown node outcome", "batch_failed",
	); matched {
		return out, ok, code, msg
	}
	return nil, failed == 0, "", "completed"
}

// BatchNodeCompletedMeta 由单节点结果判定（有效 / 成功 / 结果未知）与错误文案计算节点终态事件错误码与摘要文案。
func BatchNodeCompletedMeta(valid, succeeded, outcomeUnknown bool, errMsg string) (string, string) {
	if !valid {
		return "invalid_result", "node result invalid"
	}
	if succeeded {
		return "", "completed"
	}
	if outcomeUnknown {
		return "outcome_unknown", PickIf(errMsg != "", errMsg, "execution outcome unknown")
	}
	return "node_failed", PickIf(errMsg != "", errMsg, "node execution failed")
}

// PlaybookStopDecision 依据步骤 on_error 策略与是否 OutcomeUnknown 计算节点停止决策，返回（停止当前节点、全盘中止、停止原因）。
// OutcomeUnknown 严禁在 OnErrorContinue 下继续向不确定主机执行后续变更（ADR-016）：
// 除 OnErrorAbort 升级为全盘中止外，均强制停止当前节点后续步骤且不影响独立兄弟节点。
func PlaybookStopDecision(pol playbook.OnErrorPolicy, stepID playbook.StepID, outcomeUnknown bool) (bool, bool, string) {
	if outcomeUnknown {
		if pol == playbook.OnErrorAbort {
			return true, true, fmt.Sprintf("playbook aborted after step %s outcome_unknown", stepID)
		}
		return true, false, fmt.Sprintf("aborted after step %s outcome_unknown (halted uncertain node)", stepID)
	}
	switch pol {
	case playbook.OnErrorContinue:
		return false, false, ""
	case playbook.OnErrorFailFast:
		return true, false, fmt.Sprintf("aborted after step %s failed (fail_fast)", stepID)
	case playbook.OnErrorAbort:
		return true, true, fmt.Sprintf("playbook aborted after step %s failed", stepID)
	default:
		return true, false, "aborted due to invalid on_error policy"
	}
}
