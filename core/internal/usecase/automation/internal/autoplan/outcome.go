package autoplan

import (
	"errors"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/gate"
)

// FindFirstUnknownPlaybookOutcome 查找步骤记录序列中首个 OutcomeKindUnknown 的结果。
func FindFirstUnknownPlaybookOutcome(records []playbook.StepExecutionRecord) execution.ExecutionOutcome {
	for _, rec := range records {
		if out, ok := rec.Outcome().Get(); ok && out != nil && out.Kind() == execution.OutcomeKindUnknown {
			return out
		}
	}
	return nil
}

// ClassifyPrecedenceError 按 OutcomeUnknown > GateHalted > runErr 的严格偏序归类自动化终态前置错误；
// 三者均未命中时返回 (nil, false)，交由调用方按业务报表状态收口。
func ClassifyPrecedenceError(firstUnknown execution.ExecutionOutcome, runErr error, halted bool) (error, bool) {
	if firstUnknown != nil {
		cause := ErrUncertainOutcome
		if halted {
			cause = domi18n.WrapSentinel(ErrUncertainOutcome, gate.ErrGateHalted)
		} else if runErr != nil && !errors.Is(runErr, ErrUncertainOutcome) {
			cause = domi18n.WrapSentinel(ErrUncertainOutcome, runErr)
		}
		if wrapped, err := gate.WrapOutcomeError(firstUnknown, cause); err == nil {
			return wrapped, true
		}
		return cause, true
	}
	if halted && !errors.Is(runErr, gate.ErrGateHalted) {
		return PickIf[error](runErr != nil, domi18n.WrapSentinel(gate.ErrGateHalted, runErr), gate.ErrGateHalted), true
	}
	if runErr != nil {
		return runErr, true
	}
	return nil, false
}

// ClassifyPlaybookRunError 按 OutcomeUnknown > GateHalted > runErr > 折叠报表状态的严格偏序归类 Playbook 终态错误。
func ClassifyPlaybookRunError(status playbook.NodeStatus, aborted bool, firstUnknown execution.ExecutionOutcome, runErr error, halted bool) error {
	if err, matched := ClassifyPrecedenceError(firstUnknown, runErr, halted); matched {
		return err
	}
	switch status {
	case playbook.NodeStatusSucceeded, playbook.NodeStatusChanged:
		return nil
	case playbook.NodeStatusAborted:
		return ErrPlaybookAborted
	case playbook.NodeStatusOutcomeUnknown:
		return ErrUncertainOutcome
	default:
		return PickIf[error](aborted, domi18n.WrapSentinel(ErrPlaybookAborted, ErrPlaybookFailed), ErrPlaybookFailed)
	}
}

// CompletedTerminalPrefix 按 panic > OutcomeUnknown > gateErr 的严格偏序归类聚合终态事件的异常前缀；
// 未命中异常前缀时返回 matched=false，交由调用方按业务成功判定收口。
func CompletedTerminalPrefix(
	firstUnknown execution.ExecutionOutcome,
	gateErr error,
	panicked bool,
	panicMsg, unknownMsg, failCode string,
) (execution.ExecutionOutcome, bool, string, string, bool) {
	if panicked {
		return nil, false, "operation_panicked", panicMsg, true
	}
	if firstUnknown != nil {
		return firstUnknown, false, "outcome_unknown", unknownMsg, true
	}
	if gateErr != nil {
		return nil, false, PickIf(errors.Is(gateErr, gate.ErrGateHalted), "gate_halted", failCode), gateErr.Error(), true
	}
	return nil, false, "", "", false
}

// PlaybookCompletedFields 计算 Playbook 聚合终态事件所需的 (outcome, succeeded, code, msg) 四元组。
func PlaybookCompletedFields(valid bool, status playbook.NodeStatus, firstUnknown execution.ExecutionOutcome, gateErr error, panicked bool) (execution.ExecutionOutcome, bool, string, string) {
	if out, ok, code, msg, matched := CompletedTerminalPrefix(
		firstUnknown, gateErr, panicked,
		"playbook panicked", "playbook contains unknown step outcome", "playbook_failed",
	); matched {
		return out, ok, code, msg
	}
	ok := valid && (status == playbook.NodeStatusSucceeded || status == playbook.NodeStatusChanged)
	return nil, ok, "", "completed"
}

// SummarizeNodePlaybookTerminal 汇总单节点全部步骤记录以发射节点级 OperationCompletedEvent。
func SummarizeNodePlaybookTerminal(records []playbook.StepExecutionRecord) (execution.ExecutionOutcome, bool, string, string) {
	for _, rec := range records {
		if rec.IsOutcomeUnknown() {
			out, _ := rec.Outcome().Get()
			return out, false, "outcome_unknown", rec.Message()
		}
	}
	for _, rec := range records {
		if rec.Status() == playbook.StepStatusFailed || rec.Status() == playbook.StepStatusAborted {
			return nil, false, "playbook_node_failed", rec.Message()
		}
	}
	return nil, true, "", "completed"
}

// AbortReasonForContext 生成被中止步骤的规范英文原因文本。
func AbortReasonForContext(halted, aborted bool, ctxErr error) string {
	switch {
	case halted:
		return "aborted: gate halted"
	case aborted:
		return "aborted: playbook on_error=abort triggered"
	case ctxErr != nil:
		return "aborted: " + ctxErr.Error()
	default:
		return "aborted"
	}
}
