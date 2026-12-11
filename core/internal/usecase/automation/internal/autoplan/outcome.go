package autoplan

import (
	"errors"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
)

func FindFirstUnknownPlaybookOutcome(records []playbook.StepExecutionRecord) execution.ExecutionOutcome {
	for _, rec := range records {
		if out, ok := rec.Outcome().Get(); ok && out != nil && out.Kind() == execution.OutcomeKindUnknown {
			return out
		}
	}
	return nil
}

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
		if runErr != nil {
			return domi18n.WrapSentinel(gate.ErrGateHalted, runErr), true
		}
		return gate.ErrGateHalted, true
	}
	if runErr != nil {
		return runErr, true
	}
	return nil, false
}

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
		if aborted {
			return domi18n.WrapSentinel(ErrPlaybookAborted, ErrPlaybookFailed)
		}
		return ErrPlaybookFailed
	}
}

func CompletedTerminalPrefix(
	firstUnknown execution.ExecutionOutcome,
	gateErr error,
	panicked bool,
	panicMsg, unknownMsg, failCode string,
) (execution.ExecutionOutcome, bool, string, string, bool) {
	if panicked {
		return nil, false, opstream.CodeOperationPanicked, panicMsg, true
	}
	if firstUnknown != nil {
		return firstUnknown, false, "outcome_unknown", unknownMsg, true
	}
	if gateErr != nil {
		return nil, false, opstream.ClassifyErrorCode(gateErr, failCode), gateErr.Error(), true
	}
	return nil, false, "", "", false
}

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
