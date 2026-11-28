package automation

import (
	"context"
	"errors"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
)

func fillMissingBatchResults(targets []TargetNode, results []BatchNodeResult, ctx context.Context, runErr error, halted bool) {
	fallbackErr := autoplan.FirstErr(runErr, context.Cause(ctx), ctx.Err(), ErrBatchFailed)
	if halted && !errors.Is(fallbackErr, gate.ErrGateHalted) {
		fallbackErr = gate.ErrGateHalted
	}
	phase := autoplan.PickIf(halted, execution.StartPhaseAuthorize, execution.StartPhaseValidate)
	code := autoplan.PickIf(halted, "gate_halted", "batch_aborted")
	for i, target := range targets {
		if !results[i].IsValid() {
			results[i] = makeNotStartedBatchResult(target.nodeID, phase, code, fallbackErr, 0)
		}
	}
}

func foldBatchExecReport(results []BatchNodeResult, dur algebraic.Duration) BatchExecReport {
	var okCnt, failCnt, unkCnt, notStartedCnt int
	for _, r := range results {
		switch {
		case r.IsOutcomeUnknown():
			unkCnt++
		case r.Succeeded():
			okCnt++
		case r.IsNotStarted():
			notStartedCnt++
			failCnt++
		default:
			failCnt++
		}
	}
	return BatchExecReport{
		results: results, succeededCount: okCnt, failedCount: failCnt,
		unknownCount: unkCnt, notStartedCount: notStartedCnt,
		hasUnknownOutcome: unkCnt > 0, duration: dur, valid: len(results) > 0,
	}
}

func findFirstUnknownBatchOutcome(results []BatchNodeResult) execution.ExecutionOutcome {
	for _, r := range results {
		if r.IsOutcomeUnknown() {
			return r.outcome
		}
	}
	return nil
}

func classifyBatchRunError(report BatchExecReport, firstUnknown execution.ExecutionOutcome, runErr error, halted bool) error {
	if firstUnknown != nil {
		cause := ErrUncertainOutcome
		if halted {
			cause = domi18n.WrapSentinel(ErrUncertainOutcome, gate.ErrGateHalted)
		} else if runErr != nil && !errors.Is(runErr, ErrUncertainOutcome) {
			cause = domi18n.WrapSentinel(ErrUncertainOutcome, runErr)
		}
		if wrapped, err := gate.WrapOutcomeError(firstUnknown, cause); err == nil {
			return wrapped
		}
		return cause
	}
	if halted && !errors.Is(runErr, gate.ErrGateHalted) {
		return autoplan.PickIf[error](runErr != nil, domi18n.WrapSentinel(gate.ErrGateHalted, runErr), gate.ErrGateHalted)
	}
	if runErr != nil {
		return runErr
	}
	if report.failedCount > 0 {
		return domi18n.EF(ErrBatchFailed, domi18n.KeyUCAutoBatchCounts, domi18n.Int("succeeded", report.succeededCount), domi18n.Int("failed", report.failedCount))
	}
	return nil
}

func batchCompletedFields(report BatchExecReport, firstUnknown execution.ExecutionOutcome, gateErr error, panicked bool) (execution.ExecutionOutcome, bool, string, string) {
	if panicked {
		return nil, false, "operation_panicked", "batch exec panicked"
	}
	if firstUnknown != nil {
		return firstUnknown, false, "outcome_unknown", "batch exec has unknown node outcome"
	}
	if gateErr != nil {
		return nil, false, autoplan.PickIf(errors.Is(gateErr, gate.ErrGateHalted), "gate_halted", "batch_failed"), gateErr.Error()
	}
	return nil, report.failedCount == 0, "", "completed"
}

func classifyNodeCompletedMeta(res BatchNodeResult) (string, string) {
	if !res.IsValid() {
		return "invalid_result", "node result invalid"
	}
	if res.Succeeded() {
		return "", "completed"
	}
	if res.IsOutcomeUnknown() {
		return "outcome_unknown", autoplan.PickIf(res.errMsg != "", res.errMsg, "execution outcome unknown")
	}
	return "node_failed", autoplan.PickIf(res.errMsg != "", res.errMsg, "node execution failed")
}

func makeNotStartedBatchResult(nodeID inventory.NodeID, phase execution.StartPhase, code string, err error, elapsed time.Duration) BatchNodeResult {
	return BatchNodeResult{
		nodeID: nodeID, outcome: autoplan.MakeNotStartedOutcome(phase, code, err),
		duration: algebraic.FromStdDuration(max(elapsed, 0)),
		errMsg:   autoplan.ErrString(err, ""), err: err, valid: true,
	}
}
