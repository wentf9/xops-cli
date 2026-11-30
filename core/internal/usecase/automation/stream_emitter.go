package automation

import (
	"context"
	"errors"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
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

func makeNotStartedBatchResult(nodeID inventory.NodeID, phase execution.StartPhase, code string, err error, elapsed time.Duration) BatchNodeResult {
	return BatchNodeResult{
		nodeID: nodeID, outcome: autoplan.MakeNotStartedOutcome(phase, code, err),
		duration: algebraic.FromStdDuration(max(elapsed, 0)),
		errMsg:   autoplan.ErrString(err, ""), err: err, valid: true,
	}
}
