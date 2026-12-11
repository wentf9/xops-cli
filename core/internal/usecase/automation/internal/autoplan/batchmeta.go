package autoplan

import (
	"cmp"
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

func ClassifyBatchRunError(firstUnknown execution.ExecutionOutcome, runErr error, halted bool, succeeded, failed int) error {
	if err, matched := ClassifyPrecedenceError(firstUnknown, runErr, halted); matched {
		return err
	}
	if failed > 0 {
		return domi18n.EF(ErrBatchFailed, domi18n.KeyUCAutoBatchCounts, domi18n.Int("succeeded", succeeded), domi18n.Int("failed", failed))
	}
	return nil
}

func BatchCompletedFields(firstUnknown execution.ExecutionOutcome, gateErr error, panicked bool, failed int) (execution.ExecutionOutcome, bool, string, string) {
	if out, ok, code, msg, matched := CompletedTerminalPrefix(
		firstUnknown, gateErr, panicked,
		"batch exec panicked", "batch exec has unknown node outcome", "batch_failed",
	); matched {
		return out, ok, code, msg
	}
	return nil, failed == 0, "", "completed"
}

func BatchNodeCompletedMeta(valid, succeeded, outcomeUnknown bool, errMsg string) (string, string) {
	if !valid {
		return "invalid_result", "node result invalid"
	}
	if succeeded {
		return "", "completed"
	}
	if outcomeUnknown {
		return "outcome_unknown", cmp.Or(errMsg, "execution outcome unknown")
	}
	return "node_failed", cmp.Or(errMsg, "node execution failed")
}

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

type BatchNodeStreamGuard struct {
	stream    *events.OperationStream
	emitter   *StreamEmitter
	startedAt time.Time
	finished  atomic.Bool
}

func StartBatchNodeStream(
	ctx context.Context,
	stream *events.OperationStream,
	clock ports.Clock,
	nodeID inventory.NodeID,
	planDigest plan.PlanDigest,
	summary string,
	traceID security.TraceID,
	opID security.OperationID,
) *BatchNodeStreamGuard {
	startedAt := clock.Now().UTC().Round(0)
	emitter := NewStreamEmitter(stream, clock, traceID, opID, algebraic.Some(nodeID), security.CapabilityExecute)
	emitter.EmitStarted(ctx, "batch_exec_node", algebraic.Some(planDigest), summary)
	return &BatchNodeStreamGuard{stream: stream, emitter: emitter, startedAt: startedAt}
}

func (g *BatchNodeStreamGuard) Emitter() *StreamEmitter {
	if g == nil {
		return nil
	}
	return g.emitter
}

func (g *BatchNodeStreamGuard) StartedAt() time.Time {
	if g == nil {
		return time.Time{}
	}
	return g.startedAt
}

func (g *BatchNodeStreamGuard) IsFinished() bool { return g != nil && g.finished.Load() }

func (g *BatchNodeStreamGuard) Finish(ctx context.Context, outcome execution.ExecutionOutcome, valid, succeeded, outcomeUnknown bool, errMsg string) {
	if g == nil || !g.finished.CompareAndSwap(false, true) {
		return
	}
	code, msg := BatchNodeCompletedMeta(valid, succeeded, outcomeUnknown, errMsg)
	g.emitter.EmitCompleted(ctx, g.startedAt, outcome, succeeded, code, msg)
	CloseStream(g.stream)
}

func (g *BatchNodeStreamGuard) FinishOnPanic(ctx context.Context) {
	if g == nil || !g.finished.CompareAndSwap(false, true) {
		return
	}
	g.emitter.EmitCompleted(ctx, g.startedAt, nil, false, "operation_panicked", "batch node execution panicked")
	CloseStream(g.stream)
}
