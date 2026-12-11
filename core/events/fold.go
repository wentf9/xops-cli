package events

import (
	"context"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
)

//xops:syncclosure
func FoldEvents[Acc any](initial Acc, items []Event, fn func(acc Acc, ev Event) (Acc, error)) (Acc, error) {
	if fn == nil {
		return algebraic.Zero[Acc](), ErrInvalidFoldFunc
	}
	acc := initial
	for i, ev := range items {
		if ev == nil || !ev.IsValid() {
			return algebraic.Zero[Acc](), fmt.Errorf("%w: items[%d] is invalid", ErrInvalidEvent, i)
		}
		next, err := fn(acc, ev)
		if err != nil {
			return algebraic.Zero[Acc](), err
		}
		acc = next
	}
	return acc, nil
}

//xops:syncclosure
func FoldStream[Acc any](ctx context.Context, stream *OperationStream, initial Acc, fn func(acc Acc, ev Event) (Acc, error)) (Acc, error) {
	if stream == nil || !stream.initialized {
		return algebraic.Zero[Acc](), ErrStreamNotInitialized
	}
	if ctx == nil {
		return algebraic.Zero[Acc](), ErrNilContext
	}
	if fn == nil {
		return algebraic.Zero[Acc](), ErrInvalidFoldFunc
	}
	acc := initial
	for {
		ev, ok, err := stream.Next(ctx)
		if err != nil {
			return algebraic.Zero[Acc](), err
		}
		if !ok {
			return acc, nil
		}
		next, err := fn(acc, ev)
		if err != nil {
			return algebraic.Zero[Acc](), err
		}
		acc = next
	}
}

//xops:opaque
//xops:failclosed
type OperationSummary struct {
	traceID                                                                                     security.TraceID
	opID                                                                                        security.OperationID
	started, completed, succeeded, hasUnknownOutcome, valid                                     bool
	totalEvents, outputChunks, outputBytes, stepEvents, fsmTransitions, approvalCh, progressCnt uint64
	latestTransferBytes                                                                         uint64
	duration                                                                                    algebraic.Duration
}

func (s OperationSummary) IsValid() bool { return s.valid && s.traceID.IsValid() && s.opID.IsValid() }
func (s OperationSummary) IsZero() bool  { return !s.IsValid() }
func (s OperationSummary) TraceID() security.TraceID {
	return algebraic.OrZero(s.IsValid(), s.traceID)
}
func (s OperationSummary) OperationID() security.OperationID {
	return algebraic.OrZero(s.IsValid(), s.opID)
}
func (s OperationSummary) Started() bool           { return s.IsValid() && s.started }
func (s OperationSummary) Completed() bool         { return s.IsValid() && s.completed }
func (s OperationSummary) Succeeded() bool         { return s.IsValid() && s.succeeded && !s.hasUnknownOutcome }
func (s OperationSummary) HasUnknownOutcome() bool { return s.IsValid() && s.hasUnknownOutcome }
func (s OperationSummary) TotalEvents() uint64     { return algebraic.OrZero(s.IsValid(), s.totalEvents) }
func (s OperationSummary) OutputChunks() uint64 {
	return algebraic.OrZero(s.IsValid(), s.outputChunks)
}
func (s OperationSummary) OutputBytes() uint64 { return algebraic.OrZero(s.IsValid(), s.outputBytes) }
func (s OperationSummary) StepEvents() uint64  { return algebraic.OrZero(s.IsValid(), s.stepEvents) }
func (s OperationSummary) FSMTransitions() uint64 {
	return algebraic.OrZero(s.IsValid(), s.fsmTransitions)
}
func (s OperationSummary) ApprovalChallenges() uint64 {
	return algebraic.OrZero(s.IsValid(), s.approvalCh)
}
func (s OperationSummary) ProgressUpdates() uint64 {
	return algebraic.OrZero(s.IsValid(), s.progressCnt)
}
func (s OperationSummary) LatestTransferBytes() uint64 {
	return algebraic.OrZero(s.IsValid(), s.latestTransferBytes)
}
func (s OperationSummary) Duration() algebraic.Duration {
	return algebraic.OrZero(s.IsValid(), s.duration)
}

func (s OperationSummary) Equal(o OperationSummary) bool {
	return s.IsValid() && o.IsValid() && s.traceID.Equal(o.traceID) && s.opID.Equal(o.opID) &&
		s.started == o.started && s.completed == o.completed && s.succeeded == o.succeeded &&
		s.hasUnknownOutcome == o.hasUnknownOutcome && s.totalEvents == o.totalEvents &&
		s.outputChunks == o.outputChunks && s.outputBytes == o.outputBytes && s.stepEvents == o.stepEvents &&
		s.fsmTransitions == o.fsmTransitions && s.approvalCh == o.approvalCh &&
		s.progressCnt == o.progressCnt && s.latestTransferBytes == o.latestTransferBytes && s.duration.Equal(o.duration)
}

func FoldOperationSummary(items []Event) (OperationSummary, error) {
	if len(items) == 0 {
		return OperationSummary{}, fmt.Errorf("%w: items must not be empty", ErrInvalidEvent)
	}
	return FoldEvents(OperationSummary{}, items, applySummaryEvent)
}

func FoldOperationStreamSummary(ctx context.Context, stream *OperationStream) (OperationSummary, error) {
	if stream == nil || !stream.initialized {
		return OperationSummary{}, ErrStreamNotInitialized
	}
	return FoldStream(ctx, stream, OperationSummary{traceID: stream.traceID, opID: stream.opID, valid: true}, applySummaryEvent)
}

func applySummaryEvent(acc OperationSummary, ev Event) (OperationSummary, error) {
	next, err := bindSummaryIdentity(acc, ev)
	if err != nil {
		return OperationSummary{}, err
	}
	next.totalEvents++
	switch v := ev.(type) {
	case *OperationStartedEvent:
		next.started = true
	case *OperationCompletedEvent:
		next.completed, next.duration = true, v.Duration()
		next.hasUnknownOutcome = next.hasUnknownOutcome || isOutcomeUnknown(v.Outcome())
		next.succeeded = v.Succeeded() && !next.hasUnknownOutcome
	case *OutputChunkEvent:
		next.outputChunks++
		next.outputBytes += uint64(len(v.data))
	case *StepEvent:
		next.stepEvents++
		if v.Status() == playbook.StepStatusOutcomeUnknown || isOutcomeUnknown(v.Outcome()) {
			next.hasUnknownOutcome, next.succeeded = true, false
		}
	case *FSMTransitionEvent:
		next.fsmTransitions++
	case *ApprovalChallengeEvent:
		next.approvalCh++
	case *TransferProgressEvent:
		next.progressCnt++
		next.latestTransferBytes = v.BytesTransferred()
	case *MetricSampleEvent:
		next.progressCnt++
	case *AuditRecordEvent, *PoolStateEvent, *DiagnosticEvent, *BusDroppedEvent:
		return OperationSummary{}, fmt.Errorf("%w: channel requires operation/progress event, got %s", ErrUnsupportedEventClass, ev.Kind().String())
	default:
		return OperationSummary{}, ErrInvalidEvent
	}
	return next, nil
}

func bindSummaryIdentity(acc OperationSummary, ev Event) (OperationSummary, error) {
	meta := ev.Meta()
	opID, hasOp := meta.OperationID().Get()
	if !meta.IsValid() || !hasOp {
		return OperationSummary{}, fmt.Errorf("%w: operation_id is required", ErrOperationMismatch)
	}
	if !acc.valid {
		acc.traceID, acc.opID, acc.valid = meta.TraceID(), opID, true
		return acc, nil
	}
	if !acc.traceID.Equal(meta.TraceID()) || !acc.opID.Equal(opID) {
		return OperationSummary{}, fmt.Errorf("%w: operation_id mismatch: expected %s, got %s", ErrOperationMismatch, acc.opID.String(), opID.String())
	}
	return acc, nil
}

func isOutcomeUnknown(opt algebraic.Option[execution.ExecutionOutcome]) bool {
	out, ok := opt.Get()
	return ok && out != nil && out.Kind() == execution.OutcomeKindUnknown
}
