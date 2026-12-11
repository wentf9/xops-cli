package sessplan

import (
	"context"
	"io"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
	"github.com/wentf9/xops-cli/core/ports"
)

func CloseStream(stream *events.OperationStream) { opstream.CloseStream(stream) }

type OperationEmitter struct {
	base       *opstream.Emitter
	capability security.CapabilityKind
}

func NewOperationEmitterFor(
	stream *events.OperationStream,
	clock ports.Clock,
	traceID security.TraceID,
	opID security.OperationID,
	nodeLabel string,
	capKind security.CapabilityKind,
) *OperationEmitter {
	if !capKind.IsValid() {
		capKind = security.CapabilityExecute
	}
	base := opstream.New(opstream.EmitterSpec{
		Stream: stream, Clock: clock, TraceID: traceID, OperationID: opID, NodeLabel: nodeLabel, Capability: capKind,
	})
	if base == nil {
		return nil
	}
	return &OperationEmitter{base: base, capability: capKind}
}

func (e *OperationEmitter) Active() bool { return e != nil && e.base.Active() }

func (e *OperationEmitter) EmitStarted(ctx context.Context, action string, planDigest plan.PlanDigest, summary string) {
	if !e.Active() {
		return
	}
	planOpt := algebraic.None[plan.PlanDigest]()
	if planDigest.IsValid() {
		planOpt = algebraic.Some(planDigest)
	}
	e.base.EmitStarted(ctx, e.capability, "ssh", action, planOpt, summary)
}

func (e *OperationEmitter) EmitOutputChunk(ctx context.Context, kind events.OutputStreamKind, data []byte) {
	if e != nil {
		e.base.EmitOutputChunk(ctx, kind, data, OutputChunkMaxSize)
	}
}

func (e *OperationEmitter) EmitCompleted(ctx context.Context, startedAt time.Time, outcome execution.ExecutionOutcome, finalErr error) {
	if !e.Active() {
		return
	}
	outOpt, succeeded, code, msg := ClassifyCompletedEventFields(outcome, finalErr)
	var outVal execution.ExecutionOutcome
	if v, ok := outOpt.Get(); ok {
		outVal = v
	}
	e.base.EmitCompleted(ctx, e.capability, startedAt, outVal, succeeded, code, msg)
}

func ClassifyCompletedEventFields(outcome execution.ExecutionOutcome, finalErr error) (algebraic.Option[execution.ExecutionOutcome], bool, string, string) {
	if outcome != nil && outcome.IsValid() {
		switch v := outcome.(type) {
		case *execution.OutcomeCompleted:
			if v.Succeeded() {
				if finalErr != nil {
					return algebraic.None[execution.ExecutionOutcome](), false, classifyFinalErrorCode(finalErr), finalErr.Error()
				}
				return algebraic.Some(outcome), true, "", "completed"
			}
			return algebraic.Some(outcome), false, "non_zero_exit", "completed with non-zero status"
		case *execution.OutcomeNotStarted:
			return algebraic.Some(outcome), false, opstream.SanitizeEventCode(v.Code(), "not_started"), v.Reason()
		case *execution.OutcomeUnknown:
			return algebraic.Some(outcome), false, opstream.SanitizeEventCode(v.Code(), "outcome_unknown"), v.Reason()
		default:
			return algebraic.None[execution.ExecutionOutcome](), false, "invalid_outcome", "unexpected execution outcome"
		}
	}
	if finalErr != nil {
		return algebraic.None[execution.ExecutionOutcome](), false, classifyFinalErrorCode(finalErr), finalErr.Error()
	}
	return algebraic.None[execution.ExecutionOutcome](), true, "", "completed"
}

func classifyFinalErrorCode(err error) string {
	return opstream.ClassifyErrorCode(err, "session_error")
}

type chunkTeeWriter struct {
	ctx     context.Context
	dst     io.Writer
	emitter *OperationEmitter
	kind    events.OutputStreamKind
}

func WrapOutputWriter(ctx context.Context, dst io.Writer, emitter *OperationEmitter, kind events.OutputStreamKind) io.Writer {
	if !emitter.Active() {
		return dst
	}
	return &chunkTeeWriter{ctx: ctx, dst: dst, emitter: emitter, kind: kind}
}

func (w *chunkTeeWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, writeErr := len(p), error(nil)
	if w.dst != nil {
		n, writeErr = w.dst.Write(p)
	}
	if n > 0 {
		w.emitter.EmitOutputChunk(w.ctx, w.kind, p[:n])
	}
	return n, writeErr
}
