package credutil

import (
	"context"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
	"github.com/wentf9/xops-cli/core/ports"
)

const TerminalEventEmitTimeout = opstream.DefaultTerminalEventTimeout

type OpErrorClassifier func(tool string, err error) string

type OpEmitter struct {
	base     *opstream.Emitter
	tool     string
	classify OpErrorClassifier
}

func NewOpEmitter(
	stream *events.OperationStream,
	clock ports.Clock,
	tool string,
	traceID security.TraceID,
	opID security.OperationID,
	nodeLabel string,
	classify OpErrorClassifier,
) *OpEmitter {
	base := opstream.New(opstream.EmitterSpec{
		Stream: stream, Clock: clock, TraceID: traceID, OperationID: opID, NodeLabel: nodeLabel,
	})
	if base == nil {
		return nil
	}
	if classify == nil {
		classify = defaultOpErrorClassifier
	}
	return &OpEmitter{base: base, tool: tool, classify: classify}
}

func defaultOpErrorClassifier(string, error) string { return "operation_error" }

//xops:syncclosure
func (e *OpEmitter) Emit(ctx context.Context, build func(events.EventMeta) (events.Event, error)) {
	if e != nil {
		e.base.Emit(ctx, build)
	}
}

func (e *OpEmitter) EmitStarted(ctx context.Context, capKind security.CapabilityKind, action, summary string) {
	if e != nil {
		e.base.EmitStarted(ctx, capKind, e.tool, action, algebraic.None[plan.PlanDigest](), summary)
	}
}

func (e *OpEmitter) EmitVaultSagaEvents(ctx context.Context, from, to fsm.VaultSagaStateKind, evs []fsm.VaultSagaEvent, terminal bool) {
	for _, fev := range evs {
		e.Emit(ctx, func(meta events.EventMeta) (events.Event, error) {
			return events.NewVaultSagaTransitionEvent(meta, from, to, fev, terminal)
		})
	}
}

func (e *OpEmitter) EmitCompleted(
	ctx context.Context,
	capKind security.CapabilityKind,
	startedAt time.Time,
	outcome algebraic.Option[execution.ExecutionOutcome],
	finalErr error,
) {
	if e == nil || !e.base.Active() {
		return
	}
	code, msg := "", "completed"
	if finalErr != nil {
		classify := e.classify
		if classify == nil {
			classify = defaultOpErrorClassifier
		}
		code, msg = classify(e.tool, finalErr), finalErr.Error()
	}
	var outVal execution.ExecutionOutcome
	if v, ok := outcome.Get(); ok {
		outVal = v
	}
	e.base.EmitCompleted(ctx, capKind, startedAt, outVal, finalErr == nil, code, msg)
}

func (e *OpEmitter) EmitFinal(
	ctx context.Context,
	capKind security.CapabilityKind,
	startedAt time.Time,
	outcome algebraic.Option[execution.ExecutionOutcome],
	returnedNormally bool,
	panicMsg string,
	finalErr error,
) {
	if e == nil {
		return
	}
	if !returnedNormally {
		e.EmitPanicked(ctx, capKind, startedAt, outcome, panicMsg)
		return
	}
	e.EmitCompleted(ctx, capKind, startedAt, outcome, finalErr)
}

func (e *OpEmitter) EmitPanicked(
	ctx context.Context,
	capKind security.CapabilityKind,
	startedAt time.Time,
	outcome algebraic.Option[execution.ExecutionOutcome],
	msg string,
) {
	if e == nil {
		return
	}
	var outVal execution.ExecutionOutcome
	if v, ok := outcome.Get(); ok {
		outVal = v
	}
	e.base.EmitPanicked(ctx, capKind, startedAt, outVal, msg)
}
