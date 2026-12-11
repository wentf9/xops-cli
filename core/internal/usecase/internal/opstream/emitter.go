// Package opstream 提供用例层共享的 OperationStream 事件发射基础助手。
package opstream

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	DefaultTerminalEventTimeout = 50 * time.Millisecond
	DefaultOutputChunkMaxBytes  = 32 << 10
	CodeOperationPanicked       = "operation_panicked"
)

func CloseStream(st *events.OperationStream) {
	if st != nil {
		st.Close()
	}
}

type EmitterSpec struct {
	Stream      *events.OperationStream
	Clock       ports.Clock
	TraceID     security.TraceID
	OperationID security.OperationID
	NodeID      algebraic.Option[inventory.NodeID]
	NodeLabel   string
	Capability  security.CapabilityKind
}

type Emitter struct {
	stream                    *events.OperationStream
	clock                     ports.Clock
	traceID                   security.TraceID
	opID                      security.OperationID
	nodeID                    algebraic.Option[inventory.NodeID]
	capability                security.CapabilityKind
	seq, stdoutSeq, stderrSeq atomic.Uint64
}

func New(spec EmitterSpec) *Emitter {
	if spec.Stream == nil || spec.Clock == nil {
		return nil
	}
	traceID, opID := spec.TraceID, spec.OperationID
	if spec.Stream.TraceID().IsValid() && spec.Stream.OperationID().IsValid() {
		traceID, opID = spec.Stream.TraceID(), spec.Stream.OperationID()
	}
	nodeOpt := spec.NodeID
	if nodeOpt.IsNone() && spec.NodeLabel != "" {
		if parsed, err := inventory.ParseNodeID(spec.NodeLabel); err == nil {
			nodeOpt = algebraic.Some(parsed)
		}
	}
	return &Emitter{
		stream:     spec.Stream,
		clock:      spec.Clock,
		traceID:    traceID,
		opID:       opID,
		nodeID:     nodeOpt,
		capability: spec.Capability,
	}
}

func (e *Emitter) Active() bool {
	return e != nil && e.stream != nil && e.clock != nil && !e.stream.IsClosed()
}

func (e *Emitter) Since(startedAt time.Time) time.Duration {
	if e == nil || e.clock == nil {
		return 0
	}
	return max(e.clock.Since(startedAt), 0)
}

func (e *Emitter) nextMeta(nodeOpt algebraic.Option[inventory.NodeID]) (events.EventMeta, error) {
	if !e.Active() {
		var zero events.EventMeta
		return zero, ports.ErrClosed
	}
	return events.NewEventMeta(events.EventMetaSpec{
		TraceID:     e.traceID,
		OperationID: algebraic.Some(e.opID),
		OccurredAt:  e.clock.Now().UTC().Round(0),
		Seq:         e.seq.Add(1),
		NodeID:      nodeOpt,
	})
}

func (e *Emitter) resolveCapability(capKind security.CapabilityKind) security.CapabilityKind {
	if capKind.IsValid() {
		return capKind
	}
	return e.capability
}

//xops:syncclosure
func (e *Emitter) Emit(ctx context.Context, build func(events.EventMeta) (events.Event, error)) {
	e.EmitForNode(ctx, e.nodeID, build)
}

//xops:syncclosure
func (e *Emitter) EmitForNode(ctx context.Context, nodeOpt algebraic.Option[inventory.NodeID], build func(events.EventMeta) (events.Event, error)) {
	if build == nil || !e.Active() {
		return
	}
	meta, err := e.nextMeta(nodeOpt)
	if err != nil {
		return
	}
	if ev, bErr := build(meta); bErr == nil && ev != nil {
		_ = e.stream.Emit(ctx, ev)
	}
}

func (e *Emitter) EmitStarted(ctx context.Context, capKind security.CapabilityKind, tool, action string, planDigest algebraic.Option[plan.PlanDigest], summary string) {
	e.Emit(ctx, func(meta events.EventMeta) (events.Event, error) {
		return events.NewOperationStartedEvent(events.OperationStartedSpec{
			Meta:       meta,
			Capability: e.resolveCapability(capKind),
			Tool:       tool,
			Action:     action,
			PlanDigest: planDigest,
			Summary:    summary,
		})
	})
}

func (e *Emitter) EmitOutputChunk(ctx context.Context, kind events.OutputStreamKind, data []byte, maxChunkSize int) {
	if len(data) == 0 || !e.Active() {
		return
	}
	if maxChunkSize <= 0 {
		maxChunkSize = DefaultOutputChunkMaxBytes
	}
	counter := &e.stdoutSeq
	if kind == events.OutputStreamStderr {
		counter = &e.stderrSeq
	}
	for off := 0; off < len(data); off += maxChunkSize {
		meta, err := e.nextMeta(e.nodeID)
		if err != nil {
			return
		}
		ev, err := events.NewOutputChunkEvent(events.OutputChunkSpec{
			Meta:       meta,
			Stream:     kind,
			ChunkIndex: counter.Add(1) - 1,
			Data:       data[off:min(off+maxChunkSize, len(data))],
		})
		if err != nil || e.stream.Emit(ctx, ev) != nil {
			return
		}
	}
}

func (e *Emitter) EmitCompleted(
	ctx context.Context,
	capKind security.CapabilityKind,
	startedAt time.Time,
	outcome execution.ExecutionOutcome,
	succeeded bool,
	code, msg string,
) {
	if !e.Active() {
		return
	}
	outOpt, finalOK, finalCode := NormalizeCompletedFields(outcome, succeeded, code)
	emitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), DefaultTerminalEventTimeout)
	defer cancel()
	e.Emit(emitCtx, func(meta events.EventMeta) (events.Event, error) {
		return events.NewOperationCompletedEvent(events.OperationCompletedSpec{
			Meta:       meta,
			Capability: e.resolveCapability(capKind),
			Duration:   algebraic.FromStdDuration(e.Since(startedAt)),
			Outcome:    outOpt,
			Succeeded:  finalOK,
			Code:       finalCode,
			Message:    msg,
		})
	})
}

func (e *Emitter) EmitPanicked(
	ctx context.Context,
	capKind security.CapabilityKind,
	startedAt time.Time,
	outcome execution.ExecutionOutcome,
	msg string,
) {
	if msg == "" {
		msg = "operation panicked"
	}
	e.EmitCompleted(ctx, capKind, startedAt, outcome, false, CodeOperationPanicked, msg)
}

func NormalizeCompletedFields(outcome execution.ExecutionOutcome, succeeded bool, code string) (algebraic.Option[execution.ExecutionOutcome], bool, string) {
	if outcome == nil || !outcome.IsValid() {
		return algebraic.None[execution.ExecutionOutcome](), succeeded, SanitizeEventCode(code, "")
	}
	switch v := outcome.(type) {
	case *execution.OutcomeUnknown:
		c := code
		if c == "" {
			c = v.Code()
		}
		return algebraic.Some(outcome), false, SanitizeEventCode(c, "")
	case *execution.OutcomeNotStarted:
		c := code
		if c == "" {
			c = v.Code()
		}
		return algebraic.Some(outcome), false, SanitizeEventCode(c, "")
	case *execution.OutcomeCompleted:
		if v.Succeeded() && !succeeded {
			return algebraic.None[execution.ExecutionOutcome](), false, SanitizeEventCode(code, "")
		}
		return algebraic.Some(outcome), v.Succeeded(), SanitizeEventCode(code, "")
	default:
		return algebraic.None[execution.ExecutionOutcome](), false, "invalid_outcome"
	}
}

func SanitizeEventCode(raw, fallback string) string {
	if raw == "" || len(raw) > 64 {
		return fallback
	}
	for i := range len(raw) {
		if raw[i] < 0x21 || raw[i] > 0x7E {
			return fallback
		}
	}
	return raw
}
