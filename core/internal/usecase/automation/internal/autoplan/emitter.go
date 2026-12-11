package autoplan

import (
	"bytes"
	"context"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/textcodec"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
	"github.com/wentf9/xops-cli/core/ports"
)

func CloseStream(st *events.OperationStream) { opstream.CloseStream(st) }

func CloseAllStreams(batchStream *events.OperationStream, nodeStreams map[inventory.NodeID]*events.OperationStream) {
	opstream.CloseStream(batchStream)
	for _, st := range nodeStreams {
		opstream.CloseStream(st)
	}
}

type StreamEmitter struct {
	base       *opstream.Emitter
	capability security.CapabilityKind
}

func NewStreamEmitter(
	stream *events.OperationStream,
	clock ports.Clock,
	traceID security.TraceID,
	opID security.OperationID,
	nodeID algebraic.Option[inventory.NodeID],
	capKind security.CapabilityKind,
) *StreamEmitter {
	base := opstream.New(opstream.EmitterSpec{
		Stream: stream, Clock: clock, TraceID: traceID, OperationID: opID, NodeID: nodeID, Capability: capKind,
	})
	if base == nil {
		return nil
	}
	return &StreamEmitter{base: base, capability: capKind}
}

func (e *StreamEmitter) Active() bool { return e != nil && e.base.Active() }

func (e *StreamEmitter) EmitStarted(ctx context.Context, action string, planDigest algebraic.Option[plan.PlanDigest], summary string) {
	if e != nil {
		e.base.EmitStarted(ctx, e.capability, ToolAutomation, action, planDigest, summary)
	}
}

func (e *StreamEmitter) EmitChunk(ctx context.Context, kind events.OutputStreamKind, data []byte) {
	if e != nil {
		e.base.EmitOutputChunk(ctx, kind, data, OutputChunkMaxSize)
	}
}

func (e *StreamEmitter) EmitStep(ctx context.Context, pbID playbook.PlaybookID, rec playbook.StepExecutionRecord) {
	if !e.Active() || !rec.IsValid() {
		return
	}
	e.base.EmitForNode(ctx, algebraic.Some(rec.NodeID()), func(meta events.EventMeta) (events.Event, error) {
		return events.NewStepEvent(events.StepEventSpec{
			Meta: meta, PlaybookID: algebraic.Some(pbID), StepID: rec.StepID(),
			Status: rec.Status(), Duration: rec.Duration(), Outcome: rec.Outcome(), Message: rec.Message(),
		})
	})
}

func (e *StreamEmitter) EmitEnsureTransition(ctx context.Context, nodeID inventory.NodeID, from, to fsm.EnsurePhase, evs []fsm.EnsureEvent, terminal bool) {
	if !e.Active() || len(evs) == 0 {
		return
	}
	for _, fev := range evs {
		e.base.EmitForNode(ctx, algebraic.Some(nodeID), func(meta events.EventMeta) (events.Event, error) {
			return events.NewEnsureTransitionEvent(meta, from, to, fev, terminal)
		})
	}
}

func (e *StreamEmitter) EmitCompleted(ctx context.Context, startedAt time.Time, outcome execution.ExecutionOutcome, succeeded bool, code, msg string) {
	if e != nil {
		e.base.EmitCompleted(ctx, e.capability, startedAt, outcome, succeeded, code, msg)
	}
}

const maxTransformLineBytes = 64 * 1024

type BoundedCaptureWriter struct {
	ctx       context.Context
	emitter   *StreamEmitter
	kind      events.OutputStreamKind
	limit     uint64
	transform func([]byte) []byte
	mu        sync.Mutex
	pending   []byte
	buf       bytes.Buffer
	total     uint64
	truncated bool
}

func NewBoundedCaptureWriter(ctx context.Context, emitter *StreamEmitter, kind events.OutputStreamKind, limit uint64) *BoundedCaptureWriter {
	return NewBoundedCaptureWriterWithTransform(ctx, emitter, kind, limit, nil)
}

func NewBoundedCaptureWriterWithTransform(
	ctx context.Context,
	emitter *StreamEmitter,
	kind events.OutputStreamKind,
	limit uint64,
	transform func([]byte) []byte,
) *BoundedCaptureWriter {
	return &BoundedCaptureWriter{ctx: ctx, emitter: emitter, kind: kind, limit: limit, transform: transform}
}

func (w *BoundedCaptureWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	var toEmit []byte
	if w.transform == nil {
		toEmit = w.appendCapturedLocked(p)
	} else {
		toEmit = w.appendTransformedLocked(p)
	}
	w.mu.Unlock()
	if len(toEmit) > 0 {
		w.emitter.EmitChunk(w.ctx, w.kind, toEmit)
	}
	return len(p), nil
}

func (w *BoundedCaptureWriter) Flush() {
	if w.transform == nil {
		return
	}
	w.mu.Lock()
	var toEmit []byte
	if len(w.pending) > 0 {
		chunk := w.pending
		w.pending = nil
		toEmit = w.appendCapturedLocked(w.transform(chunk))
	}
	w.mu.Unlock()
	if len(toEmit) > 0 {
		w.emitter.EmitChunk(w.ctx, w.kind, toEmit)
	}
}

func (w *BoundedCaptureWriter) appendTransformedLocked(p []byte) []byte {
	w.pending = append(w.pending, p...)
	var emitBuf []byte
	for {
		nl := bytes.IndexByte(w.pending, '\n')
		if nl < 0 {
			break
		}
		line := w.pending[:nl+1]
		w.pending = w.pending[nl+1:]
		if seg := w.appendCapturedLocked(w.transform(line)); len(seg) > 0 {
			emitBuf = append(emitBuf, seg...)
		}
	}
	if len(w.pending) >= maxTransformLineBytes {
		cut := textcodec.FindCleanDecodeSplit(w.pending)
		head := w.pending[:cut]
		w.pending = append([]byte(nil), w.pending[cut:]...)
		if seg := w.appendCapturedLocked(w.transform(head)); len(seg) > 0 {
			emitBuf = append(emitBuf, seg...)
		}
	}
	if len(w.pending) == 0 {
		w.pending = w.pending[:0]
	}
	return emitBuf
}

func (w *BoundedCaptureWriter) appendCapturedLocked(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	if w.total >= w.limit {
		w.truncated = true
		return nil
	}
	take := min(uint64(len(data)), w.limit-w.total)
	_, _ = w.buf.Write(data[:take])
	w.total += take
	if take < uint64(len(data)) {
		w.truncated = true
	}
	return bytes.Clone(data[:take])
}

func (w *BoundedCaptureWriter) Snapshot() ([]byte, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Clone(w.buf.Bytes()), w.truncated
}
