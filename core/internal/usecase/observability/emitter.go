package observability

import (
	"bytes"
	"context"
	"io"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
	"github.com/wentf9/xops-cli/core/ports"
)

type obsEmitter struct {
	base       *opstream.Emitter
	capability security.CapabilityKind
}

func newObsEmitter(stream *events.OperationStream, clock ports.Clock, traceID security.TraceID, opID security.OperationID, nodeID string, capKind security.CapabilityKind) *obsEmitter {
	base := opstream.New(opstream.EmitterSpec{
		Stream: stream, Clock: clock, TraceID: traceID, OperationID: opID, NodeLabel: nodeID, Capability: capKind,
	})
	if base == nil {
		return nil
	}
	return &obsEmitter{base: base, capability: capKind}
}

func (e *obsEmitter) emitStarted(ctx context.Context, action string, planDigest algebraic.Option[plan.PlanDigest], summary string) {
	if e != nil {
		e.base.EmitStarted(ctx, e.capability, toolObservability, action, planDigest, summary)
	}
}

func (e *obsEmitter) emitChunk(ctx context.Context, kind events.OutputStreamKind, data []byte) {
	if e != nil {
		e.base.EmitOutputChunk(ctx, kind, data, outputChunkMaxSize)
	}
}

func (e *obsEmitter) emitMetric(ctx context.Context, name, unit string, value float64, interval algebraic.Duration, labels map[string]string) {
	if e != nil {
		e.base.Emit(ctx, func(m events.EventMeta) (events.Event, error) {
			return events.NewMetricSampleEvent(events.MetricSampleSpec{Meta: m, MetricName: name, Unit: unit, Value: value, Interval: interval, Labels: labels})
		})
	}
}

func (e *obsEmitter) emitCompleted(ctx context.Context, startedAt time.Time, outcome execution.ExecutionOutcome, succeeded bool, code, msg string) {
	if e != nil {
		e.base.EmitCompleted(ctx, e.capability, startedAt, outcome, succeeded, code, msg)
	}
}

type boundedOutputTee struct {
	ctx                   context.Context
	emitter               *obsEmitter
	kind                  events.OutputStreamKind
	mirror                io.Writer
	limit, total          uint64
	onLimit               func()
	mu                    sync.Mutex
	buf                   bytes.Buffer
	truncated, limitFired bool
}

func (w *boundedOutputTee) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	var takeBytes []byte
	var fireLimit func()
	if w.total < w.limit {
		take := min(uint64(len(p)), w.limit-w.total)
		_, _ = w.buf.Write(p[:take])
		w.total += take
		takeBytes = bytes.Clone(p[:take])
		w.truncated = w.truncated || take < uint64(len(p))
	} else {
		w.truncated = true
	}
	if w.total >= w.limit && !w.limitFired && w.onLimit != nil {
		w.limitFired, fireLimit = true, w.onLimit
	}
	w.mu.Unlock()
	if len(takeBytes) > 0 {
		if w.mirror != nil {
			_, _ = w.mirror.Write(takeBytes)
		}
		w.emitter.emitChunk(w.ctx, w.kind, takeBytes)
	}
	if fireLimit != nil {
		fireLimit()
	}
	return len(p), nil
}

func (w *boundedOutputTee) snapshot() ([]byte, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Clone(w.buf.Bytes()), w.truncated
}
