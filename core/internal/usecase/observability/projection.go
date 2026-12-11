package observability

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/observability/internal/obsprobe"
)

//xops:opaque
//xops:failclosed
type Projection struct {
	nursery                       *conc.Nursery
	sub                           *events.SystemSubscription
	maxOps, maxMetrics            int
	mu                            sync.Mutex
	initialized, closed           bool
	gateHalted, hasUnknownOutcome bool
	version, totalEvents, dropped uint64
	activeStreams                 int
	notifyCh                      chan struct{}
	opOrder, metricKeys           []string
	ops                           map[string]*OperationView
	metrics                       map[string]MetricPoint
	logs                          obsprobe.RingBuf[LogEntry]
	diags                         obsprobe.RingBuf[DiagnosticRecord]
	poolEvents                    obsprobe.RingBuf[PoolRecord]
	closeOnce                     sync.Once
}

func NewProjection(ctx context.Context, cfg ProjectionConfig) (*Projection, error) {
	if ctx == nil {
		return nil, ErrNilContext
	}
	if cfg.SystemBus != nil && cfg.SystemBus.IsClosed() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "SystemBus"))
	}
	busBuf, maxLogs, maxDiags, maxPool, maxOps, maxMet, err := normalizeProjectionCaps(cfg)
	if err != nil {
		return nil, err
	}
	nursery, err := conc.NewNursery(ctx)
	if err != nil {
		return nil, err
	}
	var sub *events.SystemSubscription
	if cfg.SystemBus != nil {
		if sub, err = cfg.SystemBus.SubscribeWithBuffer(busBuf); err != nil {
			_ = nursery.Close()
			return nil, err
		}
	}
	p := &Projection{
		nursery: nursery, sub: sub, maxOps: maxOps, maxMetrics: maxMet, initialized: true, notifyCh: make(chan struct{}),
		ops: make(map[string]*OperationView, min(maxOps, 64)), metrics: make(map[string]MetricPoint, min(maxMet, 64)),
		logs: obsprobe.NewRingBuf[LogEntry](maxLogs), diags: obsprobe.NewRingBuf[DiagnosticRecord](maxDiags), poolEvents: obsprobe.NewRingBuf[PoolRecord](maxPool),
	}
	if sub != nil {
		if err := nursery.Go(func(wCtx context.Context) error { p.consumeSystemBus(wCtx, sub); return nil }); err != nil {
			sub.Close()
			_ = nursery.Close()
			return nil, err
		}
	}
	return p, nil
}
func normalizeProjectionCaps(cfg ProjectionConfig) (busBuf, maxLogs, maxDiags, maxPool, maxOps, maxMet int, err error) {
	busBuf = cmp.Or(cfg.BusBuffer, 128)
	maxLogs = cmp.Or(cfg.MaxLogEntries, 512)
	maxDiags = cmp.Or(cfg.MaxDiagnostics, 256)
	maxPool = cmp.Or(cfg.MaxPoolEvents, 256)
	maxOps = cmp.Or(cfg.MaxOperations, 256)
	maxMet = cmp.Or(cfg.MaxMetrics, 512)
	for _, n := range [...]int{busBuf, maxLogs, maxDiags, maxPool, maxOps, maxMet} {
		if n < 1 || n > maxProjectionBufferCap {
			return 0, 0, 0, 0, 0, 0, domi18n.EF(
				ErrInvalidConfig,
				domi18n.KeyCommonFieldRange,
				domi18n.Str("field", "projection_buffer"),
				domi18n.Int("value", n),
				domi18n.Int("min", 1),
				domi18n.Int("max", maxProjectionBufferCap),
			)
		}
	}
	return busBuf, maxLogs, maxDiags, maxPool, maxOps, maxMet, nil
}

func (p *Projection) AttachOperationStream(stream *events.OperationStream) error {
	if p == nil || !p.initialized {
		return ErrProjectionClosed
	}
	if stream == nil {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldNil, domi18n.Str("field", "OperationStream"))
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return ErrProjectionClosed
	}
	p.activeStreams++
	p.bumpLocked()
	p.mu.Unlock()
	if err := p.nursery.Go(func(wCtx context.Context) error {
		defer p.onStreamDetached()
		for ev, ok, err := stream.Next(wCtx); err == nil && ok; ev, ok, err = stream.Next(wCtx) {
			_ = p.ApplyEvent(ev)
		}
		return nil
	}); err != nil {
		p.onStreamDetached()
		return err
	}
	return nil
}
func (p *Projection) onStreamDetached() {
	p.mu.Lock()
	p.activeStreams = max(p.activeStreams-1, 0)
	p.bumpLocked()
	p.mu.Unlock()
}
func (p *Projection) consumeSystemBus(ctx context.Context, sub *events.SystemSubscription) {
	for {
		ev, ok, err := sub.Next(ctx)
		if delta := sub.DrainDroppedDelta(); delta > 0 {
			p.mu.Lock()
			p.dropped += delta
			p.bumpLocked()
			p.mu.Unlock()
		}
		if err != nil || !ok {
			return
		}
		_ = p.ApplyEvent(ev)
	}
}

func (p *Projection) ApplyEvent(ev events.Event) error {
	if p == nil || !p.initialized {
		return ErrProjectionClosed
	}
	if ev == nil || !ev.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "event"))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return ErrProjectionClosed
	}
	if err := p.applyEventLocked(ev); err != nil {
		return err
	}
	p.totalEvents++
	p.bumpLocked()
	return nil
}

func (p *Projection) applyEventLocked(ev events.Event) error {
	switch v := ev.(type) {
	case *events.OperationStartedEvent:
		op := p.ensureOpLocked(v.Meta())
		op.Tool, op.Action, op.Summary = v.Tool(), v.Action(), v.Summary()
	case *events.OperationCompletedEvent:
		p.applyOpCompletedLocked(v)
	case *events.OutputChunkEvent:
		m := v.Meta()
		p.logs.Push(LogEntry{
			TraceID:     m.TraceID().String(),
			OperationID: optStringer(m.OperationID()),
			NodeID:      optStringer(m.NodeID()),
			Stream:      v.Stream(),
			ChunkIndex:  v.ChunkIndex(),
			Data:        string(v.Data()),
			Truncated:   v.Truncated(),
			OccurredAt:  m.OccurredAt(),
		})
	case *events.StepEvent:
		p.applyStepLocked(v)
	case *events.FSMTransitionEvent:
		op := p.ensureOpLocked(v.Meta())
		op.LastCode, op.LastMessage = v.EventName(), fmt.Sprintf("%s:%s->%s", v.Machine(), v.FromState(), v.ToState())
	case *events.ApprovalChallengeEvent:
		op := p.ensureOpLocked(v.Meta())
		op.LastCode, op.LastMessage = "approval_challenge", v.Reason()
	case *events.TransferProgressEvent:
		op := p.ensureOpLocked(v.Meta())
		op.LastCode, op.LastMessage = "transfer_progress", fmt.Sprintf("%s %d/%d", v.Stage(), v.BytesTransferred(), v.TotalBytes())
	case *events.MetricSampleEvent:
		p.applyMetricSampleLocked(v)
	case *events.AuditRecordEvent:
		p.gateHalted = p.gateHalted || v.Stage() == events.AuditStageHalted
		p.hasUnknownOutcome = p.hasUnknownOutcome || isOptUnknownOutcome(v.Outcome())
	case *events.PoolStateEvent:
		p.gateHalted = p.gateHalted || v.Action() == events.PoolActionGateHalted
		p.poolEvents.Push(PoolRecord{
			Action:       v.Action(),
			Endpoint:     optStringer(v.Endpoint()),
			ActiveLeases: v.ActiveLeases(),
			Latency:      v.Latency(),
			Detail:       v.Detail(),
			OccurredAt:   v.Meta().OccurredAt(),
		})
	case *events.DiagnosticEvent:
		p.gateHalted = p.gateHalted || v.Code() == "gate_halted"
		p.diags.Push(DiagnosticRecord{Scope: v.Scope(), Severity: v.Severity(), Code: v.Code(), Message: v.Message(), Attrs: v.Attrs(), OccurredAt: v.Meta().OccurredAt()})
	case *events.BusDroppedEvent:
		p.dropped += v.DroppedDelta()
	default:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "event_type"), domi18n.BoundStr("value", fmt.Sprintf("%T", ev)))
	}
	return nil
}

func isOptUnknownOutcome(opt algebraic.Option[execution.ExecutionOutcome]) bool {
	out, ok := opt.Get()
	return ok && out != nil && out.Kind() == execution.OutcomeKindUnknown
}

func (p *Projection) ensureOpLocked(meta events.EventMeta) *OperationView {
	opID := optStringer(meta.OperationID())
	if opID == "" {
		opID = meta.TraceID().String()
	}
	if existing, ok := p.ops[opID]; ok {
		existing.UpdatedAt = meta.OccurredAt()
		if existing.NodeID == "" {
			existing.NodeID = optStringer(meta.NodeID())
		}
		return existing
	}
	if len(p.opOrder) >= p.maxOps {
		delete(p.ops, p.opOrder[0])
		p.opOrder = p.opOrder[1:]
	}
	view := &OperationView{OperationID: opID, TraceID: meta.TraceID().String(), NodeID: optStringer(meta.NodeID()), UpdatedAt: meta.OccurredAt()}
	p.ops[opID], p.opOrder = view, append(p.opOrder, opID)
	return view
}

func (p *Projection) applyOpCompletedLocked(v *events.OperationCompletedEvent) {
	op := p.ensureOpLocked(v.Meta())
	op.Completed, op.Succeeded, op.Duration, op.LastCode, op.LastMessage = true, v.Succeeded(), v.Duration(), v.Code(), v.Message()
	if isOptUnknownOutcome(v.Outcome()) {
		op.Unknown, p.hasUnknownOutcome = true, true
	}
}
func (p *Projection) applyStepLocked(v *events.StepEvent) {
	op := p.ensureOpLocked(v.Meta())
	op.LastStepID, op.LastStepStat, op.LastMessage = v.StepID().String(), v.Status().String(), v.Message()
	if isOptUnknownOutcome(v.Outcome()) {
		op.Unknown, p.hasUnknownOutcome = true, true
	}
}
func (p *Projection) applyMetricSampleLocked(v *events.MetricSampleEvent) {
	key := v.CoalesceKey()
	if _, exists := p.metrics[key]; !exists {
		if len(p.metricKeys) >= p.maxMetrics {
			delete(p.metrics, p.metricKeys[0])
			p.metricKeys = p.metricKeys[1:]
		}
		p.metricKeys = append(p.metricKeys, key)
	}
	p.metrics[key] = MetricPoint{
		Key: key, NodeID: optStringer(v.Meta().NodeID()), Name: v.MetricName(), Unit: v.Unit(),
		Value: v.Value(), Interval: v.Interval(), Labels: v.Labels(), OccurredAt: v.Meta().OccurredAt(),
	}
}
func optStringer[T interface{ String() string }](o algebraic.Option[T]) string {
	if v, ok := o.Get(); ok {
		return v.String()
	}
	return ""
}

func (p *Projection) wakeLocked() { close(p.notifyCh); p.notifyCh = make(chan struct{}) }
func (p *Projection) bumpLocked() { p.version++; p.wakeLocked() }

func (p *Projection) Snapshot() ProjectionSnapshot {
	if p == nil || !p.initialized {
		return ProjectionSnapshot{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snapshotLocked()
}
func (p *Projection) snapshotLocked() ProjectionSnapshot {
	ops := make([]OperationView, 0, len(p.opOrder))
	for _, id := range p.opOrder {
		if v, ok := p.ops[id]; ok {
			ops = append(ops, *v)
		}
	}
	mets := make([]MetricPoint, 0, len(p.metrics))
	for _, m := range p.metrics {
		m.Labels = maps.Clone(m.Labels)
		mets = append(mets, m)
	}
	slices.SortFunc(mets, func(a, b MetricPoint) int { return cmp.Compare(a.Key, b.Key) })
	return ProjectionSnapshot{
		wire: projectionSnapshotWire{
			Version:           p.version,
			TotalEvents:       p.totalEvents,
			DroppedEvents:     p.dropped,
			GateHalted:        p.gateHalted,
			HasUnknownOutcome: p.hasUnknownOutcome,
			ActiveStreams:     p.activeStreams,
			Operations:        ops,
			Metrics:           mets,
			Logs:              p.logs.Snapshot(),
			Diagnostics:       p.diags.Snapshot(),
			PoolEvents:        p.poolEvents.Snapshot(),
		},
		valid: true,
	}
}

func (p *Projection) WaitUpdate(ctx context.Context, sinceVersion uint64) (ProjectionSnapshot, error) {
	if p == nil || !p.initialized {
		return ProjectionSnapshot{}, ErrProjectionClosed
	}
	if ctx == nil {
		return ProjectionSnapshot{}, ErrNilContext
	}
	for {
		p.mu.Lock()
		if p.version > sinceVersion || p.closed {
			snap, closed := p.snapshotLocked(), p.version <= sinceVersion && p.closed
			p.mu.Unlock()
			if closed {
				return snap, ErrProjectionClosed
			}
			return snap, nil
		}
		waitCh := p.notifyCh
		p.mu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
			return ProjectionSnapshot{}, ctx.Err()
		}
	}
}

func (p *Projection) Close() error {
	if p == nil || !p.initialized {
		return nil
	}
	var closeErr error
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		p.wakeLocked()
		p.mu.Unlock()
		if p.sub != nil {
			p.sub.Close()
		}
		p.nursery.Cancel(ErrProjectionClosed)
		closeErr = p.nursery.Close()
	})
	return closeErr
}
