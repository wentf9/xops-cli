package pool

import (
	"context"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"math"
	"time"
)

type poolEventInput struct {
	traceID      security.TraceID
	opID         algebraic.Option[security.OperationID]
	action       events.PoolEventAction
	planDigest   algebraic.Option[plan.PlanDigest]
	hopDigest    algebraic.Option[plan.HopDigest]
	endpoint     algebraic.Option[netaddr.Endpoint]
	handleKind   algebraic.Option[plan.HandleKindCode]
	handleID     algebraic.Option[plan.HandleID]
	generation   uint64
	activeLeases int
	latency      time.Duration
	detail       string
}

func traceFromContextOrDefault(ctx context.Context, fallback security.TraceID) (security.TraceID, algebraic.Option[security.OperationID]) {
	if tid, oid, ok := trace.TraceFromContext(ctx); ok {
		if !tid.IsValid() {
			tid = fallback
		}
		if oid.IsValid() {
			return tid, algebraic.Some(oid)
		}
		return tid, algebraic.None[security.OperationID]()
	}
	return fallback, algebraic.None[security.OperationID]()
}

func (p *Pool) emitPoolEvent(in poolEventInput) {
	if p == nil || p.bus == nil {
		return
	}
	tid := p.poolTraceID
	if in.traceID.IsValid() {
		tid = in.traceID
	}
	meta, err := events.NewEventMeta(events.EventMetaSpec{
		TraceID: tid, OperationID: in.opID, OccurredAt: p.clock.Now().UTC(),
		Seq: p.eventSeq.Add(1), NodeID: algebraic.None[inventory.NodeID](),
	})
	if err != nil {
		return
	}
	ev, err := events.NewPoolStateEvent(events.PoolStateSpec{
		Meta: meta, Action: in.action, PlanDigest: in.planDigest, HopDigest: in.hopDigest,
		Endpoint: in.endpoint, HandleKind: in.handleKind, HandleID: in.handleID,
		Generation: in.generation, ActiveLeases: clampUint32(in.activeLeases),
		Latency: algebraic.FromStdDuration(max(in.latency, 0)), Detail: in.detail,
	})
	if err != nil {
		return
	}
	_ = p.bus.Publish(ev)
}
func (p *Pool) emitDiagnostic(sev events.Severity, code, msg string) {
	if p == nil || p.bus == nil {
		return
	}
	meta, err := events.NewEventMeta(events.EventMetaSpec{TraceID: p.poolTraceID, OccurredAt: p.clock.Now().UTC(), Seq: p.eventSeq.Add(1)})
	if err != nil {
		return
	}
	if ev, err := events.NewDiagnosticEvent(events.DiagnosticSpec{Meta: meta, Scope: events.DiagnosticScopePool, Severity: sev, Code: code, Message: msg}); err == nil {
		_ = p.bus.Publish(ev)
	}
}
func clampUint32(n int) uint32 {
	if n <= 0 {
		return 0
	}
	if uint64(n) > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(n)
}
