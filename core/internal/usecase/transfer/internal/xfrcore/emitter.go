package xfrcore

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

// Emitter 封装受权传输向可选 OperationStream 发射结构化事件的逻辑；stream 为 nil 时静默空转（nil *Emitter 全部方法均安全空转）。
type Emitter struct {
	stream     *events.OperationStream
	clock      ports.Clock
	traceID    security.TraceID
	opID       security.OperationID
	capability security.CapabilityKind
	nodeID     algebraic.Option[inventory.NodeID]
	seq        atomic.Uint64
}

// NewEmitter 构造绑定受权追踪/操作标识的事件发射器；stream 为 nil 时返回 nil 发射器。
// 当 stream 已绑定有效的 TraceID/OperationID（例如批量逐节点独立事件流）时，优先对齐流自身标识防 ErrOperationMismatch。
func NewEmitter(stream *events.OperationStream, clock ports.Clock, traceID security.TraceID, opID security.OperationID, capKind security.CapabilityKind, nodeLabel string) *Emitter {
	if stream == nil {
		return nil
	}
	if stream.TraceID().IsValid() && stream.OperationID().IsValid() {
		traceID, opID = stream.TraceID(), stream.OperationID()
	}
	nid, err := inventory.ParseNodeID(nodeLabel)
	return &Emitter{stream: stream, clock: clock, traceID: traceID, opID: opID, capability: capKind, nodeID: PickIf(err == nil, algebraic.Some(nid), algebraic.None[inventory.NodeID]())}
}

// EmitBuilt 以单调递增序号构造事件元信息并同步调用 build 生成事件后尽力发射（build 绝不逃逸）。
//
//xops:syncclosure
func (e *Emitter) EmitBuilt(ctx context.Context, build func(events.EventMeta) (events.Event, error)) {
	if e == nil || e.stream == nil || e.stream.IsClosed() {
		return
	}
	if meta, e1 := events.NewEventMeta(events.EventMetaSpec{TraceID: e.traceID, OperationID: algebraic.Some(e.opID), OccurredAt: e.clock.Now().UTC().Round(0), Seq: e.seq.Add(1), NodeID: e.nodeID}); e1 == nil {
		if ev, e2 := build(meta); e2 == nil && ev != nil {
			_ = e.stream.Emit(ctx, ev)
		}
	}
}

// EmitProgress 发射传输进度事件（已传字节截断至总量，速率溢出饱和至 MaxUint64）。
func (e *Emitter) EmitProgress(ctx context.Context, transferID security.OperationID, dir fsm.TransferDirection, transferred, total, chunks uint64, startedAt time.Time, stage string) {
	if e == nil || !transferID.IsValid() || !dir.IsValid() {
		return
	}
	transferred, elapsed, rate := PickIf(total > 0 && transferred > total, total, transferred), max(e.clock.Since(startedAt), 0), uint64(0)
	if elapsed > 0 && transferred > 0 {
		rateF := float64(transferred) / elapsed.Seconds()
		rate = PickIf(rateF >= float64(math.MaxUint64) || math.IsInf(rateF, 0) || math.IsNaN(rateF), uint64(math.MaxUint64), uint64(rateF))
	}
	e.EmitBuilt(ctx, func(m events.EventMeta) (events.Event, error) {
		return events.NewTransferProgressEvent(events.TransferProgressSpec{Meta: m, TransferID: transferID, Direction: dir, BytesTransferred: transferred, TotalBytes: total, ChunksCompleted: chunks, Elapsed: algebraic.FromStdDuration(elapsed), RateBytesPerSec: rate, Stage: stage})
	})
}

// EmitFSMTransitions 为 TransferFSM 单步迁移产生的每个事件发射一条状态迁移事件。
func (e *Emitter) EmitFSMTransitions(ctx context.Context, from fsm.TransferStateKind, to fsm.TransferState, evs []fsm.TransferEvent) {
	if e == nil || to == nil || !to.IsValid() {
		return
	}
	for _, ev := range evs {
		e.EmitBuilt(ctx, func(m events.EventMeta) (events.Event, error) {
			return events.NewTransferTransitionEvent(m, from, to.Kind(), ev, to.IsTerminal())
		})
	}
}

// EmitCompleted 在脱离调用方取消的有界超时内发射 OperationCompleted 终态事件（UncertainCommit 映射为 OutcomeUnknown）。
func (e *Emitter) EmitCompleted(ctx context.Context, startedAt time.Time, finalErr error) {
	if e == nil {
		return
	}
	code, msg := PickIf(finalErr != nil, ClassifyErrorCode(finalErr), ""), PickIf(finalErr != nil, ErrText(finalErr), "completed")
	var outcomeOpt algebraic.Option[execution.ExecutionOutcome]
	if errors.Is(finalErr, ErrUncertainCommit) {
		if unk, uErr := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, code, msg); uErr == nil {
			outcomeOpt = algebraic.Some[execution.ExecutionOutcome](unk)
		}
	}
	emitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), TerminalEventEmitTimeout)
	defer cancel()
	e.EmitBuilt(emitCtx, func(m events.EventMeta) (events.Event, error) {
		return events.NewOperationCompletedEvent(events.OperationCompletedSpec{Meta: m, Capability: e.capability, Duration: algebraic.FromStdDuration(max(e.clock.Since(startedAt), 0)), Outcome: outcomeOpt, Succeeded: finalErr == nil, Code: code, Message: msg})
	})
}

// ClassifyErrorCode 将传输错误映射为稳定的规范英文错误码。
func ClassifyErrorCode(err error) string {
	for _, m := range [...]struct {
		t error
		c string
	}{
		{ErrUncertainCommit, "uncertain_commit"},
		{ErrCorruptJournal, "corrupt_journal"},
		{ports.ErrRemoteAnchorMismatch, "remote_anchor_mismatch"},
		{ErrPatchConflict, "patch_conflict"},
		{ports.ErrAuditPostWrite, "audit_post_write_failed"},
		{gate.ErrGateHalted, "gate_halted"},
		{gate.ErrScopeEscalated, "scope_escalated"},
		{gate.ErrOperationPanicked, "operation_panicked"},
	} {
		if errors.Is(err, m.t) {
			return m.c
		}
	}
	return "transfer_error"
}

// ReportUnknownOutcome 向受权凭据尽力上报 OutcomeUnknown（传输链路丢失阶段）。
func ReportUnknownOutcome(
	//xops:borrowed
	auth gate.Authorized[security.CapTransfer],
	code, reason string,
) {
	if out, err := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, code, reason); err == nil {
		_ = auth.ReportOutcome(out)
	}
}

// HandleTable 维护 TransferID 到活跃受管传输句柄的互斥映射，供 Service 及其 MCP 沙箱视图共享。
type HandleTable struct {
	mu    sync.Mutex
	items map[security.OperationID]plan.ManagedHandle[plan.KindTransfer]
}

// NewHandleTable 构造空的活跃受管句柄表。
func NewHandleTable() *HandleTable {
	return &HandleTable{items: map[security.OperationID]plan.ManagedHandle[plan.KindTransfer]{}}
}

// Get 查询 TransferID 对应的活跃句柄。
func (t *HandleTable) Get(tid security.OperationID) (plan.ManagedHandle[plan.KindTransfer], bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	h, ok := t.items[tid]
	return h, ok
}

// TryPut 仅当 TransferID 尚无活跃句柄时原子登记，返回是否登记成功。
func (t *HandleTable) TryPut(tid security.OperationID, h plan.ManagedHandle[plan.KindTransfer]) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, dup := t.items[tid]; dup {
		return false
	}
	t.items[tid] = h
	return true
}

// Drop 仅当当前登记句柄与 h 相等时移除，避免误删新世代句柄。
func (t *HandleTable) Drop(tid security.OperationID, h plan.ManagedHandle[plan.KindTransfer]) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if cur, ok := t.items[tid]; ok && cur.Equal(h) {
		delete(t.items, tid)
	}
}
