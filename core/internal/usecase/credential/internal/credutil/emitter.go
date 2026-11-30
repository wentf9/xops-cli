package credutil

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

// TerminalEventEmitTimeout 是终态事件在有界非取消上下文中发射的最长等待时间。
const TerminalEventEmitTimeout = 50 * time.Millisecond

// OpErrorClassifier 将用例终态错误映射为稳定的规范错误码（由父包 credential 注入其哨兵分类表）。
type OpErrorClassifier func(tool string, err error) string

// OpEmitter 封装单次用例操作向可选 OperationStream 发射生命周期与状态机转移事件的共享辅助器（供 credential 与 inventory 复用）。
type OpEmitter struct {
	stream   *events.OperationStream
	clock    ports.Clock
	tool     string
	traceID  security.TraceID
	opID     security.OperationID
	nodeID   algebraic.Option[inventory.NodeID]
	classify OpErrorClassifier
	seq      atomic.Uint64
}

// NewOpEmitter 构造绑定单次操作标识的 OpEmitter；若 stream 或 clock 为 nil 则返回 nil（全部方法安全空操作）。
// tool 须为调用方已解析的最终工具名；classify 用于终态失败事件的错误码分类。
func NewOpEmitter(
	stream *events.OperationStream,
	clock ports.Clock,
	tool string,
	traceID security.TraceID,
	opID security.OperationID,
	nodeLabel string,
	classify OpErrorClassifier,
) *OpEmitter {
	if stream == nil || clock == nil {
		return nil
	}
	if classify == nil {
		classify = defaultOpErrorClassifier
	}
	var nodeOpt algebraic.Option[inventory.NodeID]
	if nid, err := inventory.ParseNodeID(nodeLabel); err == nil {
		nodeOpt = algebraic.Some(nid)
	}
	return &OpEmitter{
		stream:   stream,
		clock:    clock,
		tool:     tool,
		traceID:  traceID,
		opID:     opID,
		nodeID:   nodeOpt,
		classify: classify,
	}
}

func defaultOpErrorClassifier(string, error) string { return "operation_error" }

func (e *OpEmitter) active() bool { return e != nil && e.stream != nil && !e.stream.IsClosed() }

// Emit 在事件流未关闭时生成单调递增序号的 EventMeta，同步调用 build 构造事件并发送至 OperationStream（build 绝不逃逸）。
//
//xops:syncclosure
func (e *OpEmitter) Emit(ctx context.Context, build func(events.EventMeta) (events.Event, error)) {
	if !e.active() {
		return
	}
	meta, err := events.NewEventMeta(events.EventMetaSpec{
		TraceID:     e.traceID,
		OperationID: algebraic.Some(e.opID),
		OccurredAt:  e.clock.Now().UTC().Round(0),
		Seq:         e.seq.Add(1),
		NodeID:      e.nodeID,
	})
	if err != nil {
		return
	}
	if ev, evErr := build(meta); evErr == nil {
		_ = e.stream.Emit(ctx, ev)
	}
}

// EmitStarted 发射操作启动事件 *events.OperationStartedEvent。
func (e *OpEmitter) EmitStarted(ctx context.Context, capKind security.CapabilityKind, action, summary string) {
	e.Emit(ctx, func(meta events.EventMeta) (events.Event, error) {
		return events.NewOperationStartedEvent(events.OperationStartedSpec{
			Meta: meta, Capability: capKind, Tool: e.tool, Action: action, Summary: summary,
		})
	})
}

// EmitVaultSagaEvents 逐条发射 VaultSagaFSM 领域转移事件。
func (e *OpEmitter) EmitVaultSagaEvents(ctx context.Context, from, to fsm.VaultSagaStateKind, evs []fsm.VaultSagaEvent, terminal bool) {
	for _, fev := range evs {
		e.Emit(ctx, func(meta events.EventMeta) (events.Event, error) {
			return events.NewVaultSagaTransitionEvent(meta, from, to, fev, terminal)
		})
	}
}

// EmitCompleted 在有界非取消上下文中发射终态 *events.OperationCompletedEvent（携带可选 OutcomeUnknown）。
func (e *OpEmitter) EmitCompleted(
	ctx context.Context,
	capKind security.CapabilityKind,
	startedAt time.Time,
	outcome algebraic.Option[execution.ExecutionOutcome],
	finalErr error,
) {
	if !e.active() {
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
	e.emitTerminal(ctx, capKind, startedAt, outcome, finalErr == nil, code, msg)
}

// EmitFinal 统一在 defer 中按 returnedNormally 发射正常完成或 panic 失败终态事件（nil emitter 安全空操作）。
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

// EmitPanicked 在回调发生 panic 尚未正常返回时发射失败终态事件（Succeeded=false, Code="panic"），避免误发成功事件。
func (e *OpEmitter) EmitPanicked(
	ctx context.Context,
	capKind security.CapabilityKind,
	startedAt time.Time,
	outcome algebraic.Option[execution.ExecutionOutcome],
	msg string,
) {
	if msg == "" {
		msg = "operation panicked"
	}
	e.emitTerminal(ctx, capKind, startedAt, outcome, false, "panic", msg)
}

func (e *OpEmitter) emitTerminal(
	ctx context.Context,
	capKind security.CapabilityKind,
	startedAt time.Time,
	outcome algebraic.Option[execution.ExecutionOutcome],
	succeeded bool,
	code, msg string,
) {
	if !e.active() {
		return
	}
	emitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), TerminalEventEmitTimeout)
	defer cancel()
	e.Emit(emitCtx, func(meta events.EventMeta) (events.Event, error) {
		return events.NewOperationCompletedEvent(events.OperationCompletedSpec{
			Meta:       meta,
			Capability: capKind,
			Duration:   algebraic.FromStdDuration(max(e.clock.Since(startedAt), 0)),
			Outcome:    outcome,
			Succeeded:  succeeded,
			Code:       code,
			Message:    msg,
		})
	})
}
