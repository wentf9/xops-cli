package autoplan

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

// CloseStream 在流非空时关闭指定 OperationStream 以确保确定性 EOF。
func CloseStream(st *events.OperationStream) {
	if st != nil {
		st.Close()
	}
}

// CloseAllStreams 闭合聚合流与全部预绑定节点流。
func CloseAllStreams(batchStream *events.OperationStream, nodeStreams map[inventory.NodeID]*events.OperationStream) {
	CloseStream(batchStream)
	for _, st := range nodeStreams {
		CloseStream(st)
	}
}

// StreamEmitter 封装向隔离 OperationStream 发射强类型事件与有界终态事件的并发安全辅助器。
type StreamEmitter struct {
	stream                    *events.OperationStream
	clock                     ports.Clock
	traceID                   security.TraceID
	opID                      security.OperationID
	nodeID                    algebraic.Option[inventory.NodeID]
	capability                security.CapabilityKind
	seq, stdoutSeq, stderrSeq atomic.Uint64
}

// NewStreamEmitter 创建自动化事件发射器；当流已绑定独立 TraceID/OperationID 时以流绑定标识为准。
func NewStreamEmitter(stream *events.OperationStream, clock ports.Clock, traceID security.TraceID, opID security.OperationID, nodeID algebraic.Option[inventory.NodeID], capKind security.CapabilityKind) *StreamEmitter {
	if stream == nil || clock == nil {
		return nil
	}
	if stream.TraceID().IsValid() && stream.OperationID().IsValid() {
		traceID, opID = stream.TraceID(), stream.OperationID()
	}
	return &StreamEmitter{stream: stream, clock: clock, traceID: traceID, opID: opID, nodeID: nodeID, capability: capKind}
}

// Active 返回发射器是否绑定了未关闭的 OperationStream。
func (e *StreamEmitter) Active() bool { return e != nil && e.stream != nil && !e.stream.IsClosed() }

func (e *StreamEmitter) nextMeta(nodeOpt algebraic.Option[inventory.NodeID]) (events.EventMeta, error) {
	if !e.Active() {
		return ZeroVal[events.EventMeta](), ports.ErrClosed
	}
	return events.NewEventMeta(events.EventMetaSpec{
		TraceID: e.traceID, OperationID: algebraic.Some(e.opID),
		OccurredAt: e.clock.Now().UTC().Round(0), Seq: e.seq.Add(1), NodeID: nodeOpt,
	})
}

// EmitStarted 发射自动化操作启动事件。
func (e *StreamEmitter) EmitStarted(ctx context.Context, action string, planDigest algebraic.Option[plan.PlanDigest], summary string) {
	if !e.Active() {
		return
	}
	meta, err := e.nextMeta(e.nodeID)
	if err != nil {
		return
	}
	ev, err := events.NewOperationStartedEvent(events.OperationStartedSpec{
		Meta: meta, Capability: e.capability, Tool: ToolAutomation,
		Action: action, PlanDigest: planDigest, Summary: summary,
	})
	if err == nil {
		_ = e.stream.Emit(ctx, ev)
	}
}

// EmitChunk 按上限切片并推送 stdout/stderr 输出块事件。
func (e *StreamEmitter) EmitChunk(ctx context.Context, kind events.OutputStreamKind, data []byte) {
	if len(data) == 0 || !e.Active() {
		return
	}
	counter := PickIf(kind == events.OutputStreamStderr, &e.stderrSeq, &e.stdoutSeq)
	for off := 0; off < len(data); off += OutputChunkMaxSize {
		meta, err := e.nextMeta(e.nodeID)
		if err != nil {
			return
		}
		ev, err := events.NewOutputChunkEvent(events.OutputChunkSpec{
			Meta: meta, Stream: kind, ChunkIndex: counter.Add(1) - 1,
			Data: data[off:min(off+OutputChunkMaxSize, len(data))],
		})
		if err != nil || e.stream.Emit(ctx, ev) != nil {
			return
		}
	}
}

// EmitStep 发射 Playbook 单步执行结果事件。
func (e *StreamEmitter) EmitStep(ctx context.Context, pbID playbook.PlaybookID, rec playbook.StepExecutionRecord) {
	if !e.Active() || !rec.IsValid() {
		return
	}
	meta, err := e.nextMeta(algebraic.Some(rec.NodeID()))
	if err != nil {
		return
	}
	ev, err := events.NewStepEvent(events.StepEventSpec{
		Meta: meta, PlaybookID: algebraic.Some(pbID), StepID: rec.StepID(),
		Status: rec.Status(), Duration: rec.Duration(), Outcome: rec.Outcome(), Message: rec.Message(),
	})
	if err == nil {
		_ = e.stream.Emit(ctx, ev)
	}
}

// EmitEnsureTransition 发射 EnsureFSM 状态机跃迁事件。
func (e *StreamEmitter) EmitEnsureTransition(ctx context.Context, nodeID inventory.NodeID, from, to fsm.EnsurePhase, evs []fsm.EnsureEvent, terminal bool) {
	if !e.Active() || len(evs) == 0 {
		return
	}
	for _, fev := range evs {
		meta, err := e.nextMeta(algebraic.Some(nodeID))
		if err != nil {
			return
		}
		if trEv, tErr := events.NewEnsureTransitionEvent(meta, from, to, fev, terminal); tErr == nil {
			_ = e.stream.Emit(ctx, trEv)
		}
	}
}

// EmitCompleted 在有界宽限内发射操作终态完成事件并维持跨字段一致性不变量。
func (e *StreamEmitter) EmitCompleted(ctx context.Context, startedAt time.Time, outcome execution.ExecutionOutcome, succeeded bool, code, msg string) {
	if !e.Active() {
		return
	}
	meta, err := e.nextMeta(e.nodeID)
	if err != nil {
		return
	}
	outOpt, finalOK, finalCode := normalizeCompletedFields(outcome, succeeded, code)
	ev, err := events.NewOperationCompletedEvent(events.OperationCompletedSpec{
		Meta: meta, Capability: e.capability,
		Duration: algebraic.FromStdDuration(max(e.clock.Since(startedAt), 0)),
		Outcome:  outOpt, Succeeded: finalOK, Code: finalCode, Message: msg,
	})
	if err != nil {
		return
	}
	emitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), TerminalEventTimeout)
	defer cancel()
	_ = e.stream.Emit(emitCtx, ev)
}

func normalizeCompletedFields(outcome execution.ExecutionOutcome, succeeded bool, code string) (algebraic.Option[execution.ExecutionOutcome], bool, string) {
	if outcome == nil || !outcome.IsValid() {
		return algebraic.None[execution.ExecutionOutcome](), succeeded, sanitizeEventCode(code)
	}
	switch v := outcome.(type) {
	case *execution.OutcomeUnknown:
		return algebraic.Some(outcome), false, sanitizeEventCode(PickIf(code != "", code, v.Code()))
	case *execution.OutcomeNotStarted:
		return algebraic.Some(outcome), false, sanitizeEventCode(PickIf(code != "", code, v.Code()))
	case *execution.OutcomeCompleted:
		if v.Succeeded() && !succeeded {
			// 远端退出 0 但存在后置故障（如审计/落盘错）：剥离 outcome 以严格维持 completedOutcomeConsistent。
			return algebraic.None[execution.ExecutionOutcome](), false, sanitizeEventCode(code)
		}
		return algebraic.Some(outcome), v.Succeeded(), sanitizeEventCode(code)
	default:
		return algebraic.None[execution.ExecutionOutcome](), false, "invalid_outcome"
	}
}

func sanitizeEventCode(raw string) string {
	if raw == "" || len(raw) > 64 {
		return ""
	}
	for i := range len(raw) {
		if raw[i] < 0x21 || raw[i] > 0x7E {
			return ""
		}
	}
	return raw
}

// BoundedCaptureWriter 在限流字节上限内同时捕获输出并向隔离 OperationStream 实时流式推送 OutputChunkEvent。
type BoundedCaptureWriter struct {
	ctx       context.Context
	emitter   *StreamEmitter
	kind      events.OutputStreamKind
	limit     uint64
	mu        sync.Mutex
	buf       bytes.Buffer
	total     uint64
	truncated bool
}

// NewBoundedCaptureWriter 创建带字节上限捕获与流推送能力的写入器。
func NewBoundedCaptureWriter(ctx context.Context, emitter *StreamEmitter, kind events.OutputStreamKind, limit uint64) *BoundedCaptureWriter {
	return &BoundedCaptureWriter{ctx: ctx, emitter: emitter, kind: kind, limit: limit}
}

// Write 将字节写入有界缓存并实时流式推送未截断片段。
func (w *BoundedCaptureWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	var toEmit []byte
	if w.total < w.limit {
		take := min(uint64(len(p)), w.limit-w.total)
		_, _ = w.buf.Write(p[:take])
		w.total += take
		toEmit = bytes.Clone(p[:take])
		if take < uint64(len(p)) {
			w.truncated = true
		}
	} else {
		w.truncated = true
	}
	w.mu.Unlock()
	if len(toEmit) > 0 {
		w.emitter.EmitChunk(w.ctx, w.kind, toEmit)
	}
	return len(p), nil
}

// Snapshot 返回已捕获输出的深拷贝与截断标志。
func (w *BoundedCaptureWriter) Snapshot() ([]byte, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Clone(w.buf.Bytes()), w.truncated
}
