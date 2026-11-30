package tuiview

import (
	"fmt"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ProjectionView 是从 engine.ProjectionSnapshot 解包得到的纯值投影视图，
// 使状态折叠、去重同步与无头多轮测试共用同一不可变数据结构。
type ProjectionView struct {
	Valid             bool
	Version           uint64
	TotalEvents       uint64
	DroppedEvents     uint64
	GateHalted        bool
	HasUnknownOutcome bool
	ActiveStreams     int
	Operations        []engine.OperationView
	Metrics           []engine.MetricPoint
	Logs              []engine.LogEntry
	Diagnostics       []engine.DiagnosticRecord
	PoolEvents        []engine.PoolRecord
}

// EventProjectedMsg 封装由核心封闭 events.Event 直接投影得到的强类型 TUI 消息。
type EventProjectedMsg struct {
	Kind        events.EventKind
	TraceID     string
	OperationID string
	NodeID      string
	OccurredAt  time.Time
	Operation   *engine.OperationView
	Metric      *engine.MetricPoint
	Log         *engine.LogEntry
	Diagnostic  *engine.DiagnosticRecord
	Pool        *engine.PoolRecord
	Dropped     uint64
	GateHalted  bool
	UnknownOut  bool
}

// ProjectionViewFromSnapshot 将不可变 engine.ProjectionSnapshot 解包为纯值 ProjectionView；零值或无效快照返回 Valid=false。
func ProjectionViewFromSnapshot(snap engine.ProjectionSnapshot) ProjectionView {
	if !snap.IsValid() {
		return ProjectionView{}
	}
	return ProjectionView{
		Valid:             true,
		Version:           snap.Version(),
		TotalEvents:       snap.TotalEvents(),
		DroppedEvents:     snap.DroppedEvents(),
		GateHalted:        snap.GateHalted(),
		HasUnknownOutcome: snap.HasUnknownOutcome(),
		ActiveStreams:     snap.ActiveStreams(),
		Operations:        snap.Operations(),
		Metrics:           snap.Metrics(),
		Logs:              snap.Logs(),
		Diagnostics:       snap.Diagnostics(),
		PoolEvents:        snap.PoolEvents(),
	}
}

// ProjectEvent 穷尽匹配全部 12 类封闭 core/events.Event 变体并投影为强类型 EventProjectedMsg；
// 对 nil、无效事件或未知变体严格失败关闭返回 errInvalidEvent（满足 xopsvet/sumexhaust）。
func ProjectEvent(ev events.Event, errInvalidEvent error) (tea.Msg, error) {
	if ev == nil || !ev.IsValid() {
		return nil, i18n.EF(errInvalidEvent, i18n.KeyTUIEventEmpty)
	}
	meta := ev.Meta()
	msg := EventProjectedMsg{
		Kind:        ev.Kind(),
		TraceID:     meta.TraceID().String(),
		OperationID: optString(meta.OperationID()),
		NodeID:      optString(meta.NodeID()),
		OccurredAt:  meta.OccurredAt(),
	}
	if err := fillProjectedEvent(&msg, ev, errInvalidEvent); err != nil {
		return nil, err
	}
	return msg, nil
}

func fillProjectedEvent(msg *EventProjectedMsg, ev events.Event, errInvalidEvent error) error {
	switch v := ev.(type) {
	case *events.OperationStartedEvent:
		msg.Operation = &engine.OperationView{
			OperationID: PickStr(msg.OperationID, msg.TraceID), TraceID: msg.TraceID, NodeID: msg.NodeID,
			Tool: v.Tool(), Action: v.Action(), Summary: v.Summary(), UpdatedAt: msg.OccurredAt,
		}
	case *events.OperationCompletedEvent:
		unk := isOutcomeUnknown(v.Outcome())
		msg.UnknownOut = unk
		msg.Operation = &engine.OperationView{
			OperationID: PickStr(msg.OperationID, msg.TraceID), TraceID: msg.TraceID, NodeID: msg.NodeID,
			Completed: true, Succeeded: v.Succeeded() && !unk, Unknown: unk,
			LastCode: v.Code(), LastMessage: v.Message(), Duration: v.Duration(), UpdatedAt: msg.OccurredAt,
		}
	case *events.OutputChunkEvent:
		msg.Log = &engine.LogEntry{
			TraceID: msg.TraceID, OperationID: msg.OperationID, NodeID: msg.NodeID,
			Stream: v.Stream(), ChunkIndex: v.ChunkIndex(), Data: string(v.Data()),
			Truncated: v.Truncated(), OccurredAt: msg.OccurredAt,
		}
	case *events.StepEvent:
		unk := isOutcomeUnknown(v.Outcome())
		msg.UnknownOut = unk
		msg.Operation = &engine.OperationView{
			OperationID: PickStr(msg.OperationID, msg.TraceID), TraceID: msg.TraceID, NodeID: msg.NodeID,
			Unknown: unk, LastStepID: v.StepID().String(), LastStepStat: v.Status().String(),
			LastMessage: v.Message(), Duration: v.Duration(), UpdatedAt: msg.OccurredAt,
		}
	case *events.FSMTransitionEvent:
		msg.Operation = &engine.OperationView{
			OperationID: PickStr(msg.OperationID, msg.TraceID), TraceID: msg.TraceID, NodeID: msg.NodeID,
			LastCode: v.EventName(), LastMessage: fmt.Sprintf("%s:%s->%s", v.Machine(), v.FromState(), v.ToState()),
			UpdatedAt: msg.OccurredAt,
		}
	case *events.ApprovalChallengeEvent:
		msg.Operation = &engine.OperationView{
			OperationID: PickStr(msg.OperationID, msg.TraceID), TraceID: msg.TraceID, NodeID: msg.NodeID,
			LastCode: "approval_challenge", LastMessage: v.Reason(), UpdatedAt: msg.OccurredAt,
		}
	case *events.TransferProgressEvent:
		msg.Operation = &engine.OperationView{
			OperationID: PickStr(msg.OperationID, msg.TraceID), TraceID: msg.TraceID, NodeID: msg.NodeID,
			LastCode:    "transfer_progress",
			LastMessage: fmt.Sprintf("%s %d/%d", v.Stage(), v.BytesTransferred(), v.TotalBytes()),
			UpdatedAt:   msg.OccurredAt,
		}
	case *events.MetricSampleEvent:
		msg.Metric = &engine.MetricPoint{
			Key: v.CoalesceKey(), NodeID: msg.NodeID, Name: v.MetricName(), Unit: v.Unit(),
			Value: v.Value(), Interval: v.Interval(), Labels: v.Labels(), OccurredAt: msg.OccurredAt,
		}
	case *events.AuditRecordEvent:
		msg.GateHalted = v.Stage() == events.AuditStageHalted
		msg.UnknownOut = isOutcomeUnknown(v.Outcome())
	case *events.PoolStateEvent:
		msg.GateHalted = v.Action() == events.PoolActionGateHalted
		msg.Pool = &engine.PoolRecord{
			Action: v.Action(), Endpoint: optString(v.Endpoint()), ActiveLeases: v.ActiveLeases(),
			Latency: v.Latency(), Detail: v.Detail(), OccurredAt: msg.OccurredAt,
		}
	case *events.DiagnosticEvent:
		msg.GateHalted = v.Code() == "gate_halted"
		msg.Diagnostic = &engine.DiagnosticRecord{
			Scope: v.Scope(), Severity: v.Severity(), Code: v.Code(),
			Message: v.Message(), Attrs: v.Attrs(), OccurredAt: msg.OccurredAt,
		}
	case *events.BusDroppedEvent:
		msg.Dropped = v.DroppedDelta()
	default:
		return i18n.EF(errInvalidEvent, i18n.KeyTUIEventUnsupportedType, i18n.BoundStr("type", fmt.Sprintf("%T", ev)))
	}
	return nil
}

func isOutcomeUnknown(opt algebraic.Option[execution.ExecutionOutcome]) bool {
	out, ok := opt.Get()
	return ok && out != nil && out.Kind() == execution.OutcomeKindUnknown
}

func optString[T interface{ String() string }](o algebraic.Option[T]) string {
	if v, ok := o.Get(); ok {
		return v.String()
	}
	return ""
}
