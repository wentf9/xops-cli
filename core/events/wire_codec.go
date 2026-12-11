package events

import (
	"encoding/json/jsontext"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
)

type (
	outcomeJSONBox  struct{ Value execution.ExecutionOutcome }
	decisionJSONBox struct{ Value security.GuardrailDecision }
)

func (b outcomeJSONBox) MarshalJSONTo(enc *jsontext.Encoder) error {
	return execution.MarshalOutcomeTo(enc, b.Value)
}

func (b *outcomeJSONBox) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if b == nil {
		return ErrNilReceiver
	}
	v, err := execution.UnmarshalOutcomeFrom(dec)
	if err != nil {
		b.Value = nil
		return err
	}
	b.Value = v
	return nil
}

func (b decisionJSONBox) MarshalJSONTo(enc *jsontext.Encoder) error {
	return security.MarshalDecisionTo(enc, b.Value)
}

func (b *decisionJSONBox) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if b == nil {
		return ErrNilReceiver
	}
	v, err := security.UnmarshalDecisionFrom(dec)
	if err != nil {
		b.Value = nil
		return err
	}
	b.Value = v
	return nil
}

func optOutcomeToBox(opt algebraic.Option[execution.ExecutionOutcome]) algebraic.Option[outcomeJSONBox] {
	if v, ok := opt.Get(); ok {
		return algebraic.Some(outcomeJSONBox{Value: v})
	}
	return algebraic.None[outcomeJSONBox]()
}

func optOutcomeFromBox(opt algebraic.Option[outcomeJSONBox]) algebraic.Option[execution.ExecutionOutcome] {
	if v, ok := opt.Get(); ok {
		return algebraic.Some(v.Value)
	}
	return algebraic.None[execution.ExecutionOutcome]()
}

type eventMetaWire struct {
	TraceID     algebraic.Option[security.TraceID]     `json:"trace_id"`
	OperationID algebraic.Option[security.OperationID] `json:"operation_id,omitzero"`
	OccurredAt  algebraic.Option[time.Time]            `json:"occurred_at"`
	Seq         uint64                                 `json:"seq,omitzero"`
	NodeID      algebraic.Option[inventory.NodeID]     `json:"node_id,omitzero"`
}

type (
	opStartedWire struct {
		Kind       algebraic.Option[EventKind]               `json:"kind"`
		Meta       algebraic.Option[EventMeta]               `json:"meta"`
		Capability algebraic.Option[security.CapabilityKind] `json:"capability"`
		Tool       algebraic.Option[string]                  `json:"tool"`
		Action     algebraic.Option[string]                  `json:"action"`
		PlanDigest algebraic.Option[plan.PlanDigest]         `json:"plan_digest,omitzero"`
		Summary    string                                    `json:"summary,omitzero"`
	}
	opCompletedWire struct {
		Kind       algebraic.Option[EventKind]               `json:"kind"`
		Meta       algebraic.Option[EventMeta]               `json:"meta"`
		Capability algebraic.Option[security.CapabilityKind] `json:"capability"`
		Duration   algebraic.Option[algebraic.Duration]      `json:"duration"`
		Outcome    algebraic.Option[outcomeJSONBox]          `json:"outcome,omitzero"`
		Succeeded  algebraic.Option[bool]                    `json:"succeeded"`
		Code       string                                    `json:"code,omitzero"`
		Message    string                                    `json:"message,omitzero"`
	}
	outputChunkWire struct {
		Kind       algebraic.Option[EventKind]        `json:"kind"`
		Meta       algebraic.Option[EventMeta]        `json:"meta"`
		Stream     algebraic.Option[OutputStreamKind] `json:"stream"`
		ChunkIndex algebraic.Option[uint64]           `json:"chunk_index"`
		Data       algebraic.Option[[]byte]           `json:"data,omitzero"`
		Truncated  bool                               `json:"truncated,omitzero"`
	}
	stepEventWire struct {
		Kind       algebraic.Option[EventKind]           `json:"kind"`
		Meta       algebraic.Option[EventMeta]           `json:"meta"`
		PlaybookID algebraic.Option[playbook.PlaybookID] `json:"playbook_id,omitzero"`
		StepID     algebraic.Option[playbook.StepID]     `json:"step_id"`
		Status     algebraic.Option[playbook.StepStatus] `json:"status"`
		Duration   algebraic.Option[algebraic.Duration]  `json:"duration"`
		Outcome    algebraic.Option[outcomeJSONBox]      `json:"outcome,omitzero"`
		Message    string                                `json:"message,omitzero"`
	}
	fsmTransitionWire struct {
		Kind      algebraic.Option[EventKind]      `json:"kind"`
		Meta      algebraic.Option[EventMeta]      `json:"meta"`
		Machine   algebraic.Option[FSMMachineKind] `json:"machine"`
		FromState algebraic.Option[string]         `json:"from_state"`
		ToState   algebraic.Option[string]         `json:"to_state"`
		EventName algebraic.Option[string]         `json:"event_name"`
		Detail    string                           `json:"detail,omitzero"`
		Terminal  bool                             `json:"terminal,omitzero"`
	}
	approvalChallengeWire struct {
		Kind      algebraic.Option[EventKind]                 `json:"kind"`
		Meta      algebraic.Option[EventMeta]                 `json:"meta"`
		Envelope  algebraic.Option[security.ApprovalEnvelope] `json:"envelope"`
		Phase     algebraic.Option[fsm.ApprovalPhase]         `json:"phase"`
		Escalated bool                                        `json:"escalated,omitzero"`
		Reason    string                                      `json:"reason,omitzero"`
	}
	transferProgressWire struct {
		Kind                 algebraic.Option[EventKind]             `json:"kind"`
		Meta                 algebraic.Option[EventMeta]             `json:"meta"`
		TransferID           algebraic.Option[security.OperationID]  `json:"transfer_id"`
		Direction            algebraic.Option[fsm.TransferDirection] `json:"direction"`
		BytesTransferred     algebraic.Option[uint64]                `json:"bytes_transferred"`
		TotalBytes           uint64                                  `json:"total_bytes,omitzero"`
		ChunksCompleted      uint64                                  `json:"chunks_completed,omitzero"`
		Elapsed              algebraic.Option[algebraic.Duration]    `json:"elapsed"`
		RateBytesPerSec      uint64                                  `json:"rate_bytes_per_sec,omitzero"`
		Stage                string                                  `json:"stage,omitzero"`
		FilePath             string                                  `json:"file_path,omitzero"`
		FileBytesTransferred uint64                                  `json:"file_bytes_transferred,omitzero"`
		FileTotalBytes       uint64                                  `json:"file_total_bytes,omitzero"`
		FilesCompleted       uint32                                  `json:"files_completed,omitzero"`
		FilesTotal           uint32                                  `json:"files_total,omitzero"`
	}
	metricSampleWire struct {
		Kind       algebraic.Option[EventKind]          `json:"kind"`
		Meta       algebraic.Option[EventMeta]          `json:"meta"`
		MetricName algebraic.Option[string]             `json:"metric_name"`
		Unit       string                               `json:"unit,omitzero"`
		Value      algebraic.Option[float64]            `json:"value"`
		Interval   algebraic.Option[algebraic.Duration] `json:"interval"`
		Labels     map[string]string                    `json:"labels,omitzero"`
	}
	auditRecordWire struct {
		Kind              algebraic.Option[EventKind]                 `json:"kind"`
		Meta              algebraic.Option[EventMeta]                 `json:"meta"`
		Stage             algebraic.Option[AuditStage]                `json:"stage"`
		ProcessInstanceID algebraic.Option[string]                    `json:"process_instance_id"`
		Capability        algebraic.Option[security.CapabilityKind]   `json:"capability"`
		Decision          algebraic.Option[decisionJSONBox]           `json:"decision"`
		Risk              algebraic.Option[security.RiskLevel]        `json:"risk"`
		Binding           algebraic.Option[security.OperationBinding] `json:"binding,omitzero"`
		Outcome           algebraic.Option[outcomeJSONBox]            `json:"outcome,omitzero"`
		Duration          algebraic.Option[algebraic.Duration]        `json:"duration"`
		Reason            string                                      `json:"reason,omitzero"`
	}
	poolStateWire struct {
		Kind         algebraic.Option[EventKind]           `json:"kind"`
		Meta         algebraic.Option[EventMeta]           `json:"meta"`
		Action       algebraic.Option[PoolEventAction]     `json:"action"`
		PlanDigest   algebraic.Option[plan.PlanDigest]     `json:"plan_digest,omitzero"`
		HopDigest    algebraic.Option[plan.HopDigest]      `json:"hop_digest,omitzero"`
		Endpoint     algebraic.Option[netaddr.Endpoint]    `json:"endpoint,omitzero"`
		HandleKind   algebraic.Option[plan.HandleKindCode] `json:"handle_kind,omitzero"`
		HandleID     algebraic.Option[plan.HandleID]       `json:"handle_id,omitzero"`
		Generation   uint64                                `json:"generation,omitzero"`
		ActiveLeases uint32                                `json:"active_leases,omitzero"`
		Latency      algebraic.Option[algebraic.Duration]  `json:"latency"`
		Detail       string                                `json:"detail,omitzero"`
	}
	diagnosticWire struct {
		Kind     algebraic.Option[EventKind]       `json:"kind"`
		Meta     algebraic.Option[EventMeta]       `json:"meta"`
		Scope    algebraic.Option[DiagnosticScope] `json:"scope"`
		Severity algebraic.Option[Severity]        `json:"severity"`
		Code     string                            `json:"code,omitzero"`
		Message  algebraic.Option[string]          `json:"message"`
		Attrs    map[string]string                 `json:"attrs,omitzero"`
	}
	busDroppedWire struct {
		Kind         algebraic.Option[EventKind]       `json:"kind"`
		Meta         algebraic.Option[EventMeta]       `json:"meta"`
		Scope        algebraic.Option[DiagnosticScope] `json:"scope"`
		DroppedTotal algebraic.Option[uint64]          `json:"dropped_total"`
		DroppedDelta algebraic.Option[uint64]          `json:"dropped_delta"`
		Reason       string                            `json:"reason,omitzero"`
	}
)
