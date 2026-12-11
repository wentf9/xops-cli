package events

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
)

//xops:opaque
//xops:failclosed
type EventEnvelope struct {
	event Event
	valid bool
}

func NewEventEnvelope(ev Event) (EventEnvelope, error) {
	if ev == nil || !ev.IsValid() {
		return EventEnvelope{}, ErrInvalidEvent
	}
	return EventEnvelope{event: ev, valid: true}, nil
}

func (e EventEnvelope) IsValid() bool { return e.valid && e.event != nil && e.event.IsValid() }
func (e EventEnvelope) IsZero() bool  { return !e.IsValid() }
func (e EventEnvelope) Event() Event  { return algebraic.OrZero(e.IsValid(), e.event) }
func (e EventEnvelope) Equal(other EventEnvelope) bool {
	return e.IsValid() && other.IsValid() && EqualEvent(e.event, other.event)
}
func (e EventEnvelope) MarshalJSONTo(enc *jsontext.Encoder) error {
	return MarshalEventTo(enc, e.Event())
}
func (e *EventEnvelope) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if e == nil || dec == nil {
		return ErrNilReceiver
	}
	*e = EventEnvelope{}
	ev, err := UnmarshalEventFrom(dec)
	if err == nil {
		*e = EventEnvelope{event: ev, valid: true}
	}
	return err
}

func MarshalEvent(ev Event) ([]byte, error) {
	if ev == nil || !ev.IsValid() {
		return nil, ErrInvalidEvent
	}
	var buf bytes.Buffer
	enc := jsontext.NewEncoder(&buf)
	if err := MarshalEventTo(enc, ev); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

func UnmarshalEvent(data []byte) (Event, error) {
	return decodeExactJSON(data, UnmarshalEventFrom, ErrInvalidEvent)
}

func MarshalEventTo(enc *jsontext.Encoder, ev Event) error {
	if enc == nil {
		return ErrNilWriter
	}
	if ev == nil || !ev.IsValid() {
		return ErrInvalidEvent
	}
	wire, err := encodeEventWire(ev)
	if err != nil {
		return err
	}
	return jsonv2.MarshalEncode(enc, wire, jsonv2.Deterministic(true))
}

func UnmarshalEventFrom(dec *jsontext.Decoder) (Event, error) {
	if dec == nil {
		return nil, ErrNilReceiver
	}
	if isNull, err := rejectJSONNull(dec, ErrInvalidEvent); isNull {
		return nil, err
	}
	raw, err := dec.ReadValue()
	if err != nil {
		return nil, err
	}
	kindRaw, err := peekKindToken(raw, ErrInvalidEvent, ErrInvalidEventKind)
	if err != nil {
		return nil, err
	}
	kind, err := ParseEventKind(kindRaw)
	if err != nil {
		return nil, err
	}
	return decodeEventByKind(kind, raw)
}

func encodeEventWire(ev Event) (any, error) {
	switch v := ev.(type) {
	case *OperationStartedEvent:
		return opStartedWire{
			Kind:       algebraic.Some(EventKindOperationStarted),
			Meta:       algebraic.Some(v.meta),
			Capability: algebraic.Some(v.capability),
			Tool:       algebraic.Some(v.tool),
			Action:     algebraic.Some(v.action),
			PlanDigest: v.planDigest,
			Summary:    v.sum,
		}, nil
	case *OperationCompletedEvent:
		return opCompletedWire{
			Kind:       algebraic.Some(EventKindOperationCompleted),
			Meta:       algebraic.Some(v.meta),
			Capability: algebraic.Some(v.capability),
			Duration:   algebraic.Some(v.duration),
			Outcome:    optOutcomeToBox(v.outcome),
			Succeeded:  algebraic.Some(v.succeeded),
			Code:       v.code,
			Message:    v.message,
		}, nil
	case *OutputChunkEvent:
		dataOpt := algebraic.None[[]byte]()
		if len(v.data) > 0 {
			dataOpt = algebraic.Some(v.data)
		}
		return outputChunkWire{
			Kind:       algebraic.Some(EventKindOutputChunk),
			Meta:       algebraic.Some(v.meta),
			Stream:     algebraic.Some(v.stream),
			ChunkIndex: algebraic.Some(v.chunkIndex),
			Data:       dataOpt,
			Truncated:  v.truncated,
		}, nil
	case *StepEvent:
		return stepEventWire{
			Kind:       algebraic.Some(EventKindStep),
			Meta:       algebraic.Some(v.meta),
			PlaybookID: v.playbookID,
			StepID:     algebraic.Some(v.stepID),
			Status:     algebraic.Some(v.status),
			Duration:   algebraic.Some(v.duration),
			Outcome:    optOutcomeToBox(v.outcome),
			Message:    v.message,
		}, nil
	case *FSMTransitionEvent:
		return fsmTransitionWire{
			Kind:      algebraic.Some(EventKindFSMTransition),
			Meta:      algebraic.Some(v.meta),
			Machine:   algebraic.Some(v.machine),
			FromState: algebraic.Some(v.fromState),
			ToState:   algebraic.Some(v.toState),
			EventName: algebraic.Some(v.eventName),
			Detail:    v.detail,
			Terminal:  v.terminal,
		}, nil
	case *ApprovalChallengeEvent:
		return approvalChallengeWire{
			Kind:      algebraic.Some(EventKindApprovalChallenge),
			Meta:      algebraic.Some(v.meta),
			Envelope:  algebraic.Some(v.envelope),
			Phase:     algebraic.Some(v.phase),
			Escalated: v.escalated,
			Reason:    v.reason,
		}, nil
	case *TransferProgressEvent:
		return transferProgressWire{
			Kind: algebraic.Some(EventKindTransferProgress), Meta: algebraic.Some(v.meta),
			TransferID: algebraic.Some(v.transferID), Direction: algebraic.Some(v.direction),
			BytesTransferred: algebraic.Some(v.bytesTransferred), TotalBytes: v.totalBytes,
			ChunksCompleted: v.chunksCompleted, Elapsed: algebraic.Some(v.elapsed),
			RateBytesPerSec: v.rateBytesPerSec, Stage: v.stage,
			FilePath: v.filePath, FileBytesTransferred: v.fileBytesTransferred,
			FileTotalBytes: v.fileTotalBytes, FilesCompleted: v.filesCompleted,
			FilesTotal: v.filesTotal,
		}, nil
	case *MetricSampleEvent:
		return metricSampleWire{
			Kind:       algebraic.Some(EventKindMetricSample),
			Meta:       algebraic.Some(v.meta),
			MetricName: algebraic.Some(v.metricName),
			Unit:       v.unit,
			Value:      algebraic.Some(v.value),
			Interval:   algebraic.Some(v.interval),
			Labels:     v.labels,
		}, nil
	case *AuditRecordEvent:
		return auditRecordWire{
			Kind:              algebraic.Some(EventKindAuditRecord),
			Meta:              algebraic.Some(v.meta),
			Stage:             algebraic.Some(v.stage),
			ProcessInstanceID: algebraic.Some(v.processInstanceID),
			Capability:        algebraic.Some(v.capability),
			Decision:          algebraic.Some(decisionJSONBox{Value: v.decision}),
			Risk:              algebraic.Some(v.risk),
			Binding:           v.binding,
			Outcome:           optOutcomeToBox(v.outcome),
			Duration:          algebraic.Some(v.duration),
			Reason:            v.reason,
		}, nil
	case *PoolStateEvent:
		return poolStateWire{
			Kind:         algebraic.Some(EventKindPoolState),
			Meta:         algebraic.Some(v.meta),
			Action:       algebraic.Some(v.action),
			PlanDigest:   v.planDigest,
			HopDigest:    v.hopDigest,
			Endpoint:     v.endpoint,
			HandleKind:   v.handleKind,
			HandleID:     v.handleID,
			Generation:   v.generation,
			ActiveLeases: v.activeLeases,
			Latency:      algebraic.Some(v.latency),
			Detail:       v.detail,
		}, nil
	case *DiagnosticEvent:
		return diagnosticWire{
			Kind:     algebraic.Some(EventKindDiagnostic),
			Meta:     algebraic.Some(v.meta),
			Scope:    algebraic.Some(v.scope),
			Severity: algebraic.Some(v.severity),
			Code:     v.code,
			Message:  algebraic.Some(v.message),
			Attrs:    v.attrs,
		}, nil
	case *BusDroppedEvent:
		return busDroppedWire{
			Kind:         algebraic.Some(EventKindBusDropped),
			Meta:         algebraic.Some(v.meta),
			Scope:        algebraic.Some(v.scope),
			DroppedTotal: algebraic.Some(v.droppedTotal),
			DroppedDelta: algebraic.Some(v.droppedDelta),
			Reason:       v.reason,
		}, nil
	default:
		return nil, ErrInvalidEvent
	}
}

func decodeEventByKind(kind EventKind, raw jsontext.Value) (Event, error) {
	switch kind {
	case EventKindOperationStarted:
		return decodeStrictWire(raw, decodeOpStartedWire)
	case EventKindOperationCompleted:
		return decodeStrictWire(raw, decodeOpCompletedWire)
	case EventKindOutputChunk:
		return decodeStrictWire(raw, decodeOutputChunkWire)
	case EventKindStep:
		return decodeStrictWire(raw, decodeStepWire)
	case EventKindFSMTransition:
		return decodeStrictWire(raw, decodeFSMTransitionWire)
	case EventKindApprovalChallenge:
		return decodeStrictWire(raw, decodeApprovalChallengeWire)
	case EventKindTransferProgress:
		return decodeStrictWire(raw, decodeTransferProgressWire)
	case EventKindMetricSample:
		return decodeStrictWire(raw, decodeMetricSampleWire)
	case EventKindAuditRecord:
		return decodeStrictWire(raw, decodeAuditRecordWire)
	case EventKindPoolState:
		return decodeStrictWire(raw, decodePoolStateWire)
	case EventKindDiagnostic:
		return decodeStrictWire(raw, decodeDiagnosticWire)
	case EventKindBusDropped:
		return decodeStrictWire(raw, decodeBusDroppedWire)
	default:
		return nil, fmt.Errorf("%w: unknown event_kind: %d", ErrInvalidEventKind, uint64(kind))
	}
}

func decodeStrictWire[W any, E Event](raw jsontext.Value, build func(W) (E, error)) (Event, error) {
	w, err := unmarshalStrictWire[W](raw)
	if err != nil {
		return nil, err
	}
	return build(w)
}

func decodeOpStartedWire(w opStartedWire) (*OperationStartedEvent, error) {
	return NewOperationStartedEvent(OperationStartedSpec{optVal(w.Meta), optVal(w.Capability), optVal(w.Tool), optVal(w.Action), w.PlanDigest, w.Summary})
}
func decodeOpCompletedWire(w opCompletedWire) (*OperationCompletedEvent, error) {
	if w.Duration.IsNone() || w.Succeeded.IsNone() {
		return nil, missingFieldErr(ErrInvalidEvent, "duration/succeeded")
	}
	return NewOperationCompletedEvent(OperationCompletedSpec{optVal(w.Meta), optVal(w.Capability), optVal(w.Duration), optOutcomeFromBox(w.Outcome), optVal(w.Succeeded), w.Code, w.Message})
}
func decodeOutputChunkWire(w outputChunkWire) (*OutputChunkEvent, error) {
	if w.ChunkIndex.IsNone() {
		return nil, missingFieldErr(ErrInvalidEvent, "chunk_index")
	}
	return NewOutputChunkEvent(OutputChunkSpec{optVal(w.Meta), optVal(w.Stream), optVal(w.ChunkIndex), optVal(w.Data), w.Truncated})
}
func decodeStepWire(w stepEventWire) (*StepEvent, error) {
	if w.Duration.IsNone() {
		return nil, missingFieldErr(ErrInvalidEvent, "duration")
	}
	return NewStepEvent(StepEventSpec{optVal(w.Meta), w.PlaybookID, optVal(w.StepID), optVal(w.Status), optVal(w.Duration), optOutcomeFromBox(w.Outcome), w.Message})
}
func decodeFSMTransitionWire(w fsmTransitionWire) (*FSMTransitionEvent, error) {
	return NewFSMTransitionEvent(FSMTransitionSpec{optVal(w.Meta), optVal(w.Machine), optVal(w.FromState), optVal(w.ToState), optVal(w.EventName), w.Detail, w.Terminal})
}
func decodeApprovalChallengeWire(w approvalChallengeWire) (*ApprovalChallengeEvent, error) {
	return NewApprovalChallengeEvent(ApprovalChallengeSpec{optVal(w.Meta), optVal(w.Envelope), optVal(w.Phase), w.Escalated, w.Reason})
}
func decodeTransferProgressWire(w transferProgressWire) (*TransferProgressEvent, error) {
	if w.BytesTransferred.IsNone() || w.Elapsed.IsNone() {
		return nil, missingFieldErr(ErrInvalidEvent, "bytes_transferred/elapsed")
	}
	return NewTransferProgressEvent(TransferProgressSpec{
		Meta: optVal(w.Meta), TransferID: optVal(w.TransferID), Direction: optVal(w.Direction),
		BytesTransferred: optVal(w.BytesTransferred), TotalBytes: w.TotalBytes, ChunksCompleted: w.ChunksCompleted,
		Elapsed: optVal(w.Elapsed), RateBytesPerSec: w.RateBytesPerSec, Stage: w.Stage,
		FilePath: w.FilePath, FileBytesTransferred: w.FileBytesTransferred, FileTotalBytes: w.FileTotalBytes,
		FilesCompleted: w.FilesCompleted, FilesTotal: w.FilesTotal,
	})
}
func decodeMetricSampleWire(w metricSampleWire) (*MetricSampleEvent, error) {
	if w.Value.IsNone() || w.Interval.IsNone() {
		return nil, missingFieldErr(ErrInvalidEvent, "value/interval")
	}
	return NewMetricSampleEvent(MetricSampleSpec{optVal(w.Meta), optVal(w.MetricName), w.Unit, optVal(w.Value), optVal(w.Interval), w.Labels})
}
func decodeAuditRecordWire(w auditRecordWire) (*AuditRecordEvent, error) {
	if w.Duration.IsNone() {
		return nil, missingFieldErr(ErrInvalidEvent, "duration")
	}
	return NewAuditRecordEvent(AuditRecordSpec{
		optVal(w.Meta),
		optVal(w.Stage),
		optVal(w.ProcessInstanceID),
		optVal(w.Capability),
		optVal(w.Decision).Value,
		optVal(w.Risk),
		w.Binding,
		optOutcomeFromBox(w.Outcome),
		optVal(w.Duration),
		w.Reason,
	})
}
func decodePoolStateWire(w poolStateWire) (*PoolStateEvent, error) {
	if w.Latency.IsNone() {
		return nil, missingFieldErr(ErrInvalidEvent, "latency")
	}
	return NewPoolStateEvent(PoolStateSpec{
		optVal(w.Meta),
		optVal(w.Action),
		w.PlanDigest,
		w.HopDigest,
		w.Endpoint,
		w.HandleKind,
		w.HandleID,
		w.Generation,
		w.ActiveLeases,
		optVal(w.Latency),
		w.Detail,
	})
}
func decodeDiagnosticWire(w diagnosticWire) (*DiagnosticEvent, error) {
	return NewDiagnosticEvent(DiagnosticSpec{optVal(w.Meta), optVal(w.Scope), optVal(w.Severity), w.Code, optVal(w.Message), w.Attrs})
}
func decodeBusDroppedWire(w busDroppedWire) (*BusDroppedEvent, error) {
	return NewBusDroppedEvent(BusDroppedSpec{optVal(w.Meta), optVal(w.Scope), optVal(w.DroppedTotal), optVal(w.DroppedDelta), w.Reason})
}

func uEv[T any, P interface {
	*T
	Event
}](dst P, dec *jsontext.Decoder, want EventKind) error {
	if dst == nil || dec == nil {
		return ErrNilReceiver
	}
	*dst = algebraic.Zero[T]()
	ev, err := UnmarshalEventFrom(dec)
	if err != nil {
		return err
	}
	if ev.Kind() != want {
		return fmt.Errorf("%w: kind mismatch: expected %s, got %s", ErrInvalidEventKind, want.String(), ev.Kind().String())
	}
	typed, ok := ev.(P)
	if !ok || typed == nil {
		return ErrInvalidEvent
	}
	*dst = *typed
	return nil
}

func mEv(enc *jsontext.Encoder, ev Event) error { return MarshalEventTo(enc, ev) }

var (
	_ jsonv2.MarshalerTo     = OperationStartedEvent{}
	_ jsonv2.UnmarshalerFrom = (*OperationStartedEvent)(nil)
	_ jsonv2.MarshalerTo     = OperationCompletedEvent{}
	_ jsonv2.UnmarshalerFrom = (*OperationCompletedEvent)(nil)
	_ jsonv2.MarshalerTo     = OutputChunkEvent{}
	_ jsonv2.UnmarshalerFrom = (*OutputChunkEvent)(nil)
	_ jsonv2.MarshalerTo     = StepEvent{}
	_ jsonv2.UnmarshalerFrom = (*StepEvent)(nil)
	_ jsonv2.MarshalerTo     = FSMTransitionEvent{}
	_ jsonv2.UnmarshalerFrom = (*FSMTransitionEvent)(nil)
	_ jsonv2.MarshalerTo     = ApprovalChallengeEvent{}
	_ jsonv2.UnmarshalerFrom = (*ApprovalChallengeEvent)(nil)
	_ jsonv2.MarshalerTo     = TransferProgressEvent{}
	_ jsonv2.UnmarshalerFrom = (*TransferProgressEvent)(nil)
	_ jsonv2.MarshalerTo     = MetricSampleEvent{}
	_ jsonv2.UnmarshalerFrom = (*MetricSampleEvent)(nil)
	_ jsonv2.MarshalerTo     = AuditRecordEvent{}
	_ jsonv2.UnmarshalerFrom = (*AuditRecordEvent)(nil)
	_ jsonv2.MarshalerTo     = PoolStateEvent{}
	_ jsonv2.UnmarshalerFrom = (*PoolStateEvent)(nil)
	_ jsonv2.MarshalerTo     = DiagnosticEvent{}
	_ jsonv2.UnmarshalerFrom = (*DiagnosticEvent)(nil)
	_ jsonv2.MarshalerTo     = BusDroppedEvent{}
	_ jsonv2.UnmarshalerFrom = (*BusDroppedEvent)(nil)
)

func (e OperationStartedEvent) MarshalJSONTo(enc *jsontext.Encoder) error { return mEv(enc, &e) }
func (e *OperationStartedEvent) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return uEv(e, d, EventKindOperationStarted)
}
func (e OperationCompletedEvent) MarshalJSONTo(enc *jsontext.Encoder) error { return mEv(enc, &e) }
func (e *OperationCompletedEvent) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return uEv(e, d, EventKindOperationCompleted)
}
func (e OutputChunkEvent) MarshalJSONTo(enc *jsontext.Encoder) error { return mEv(enc, &e) }
func (e *OutputChunkEvent) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return uEv(e, d, EventKindOutputChunk)
}
func (e StepEvent) MarshalJSONTo(enc *jsontext.Encoder) error          { return mEv(enc, &e) }
func (e *StepEvent) UnmarshalJSONFrom(d *jsontext.Decoder) error       { return uEv(e, d, EventKindStep) }
func (e FSMTransitionEvent) MarshalJSONTo(enc *jsontext.Encoder) error { return mEv(enc, &e) }
func (e *FSMTransitionEvent) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return uEv(e, d, EventKindFSMTransition)
}
func (e ApprovalChallengeEvent) MarshalJSONTo(enc *jsontext.Encoder) error { return mEv(enc, &e) }
func (e *ApprovalChallengeEvent) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return uEv(e, d, EventKindApprovalChallenge)
}
func (e TransferProgressEvent) MarshalJSONTo(enc *jsontext.Encoder) error { return mEv(enc, &e) }
func (e *TransferProgressEvent) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return uEv(e, d, EventKindTransferProgress)
}
func (e MetricSampleEvent) MarshalJSONTo(enc *jsontext.Encoder) error { return mEv(enc, &e) }
func (e *MetricSampleEvent) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return uEv(e, d, EventKindMetricSample)
}
func (e AuditRecordEvent) MarshalJSONTo(enc *jsontext.Encoder) error { return mEv(enc, &e) }
func (e *AuditRecordEvent) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return uEv(e, d, EventKindAuditRecord)
}
func (e PoolStateEvent) MarshalJSONTo(enc *jsontext.Encoder) error { return mEv(enc, &e) }
func (e *PoolStateEvent) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return uEv(e, d, EventKindPoolState)
}
func (e DiagnosticEvent) MarshalJSONTo(enc *jsontext.Encoder) error { return mEv(enc, &e) }
func (e *DiagnosticEvent) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return uEv(e, d, EventKindDiagnostic)
}
func (e BusDroppedEvent) MarshalJSONTo(enc *jsontext.Encoder) error { return mEv(enc, &e) }
func (e *BusDroppedEvent) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return uEv(e, d, EventKindBusDropped)
}
