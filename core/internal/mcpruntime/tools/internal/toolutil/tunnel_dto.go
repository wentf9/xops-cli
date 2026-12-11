package toolutil

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"fmt"
	"strconv"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type TunnelArgs struct {
	Action         string                               `json:"action"`
	Target         string                               `json:"target,omitzero"`
	RequestID      string                               `json:"request_id,omitzero"`
	TTLSeconds     algebraic.Option[uint64]             `json:"ttl_seconds,omitzero"`
	Handle         jsontext.Value                       `json:"handle,omitzero"`
	HandleToken    string                               `json:"handle_token,omitzero"`
	Direction      string                               `json:"direction,omitzero"`
	BindKind       string                               `json:"bind_kind,omitzero"`
	BindAddr       string                               `json:"bind_addr,omitzero"`
	TargetKind     string                               `json:"target_kind,omitzero"`
	TargetAddr     string                               `json:"target_addr,omitzero"`
	TUNMode        string                               `json:"tun_mode,omitzero"`
	TUNLocalUnit   algebraic.Option[uint32]             `json:"tun_local_unit,omitzero"`
	TUNRemoteUnit  algebraic.Option[uint32]             `json:"tun_remote_unit,omitzero"`
	SocketPath     string                               `json:"socket_path,omitzero"`
	ControlMaster  string                               `json:"control_master,omitzero"`
	ControlPersist string                               `json:"control_persist,omitzero"`
	MuxAction      string                               `json:"mux_action,omitzero"`
	Risk           algebraic.Option[security.RiskLevel] `json:"risk,omitzero"`
}

func (a TunnelArgs) ForwardInput() ForwardSpecInput {
	return ForwardSpecInput{
		Direction: a.Direction, BindKind: a.BindKind, BindAddr: a.BindAddr,
		TargetKind: a.TargetKind, TargetAddr: a.TargetAddr,
		TUNMode: a.TUNMode, TUNLocalUnit: a.TUNLocalUnit, TUNRemoteUnit: a.TUNRemoteUnit,
	}
}

func ComputeTunnelTimestamps(clk ports.Clock, ttlSec uint64) (createdAt, expiresAt time.Time, expiresStr string) {
	if clk == nil {
		return time.Time{}, time.Time{}, ""
	}
	createdAt = clk.Now().UTC().Round(0)
	if ttlSec > 0 {
		expiresAt = createdAt.Add(time.Duration(ttlSec) * time.Second)
		expiresStr = expiresAt.Format(time.RFC3339Nano)
	}
	return createdAt, expiresAt, expiresStr
}

func FormatOptionalUTC(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func BuildTunnelTTLExpireGateRequest(kind, tok string, targetBinding plan.TargetPolicyBinding, ttlSec uint64) (gate.GateRequest[security.CapTunnel], error) {
	return buildHandleTTLExpireGateRequest(protocol.ToolNameTunnel, kind, tok, targetBinding, ttlSec)
}

func buildHandleTTLExpireGateRequest(toolName, kind, tok string, targetBinding plan.TargetPolicyBinding, ttlSec uint64) (gate.GateRequest[security.CapTunnel], error) {
	if !targetBinding.IsValid() {
		return algebraic.Zero[gate.GateRequest[security.CapTunnel]](), fmt.Errorf("%w: target_binding is invalid", protocol.ErrInvalidParams)
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapTunnel](),
		Tool:       toolName,
		Action:     "ttl_expire",
		NodeID:     targetBinding.SlotID(),
		NodeIDs:    targetBinding.GateNodeIDs(),
		Parameters: map[string]string{
			"kind":         kind,
			"handle_token": tok,
			"ttl_seconds":  strconv.FormatUint(ttlSec, 10),
		},
	})
	if err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapTunnel]](), err
	}
	return gate.NewGateRequest[security.CapTunnel](gate.GateRequestSpec[security.CapTunnel]{
		Binding:      binding,
		Risk:         security.RiskSafe,
		ScopeSummary: toolName + " ttl expired " + kind + " " + tok,
		Approver:     ports.DeniedApprovalPort(),
	})
}

func BuildTunnelTTLExpiredEvent(
	tid security.TraceID,
	now time.Time,
	seq uint64,
	kind, tok, nodeID string,
	ttlSec uint64,
) (*events.DiagnosticEvent, error) {
	return buildHandleTTLExpiredEvent(tid, now, seq, "tunnel_ttl_expired", "mcp tunnel handle expired by ttl_seconds", kind, tok, nodeID, ttlSec)
}

func buildHandleTTLExpiredEvent(
	tid security.TraceID,
	now time.Time,
	seq uint64,
	code, msg, kind, tok, nodeID string,
	ttlSec uint64,
) (*events.DiagnosticEvent, error) {
	meta, err := events.NewEventMeta(events.EventMetaSpec{
		TraceID:    tid,
		OccurredAt: now.UTC().Round(0),
		Seq:        seq,
	})
	if err != nil {
		return nil, err
	}
	return events.NewDiagnosticEvent(events.DiagnosticSpec{
		Meta:     meta,
		Scope:    events.DiagnosticScopeMCP,
		Severity: events.SeverityInfo,
		Code:     code,
		Message:  msg,
		Attrs: map[string]string{
			"kind":         kind,
			"handle_token": tok,
			"node_id":      nodeID,
			"ttl_seconds":  strconv.FormatUint(ttlSec, 10),
		},
	})
}

func CanAutoRecordTunnelTTLAudit(pol gate.GuardrailPolicy, targetBinding plan.TargetPolicyBinding) bool {
	if !pol.IsValid() || !targetBinding.IsValid() {
		return false
	}
	switch pol.NodeOverrides().EvaluateBatch(pol.ApprovalThreshold(), security.RiskSafe, targetBinding.PolicySubjects()...).(type) {
	case *security.DecisionAllow:
		return true
	case *security.DecisionNeedApproval, *security.DecisionDeny:
		return false
	default:
		return false
	}
}

func DeriveTunnelTTLTraceID(ctx context.Context, tok string) security.TraceID {
	if ctx != nil {
		if tid, ok := trace.TraceIDFromContext(ctx); ok && tid.IsValid() {
			return tid
		}
	}
	sum := sha256.Sum256([]byte("xops.mcp.tunnel.ttl:" + tok))
	var raw [16]byte
	copy(raw[:], sum[:16])
	return security.TraceIDFromBytes(raw)
}

func StopExpiredTunnelSession(
	ctx context.Context,
	sess *ucsess.Service,
	hasFwd bool, fwdH plan.ManagedHandle[plan.KindTunnel],
	hasMux bool, muxH plan.ManagedHandle[plan.KindMux],
) {
	if sess == nil {
		return
	}
	if hasFwd && fwdH.IsValid() {
		_ = sess.StopForward(ctx, fwdH)
	}
	if hasMux && muxH.IsValid() {
		_ = sess.StopControlMaster(ctx, muxH)
	}
}

func RecordTunnelTTLExpiry(
	ctx context.Context,
	g gate.Authorizer,
	bus *events.SystemBus,
	clk ports.Clock,
	nextSeq func() uint64,
	kind, tok string,
	targetBinding plan.TargetPolicyBinding,
	ttlSec uint64,
	origTraceID security.TraceID,
) {
	recordHandleTTLExpiry(ctx, g, bus, clk, nextSeq, protocol.ToolNameTunnel, "tunnel_ttl_expired", "mcp tunnel handle expired by ttl_seconds", kind, tok, targetBinding, ttlSec, origTraceID)
}

func RecordGUITTLExpiry(
	ctx context.Context,
	g gate.Authorizer,
	bus *events.SystemBus,
	clk ports.Clock,
	nextSeq func() uint64,
	kind, tok string,
	targetBinding plan.TargetPolicyBinding,
	ttlSec uint64,
	origTraceID security.TraceID,
) {
	recordHandleTTLExpiry(ctx, g, bus, clk, nextSeq, protocol.ToolNameGUI, "gui_ttl_expired", "mcp gui session handle expired by ttl_seconds", kind, tok, targetBinding, ttlSec, origTraceID)
}

func recordHandleTTLExpiry(
	ctx context.Context,
	g gate.Authorizer,
	bus *events.SystemBus,
	clk ports.Clock,
	nextSeq func() uint64,
	toolName, code, msg, kind, tok string,
	targetBinding plan.TargetPolicyBinding,
	ttlSec uint64,
	origTraceID security.TraceID,
) {
	emitTID := origTraceID
	if CanAutoRecordTunnelTTLAudit(g.Policy(), targetBinding) {
		if gReq, err := buildHandleTTLExpireGateRequest(toolName, kind, tok, targetBinding, ttlSec); err == nil {
			_ = gate.WithAuthorized[security.CapTunnel](ctx, g, gReq, func(_ context.Context, auth gate.Authorized[security.CapTunnel]) error {
				if auth.TraceID().IsValid() {
					emitTID = auth.TraceID()
				}
				return nil
			})
		}
	}
	if bus == nil || bus.IsClosed() || clk == nil {
		return
	}
	if !emitTID.IsValid() {
		emitTID = DeriveTunnelTTLTraceID(ctx, tok)
	}
	if ev, evErr := buildHandleTTLExpiredEvent(emitTID, clk.Now(), nextSeq(), code, msg, kind, tok, targetBinding.SlotID(), ttlSec); evErr == nil {
		_ = bus.Publish(ev)
	}
}
