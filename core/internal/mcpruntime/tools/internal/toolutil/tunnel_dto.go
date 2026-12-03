package toolutil

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"strconv"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

// TunnelArgs 描述 MCP tunnel 工具全部动作的统一入参 DTO（零裸 time.Duration，TTL 使用 uint64 秒）。
type TunnelArgs struct {
	Action         string                                           `json:"action"`
	Target         string                                           `json:"target,omitzero"`
	RequestID      string                                           `json:"request_id,omitzero"`
	TTLSeconds     algebraic.Option[uint64]                         `json:"ttl_seconds,omitzero"`
	Handle         jsontext.Value                                   `json:"handle,omitzero"`
	HandleToken    string                                           `json:"handle_token,omitzero"`
	Direction      string                                           `json:"direction,omitzero"`
	BindKind       string                                           `json:"bind_kind,omitzero"`
	BindAddr       string                                           `json:"bind_addr,omitzero"`
	TargetKind     string                                           `json:"target_kind,omitzero"`
	TargetAddr     string                                           `json:"target_addr,omitzero"`
	TUNMode        string                                           `json:"tun_mode,omitzero"`
	TUNLocalUnit   algebraic.Option[uint32]                         `json:"tun_local_unit,omitzero"`
	TUNRemoteUnit  algebraic.Option[uint32]                         `json:"tun_remote_unit,omitzero"`
	SocketPath     string                                           `json:"socket_path,omitzero"`
	ControlMaster  string                                           `json:"control_master,omitzero"`
	ControlPersist string                                           `json:"control_persist,omitzero"`
	MuxAction      string                                           `json:"mux_action,omitzero"`
	Risk           algebraic.Option[security.RiskLevel]             `json:"risk,omitzero"`
	Approval       algebraic.Option[protocol.ApprovalSubmissionDTO] `json:"approval,omitzero"`
}

// ForwardInput 将 TunnelArgs 中的转发字段映射为 ForwardSpecInput。
func (a TunnelArgs) ForwardInput() ForwardSpecInput {
	return ForwardSpecInput{
		Direction: a.Direction, BindKind: a.BindKind, BindAddr: a.BindAddr,
		TargetKind: a.TargetKind, TargetAddr: a.TargetAddr,
		TUNMode: a.TUNMode, TUNLocalUnit: a.TUNLocalUnit, TUNRemoteUnit: a.TUNRemoteUnit,
	}
}

// ComputeTunnelTimestamps 按注入 Clock 与 ttl_seconds 计算创建/到期 UTC 时间戳。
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

// EncodeForwardStartResult 编码 start_forward 成功响应。
func EncodeForwardStartResult(info ucsess.ForwardInfo, reqID, expiresStr string) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Handle      plan.ManagedHandle[plan.KindTunnel] `json:"handle"`
		HandleToken string                              `json:"handle_token"`
		BoundAddr   string                              `json:"bound_addr"`
		Spec        ports.ForwardSpec                   `json:"spec"`
		RequestID   string                              `json:"request_id,omitzero"`
		ExpiresAt   string                              `json:"expires_at,omitzero"`
	}{info.Handle(), info.Handle().String(), info.BoundAddr(), info.Spec(), reqID, expiresStr})
}

// EncodeTunnelStopResult 编码 stop_forward / stop_mux 成功响应。
func EncodeTunnelStopResult(handleToken string) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Stopped     bool   `json:"stopped"`
		HandleToken string `json:"handle_token"`
	}{true, handleToken})
}

// EncodeForwardInspectResult 编码 inspect_forward 成功响应（含脱敏错误文本）。
func EncodeForwardInspectResult(handleToken string, st ucsess.ForwardStatus) (protocol.CallToolResult, error) {
	errMsg := ""
	if st.Err() != nil {
		errMsg = security.SanitizePromptText(st.Err().Error())
	}
	return protocol.NewToolSuccessResult(struct {
		HandleToken string            `json:"handle_token"`
		Active      bool              `json:"active"`
		BoundAddr   string            `json:"bound_addr"`
		Spec        ports.ForwardSpec `json:"spec"`
		Error       string            `json:"error,omitzero"`
	}{handleToken, st.Active(), st.BoundAddr(), st.Spec(), errMsg})
}

// EncodeMuxStartResult 编码 start_mux 成功响应（支持 ReusedExisting 时 Handle 为 None）。
func EncodeMuxStartResult(info ucsess.ControlMasterInfo, tok, reqID, expiresStr string) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Handle           algebraic.Option[plan.ManagedHandle[plan.KindMux]] `json:"handle,omitzero"`
		HandleToken      string                                             `json:"handle_token,omitzero"`
		SocketPath       pathalg.LocalSourcePath                            `json:"socket_path"`
		MasterPID        uint32                                             `json:"master_pid,omitzero"`
		ReusedExisting   bool                                               `json:"reused_existing"`
		EffectiveMaster  option.ControlMasterMode                           `json:"effective_master"`
		EffectivePersist option.ControlPersistSpec                          `json:"effective_persist"`
		RequestID        string                                             `json:"request_id,omitzero"`
		ExpiresAt        string                                             `json:"expires_at,omitzero"`
	}{info.Handle(), tok, info.SocketPath(), info.MasterPID(), info.ReusedExisting(), info.EffectiveMaster(), info.EffectivePersist(), reqID, expiresStr})
}

// EncodeMuxInspectResult 编码 inspect_mux 成功响应。
func EncodeMuxInspectResult(handleToken string, st ucsess.ControlMasterStatus) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		HandleToken      string                    `json:"handle_token"`
		Active           bool                      `json:"active"`
		SocketPath       pathalg.LocalSourcePath   `json:"socket_path"`
		EffectiveMaster  option.ControlMasterMode  `json:"effective_master"`
		EffectivePersist option.ControlPersistSpec `json:"effective_persist"`
	}{handleToken, st.Active(), st.SocketPath(), st.EffectiveMaster(), st.EffectivePersist()})
}

// EncodeTunnelListResult 排序并编码 tunnel action:"list" 成功响应。
func EncodeTunnelListResult(items []TunnelListItem) (protocol.CallToolResult, error) {
	SortTunnelListItems(items)
	return protocol.NewToolSuccessResult(struct {
		Tunnels []TunnelListItem `json:"tunnels"`
	}{Tunnels: items})
}

// FormatOptionalUTC 将非零时间格式化为 RFC3339Nano UTC 字符串。
func FormatOptionalUTC(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// BuildTunnelTTLExpireGateRequest 构造隧道 TTL 到期回收的 CapTunnel / RiskSafe 审计门控请求，
// 透传不可变 TargetPolicyBinding 的 SlotID 与 GateNodeIDs() 以防止非 22 端口/大写域名绕过 node_overrides。
func BuildTunnelTTLExpireGateRequest(kind, tok string, targetBinding plan.TargetPolicyBinding, ttlSec uint64) (gate.GateRequest[security.CapTunnel], error) {
	if !targetBinding.IsValid() {
		return ZeroVal[gate.GateRequest[security.CapTunnel]](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "target_binding"))
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapTunnel](),
		Tool:       protocol.ToolNameTunnel,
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
		return ZeroVal[gate.GateRequest[security.CapTunnel]](), err
	}
	return gate.NewGateRequest[security.CapTunnel](gate.GateRequestSpec[security.CapTunnel]{
		Binding:      binding,
		Risk:         security.RiskSafe,
		ScopeSummary: "tunnel ttl expired " + kind + " " + tok,
	})
}

// BuildTunnelTTLExpiredEvent 构造隧道 TTL 到期回收的 SystemBus DiagnosticEvent。
func BuildTunnelTTLExpiredEvent(
	tid security.TraceID,
	now time.Time,
	seq uint64,
	kind, tok, nodeID string,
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
		Code:     "tunnel_ttl_expired",
		Message:  "mcp tunnel handle expired by ttl_seconds",
		Attrs: map[string]string{
			"kind":         kind,
			"handle_token": tok,
			"node_id":      nodeID,
			"ttl_seconds":  strconv.FormatUint(ttlSec, 10),
		},
	})
}

// CanAutoRecordTunnelTTLAudit 判断给定门控策略对 targetBinding 全部策略主体的 RiskSafe TTL 清理记录是否可直接放行（无需交互审批且不被拒绝）；
// 任一主体命中拒绝/审批或绑定无效时返回 false，避免后台 TTL 清理制造孤儿 pending approval challenge 或绕过 node_overrides。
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

// DeriveTunnelTTLTraceID 优先提取请求上下文中的合法 TraceID，缺席时按句柄令牌确定性派生有效 16 字节 TraceID（零隐式熵）。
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

// StopExpiredTunnelSession 按类别停止已到期隧道或 ControlMaster 底层受管会话（零失败传播）。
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

// RecordTunnelTTLExpiry 在策略允许免审批时补记 CapTunnel ttl_expire 审计（绑定完整策略主体），并无条件向 SystemBus 发射 tunnel_ttl_expired 诊断事件。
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
	emitTID := origTraceID
	if CanAutoRecordTunnelTTLAudit(g.Policy(), targetBinding) {
		if gReq, err := BuildTunnelTTLExpireGateRequest(kind, tok, targetBinding, ttlSec); err == nil {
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
	if ev, evErr := BuildTunnelTTLExpiredEvent(emitTID, clk.Now(), nextSeq(), kind, tok, targetBinding.SlotID(), ttlSec); evErr == nil {
		_ = bus.Publish(ev)
	}
}
