package assembly

import (
	"context"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/ports"
)

// NativeMuxAuthHub 是入站原生 OpenSSH PROTOCOL.mux v4（NEW_SESSION / NEW_STDIO_FWD）的原子晚绑定作用域门控授权中心（ADR-019 v2.2 S3-Q3）：
//   - 解决 ResolveDefaultPorts 早于 BuildGate 与 NewMCPServer 的构造顺序，且与 Engine 级 DisallowForwardAgent 解耦（由单实例 MuxServeOptions 独立管控 want_agent）；
//   - 仅当 Engine 为 PolicyProfileDirectOperator、未附着任何 MCPServer 且 Gate 未熔断时放行；
//   - 每次放行强制经 //xops:syncclosure 同步作用域回调 gate.WithAuthorized[CapExecute|CapTunnel] 包裹完整执行生命周期，
//     携带单实例 (NodeID, Endpoint, PlanDigest) 强制生效 NodeOverrides 拒绝规则与 blocked_patterns 校验，
//     并在真实会话/转发退出后通过 auth.ReportOutcome 落盘终态审计与 .lock 注销（维持 O(1) 崩溃对账）。
//
//xops:opaque
//xops:failclosed
type NativeMuxAuthHub struct {
	allowNative bool
	valid       bool
	mcpAttached atomic.Bool
	closed      atomic.Bool
	gatePtr     atomic.Pointer[gate.Gate]
}

// NewNativeMuxAuthHub 构造初始未绑定 Gate（默认失败关闭）的原生 Mux 授权晚绑定桥接器。
func NewNativeMuxAuthHub(allowNative bool) *NativeMuxAuthHub {
	return &NativeMuxAuthHub{allowNative: allowNative, valid: true}
}

// BindGate 在 BuildGate 完成后原子绑定权威 Gate 实例。
func (h *NativeMuxAuthHub) BindGate(g *gate.Gate) {
	if h != nil && h.valid {
		h.gatePtr.Store(g)
	}
}

// MarkMCPAttached 在 MCPServer 完成校验与登记后不可逆置位，立即对全部入站原生 OpenSSH Mux 请求失败关闭。
func (h *NativeMuxAuthHub) MarkMCPAttached() {
	if h != nil && h.valid {
		h.mcpAttached.Store(true)
	}
}

// Clear 在 Engine 停机阶段永久关闭并清空 Gate 引用，确保后续入站请求严格失败关闭。
func (h *NativeMuxAuthHub) Clear() {
	if h != nil {
		h.closed.Store(true)
		h.gatePtr.Store(nil)
	}
}

func (h *NativeMuxAuthHub) activeGate() *gate.Gate {
	if h == nil || !h.valid || !h.allowNative || h.mcpAttached.Load() || h.closed.Load() {
		return nil
	}
	g := h.gatePtr.Load()
	if g == nil || g.IsHalted() || g.Profile() != gate.PolicyProfileDirectOperator {
		return nil
	}
	return g
}

// WithAuthorizedSession 以同步作用域闭包授权并包裹入站原生 OpenSSH MUX_C_NEW_SESSION 完整生命周期，
// 携带单实例 (NodeID, Endpoint, PlanDigest) 强制经 CapExecute、NodeOverrides 与 blocked_patterns 校验，
// 执行完毕后经 auth.ReportOutcome 上报真实 ExecutionOutcome 并在退出闭包时落盘 AuditPhaseFinalized。
//
//xops:syncclosure
func (h *NativeMuxAuthHub) WithAuthorizedSession(
	ctx context.Context,
	req mux.NativeSessionRequest,
	run func(authCtx context.Context) (execution.ExecutionOutcome, error),
) error {
	if run == nil {
		return ports.ErrNilCallback
	}
	g := h.activeGate()
	if g == nil {
		return domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyEngineNativeMuxDenied)
	}
	gateReq, err := buildNativeSessionGateReq(req)
	if err != nil {
		return domi18n.WrapSentinel(ports.ErrPermissionDenied, err)
	}
	return gate.WithAuthorized[security.CapExecute](ctx, g, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapExecute]) error {
		outcome, runErr := run(authCtx)
		if outcome != nil && outcome.IsValid() {
			_ = auth.ReportOutcome(outcome)
		}
		return runErr
	})
}

// WithAuthorizedStdioFwd 以同步作用域闭包授权并包裹入站原生 OpenSSH MUX_C_NEW_STDIO_FWD 完整生命周期，
// 携带单实例 (NodeID, Endpoint, PlanDigest) 强制经 CapTunnel 与 NodeOverrides 校验，
// 执行完毕后方退出 gate.WithAuthorized 落盘 AuditPhaseFinalized 与 .lock 注销。
//
//xops:syncclosure
func (h *NativeMuxAuthHub) WithAuthorizedStdioFwd(
	ctx context.Context,
	req mux.NativeStdioFwdRequest,
	run func(authCtx context.Context) error,
) error {
	if run == nil {
		return ports.ErrNilCallback
	}
	g := h.activeGate()
	if g == nil {
		return domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyEngineNativeMuxDenied)
	}
	gateReq, err := buildNativeStdioGateReq(req)
	if err != nil {
		return domi18n.WrapSentinel(ports.ErrPermissionDenied, err)
	}
	return gate.WithAuthorized[security.CapTunnel](ctx, g, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapTunnel]) error {
		return run(authCtx)
	})
}

func buildNativeSessionGateReq(req mux.NativeSessionRequest) (gate.GateRequest[security.CapExecute], error) {
	var zero gate.GateRequest[security.CapExecute]
	nodeID, nodeIDs, err := resolveNativeMuxTarget(req.NodeID, req.TargetBinding)
	if err != nil {
		return zero, err
	}
	action := nativeSessionAction(req)
	params := map[string]string{
		"want_tty":   strconv.FormatBool(req.WantTTY),
		"want_agent": strconv.FormatBool(req.WantAgent),
	}
	if req.Subsystem {
		params["subsystem"] = "true"
	}
	if term := strings.TrimSpace(req.Term); term != "" {
		params["term"] = security.SanitizePromptText(term)
	}
	var cmdDig algebraic.Option[security.Digest]
	if req.Command != "" {
		cmdDig = algebraic.Some(security.DigestBytes([]byte(req.Command)))
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:    security.CapabilityExecute,
		Tool:          "mux_native",
		Action:        action,
		NodeID:        nodeID,
		NodeIDs:       nodeIDs,
		Endpoint:      req.Endpoint,
		PlanDigest:    toSecurityPlanDigest(req.PlanDigest),
		CommandDigest: cmdDig,
		Parameters:    params,
	})
	if err != nil {
		return zero, err
	}
	risk := security.RiskModerate
	if req.WantAgent {
		risk = security.RiskDangerous
	}
	return gate.NewGateRequest[security.CapExecute](gate.GateRequestSpec[security.CapExecute]{
		Binding:      binding,
		Risk:         risk,
		ScopeSummary: "native mux " + action,
		CommandTexts: splitNativeCommandTexts(req.Command),
	})
}

func buildNativeStdioGateReq(req mux.NativeStdioFwdRequest) (gate.GateRequest[security.CapTunnel], error) {
	var zero gate.GateRequest[security.CapTunnel]
	nodeID, nodeIDs, err := resolveNativeMuxTarget(req.NodeID, req.TargetBinding)
	if err != nil {
		return zero, err
	}
	ch, err := netaddr.ParseCanonicalHost(req.Host)
	if err != nil {
		return zero, err
	}
	hp, err := netaddr.NewHostPort(ch, req.Port)
	if err != nil {
		return zero, err
	}
	target := hp.String()
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityTunnel,
		Tool:       "mux_native",
		Action:     "native_stdio_forward",
		NodeID:     nodeID,
		NodeIDs:    nodeIDs,
		Endpoint:   req.Endpoint,
		PlanDigest: toSecurityPlanDigest(req.PlanDigest),
		Parameters: map[string]string{"target_addr": target},
	})
	if err != nil {
		return zero, err
	}
	return gate.NewGateRequest[security.CapTunnel](gate.GateRequestSpec[security.CapTunnel]{
		Binding:      binding,
		Risk:         security.RiskModerate,
		ScopeSummary: "native mux stdio forward " + target,
	})
}

func resolveNativeMuxTarget(rawNodeID string, tbOpt algebraic.Option[plan.TargetPolicyBinding]) (string, []string, error) {
	tb, hasTB := tbOpt.Get()
	if !hasTB {
		return rawNodeID, nil, nil
	}
	if !tb.IsValid() {
		return "", nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "target_binding"))
	}
	if rawNodeID != "" && rawNodeID != tb.SlotID() {
		return "", nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonMismatch, domi18n.Str("field", "node_id"), domi18n.BoundStr("actual", rawNodeID), domi18n.BoundStr("expected", tb.SlotID()))
	}
	return tb.SlotID(), tb.GateNodeIDs(), nil
}

func toSecurityPlanDigest(pdOpt algebraic.Option[plan.PlanDigest]) algebraic.Option[security.Digest] {
	if pd, ok := pdOpt.Get(); ok && pd.IsValid() {
		return algebraic.Some(pd.SecurityDigest())
	}
	return algebraic.None[security.Digest]()
}

func nativeSessionAction(req mux.NativeSessionRequest) string {
	switch {
	case req.Subsystem:
		return "native_subsystem"
	case req.Command == "":
		return "native_shell"
	default:
		return "native_exec"
	}
}

func splitNativeCommandTexts(raw string) []string {
	if raw == "" {
		return nil
	}
	out := []string{raw}
	if !strings.ContainsAny(raw, "\r\n") {
		return out
	}
	seen := map[string]struct{}{raw: {}}
	norm := strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	for line := range strings.SplitSeq(norm, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; !dup {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	return out
}
