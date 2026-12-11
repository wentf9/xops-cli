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

//xops:opaque
//xops:failclosed
type NativeMuxAuthHub struct {
	allowNative bool
	valid       bool
	mcpAttached atomic.Bool
	closed      atomic.Bool
	gatePtr     atomic.Pointer[gate.Gate]
}

func NewNativeMuxAuthHub(allowNative bool) *NativeMuxAuthHub {
	return &NativeMuxAuthHub{allowNative: allowNative, valid: true}
}

func (h *NativeMuxAuthHub) BindGate(g *gate.Gate) {
	if h != nil && h.valid {
		h.gatePtr.Store(g)
	}
}

func (h *NativeMuxAuthHub) MarkMCPAttached() {
	if h != nil && h.valid {
		h.mcpAttached.Store(true)
	}
}

func (h *NativeMuxAuthHub) IsMCPAttached() bool {
	if h == nil || !h.valid {
		return true
	}
	return h.mcpAttached.Load()
}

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
	scopeSum := "native mux " + action
	if req.Command != "" {
		scopeSum += ": " + security.RedactInlineSecrets(req.Command)
	}
	return gate.NewGateRequest[security.CapExecute](gate.GateRequestSpec[security.CapExecute]{
		Binding:      binding,
		Risk:         risk,
		ScopeSummary: scopeSum,
		AuditCommand: req.Command,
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
		return "", nil, domi18n.EF(
			ports.ErrInvalidArgument,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "node_id"),
			domi18n.BoundStr("actual", rawNodeID),
			domi18n.BoundStr("expected", tb.SlotID()),
		)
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
