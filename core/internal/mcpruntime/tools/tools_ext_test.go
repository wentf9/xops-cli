package tools_test

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestRegistry_FailClosedGuardsAndTransferBindingZero(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertZeroGuards(t)

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260502)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	defer func() { _ = auditSink.Close() }()

	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{Gate: g})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	if _, code, err := reg.CallTool(context.Background(), "nonexistent", jsontext.Value(`{}`), nil); !errors.Is(err, protocol.ErrToolNotFound) || code != protocol.CodeMethodNotFound {
		t.Fatalf("未知工具期望 protocol.ErrToolNotFound(-32601)，实际 code=%d err=%v", code, err)
	}
	if _, _, err := reg.CallTool(context.Background(), protocol.ToolNameFile, jsontext.Value(`{"action":"read","target":"h"}`), nil); !errors.Is(err, tools.ErrServiceUnavailable) {
		t.Fatalf("未注入 TransferService 期望 ErrServiceUnavailable，实际=%v", err)
	}
	var zeroOp security.OperationID
	if _, ok := reg.LookupTransfer(zeroOp); ok {
		t.Fatalf("空绑定表 LookupTransfer 必须返回 false")
	}
	reg.ClearTrackedHandles()

	triggerStrictAgentHalt(t, g, auditClust, auditSink)
	if _, code, err := reg.CallTool(
		context.Background(),
		protocol.ToolNameNodes,
		jsontext.Value(`{"action":"list_nodes"}`),
		nil,
	); !errors.Is(err, gate.ErrGateHalted) || code != protocol.CodeGateHalted {
		t.Fatalf("Halted 后 CallTool 期望 gate.ErrGateHalted(-32001)，实际 code=%d err=%v", code, err)
	}
}

func TestRegistry_CallTool_NilApproverNeverFallsBackToHostTTY(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261207)
	sink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	defer func() { _ = sink.Close() }()

	hostTTY := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	hostTTY.SetPolicy(ports.ApprovalDecisionApproved, "host-tty-allow", nil, false)
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskSafe})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink,
		Approver: hostTTY, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	var emptyGraph inventory.Graph
	st, err := sim.NewSimInventoryStore(emptyGraph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{Store: st, Gate: g, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{Gate: g, Inventory: invSvc})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	resNil, codeNil, errNil := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"list_nodes"}`), nil)
	if !errors.Is(errNil, gate.ErrApprovalRequired) || codeNil != protocol.CodeApprovalRequired ||
		!resNil.IsError || !strings.Contains(string(resNil.StructuredContent), `"elicitation_unsupported"`) {
		t.Fatalf("nil approver 期望 -32002/elicitation_unsupported，实际 code=%d body=%s err=%v", codeNil, resNil.StructuredContent, errNil)
	}
	if hostTTY.PromptCount() != 0 {
		t.Fatalf("MCP CallTool(nil) 绝不可回落至宿主 TTY，实际 hostTTY.PromptCount=%d", hostTTY.PromptCount())
	}

	mcpPort := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
	mcpPort.SetPolicy(ports.ApprovalDecisionApproved, "mcp-ok", nil, false)
	resOK, codeOK, errOK := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"list_nodes"}`), mcpPort)
	if errOK != nil || codeOK != 0 || resOK.IsError || mcpPort.PromptCount() != 1 || hostTTY.PromptCount() != 0 {
		t.Fatalf("显式受信任通道批准失败: code=%d isErr=%v err=%v mcpCount=%d ttyCount=%d", codeOK, resOK.IsError, errOK, mcpPort.PromptCount(), hostTTY.PromptCount())
	}

	assertSimApprovalOutcomeMatrix(t, ctx, reg, clk, hostTTY)
}

func assertSimApprovalOutcomeMatrix(t *testing.T, ctx context.Context, reg *tools.Registry, clk *sim.SimClock, hostTTY *sim.SimApprovalPort) {
	t.Helper()
	cases := []struct {
		name        string
		buildPort   func() *sim.SimApprovalPort
		wantErr     error
		wantRPCCode int
		wantSubCode string
		wantPrompts uint64
	}{
		{
			name: "unavailable_channel",
			buildPort: func() *sim.SimApprovalPort {
				return sim.NewSimApprovalPort(false, ports.ApprovalChannelMCPElicitation)
			},
			wantErr: gate.ErrApprovalRequired, wantRPCCode: protocol.CodeApprovalRequired, wantSubCode: "elicitation_unsupported", wantPrompts: 0,
		},
		{
			name: "denied_decision",
			buildPort: func() *sim.SimApprovalPort {
				p := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
				p.SetDecision(ports.ApprovalDecisionDenied)
				return p
			},
			wantErr: gate.ErrApprovalRejected, wantRPCCode: protocol.CodeAuthorizationDenied, wantSubCode: "approval_rejected", wantPrompts: 1,
		},
		{
			name: "canceled_decision",
			buildPort: func() *sim.SimApprovalPort {
				p := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
				p.SetDecision(ports.ApprovalDecisionCanceled)
				return p
			},
			wantErr: gate.ErrApprovalCanceled, wantRPCCode: protocol.CodeAuthorizationDenied, wantSubCode: "approval_canceled", wantPrompts: 1,
		},
		{
			name: "expired_during_prompt",
			buildPort: func() *sim.SimApprovalPort {
				p := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
				p.SetDecision(ports.ApprovalDecisionApproved)
				p.SetOnPrompt(func(context.Context, ports.ApprovalPromptRequest) { clk.Advance(10 * time.Minute) })
				return p
			},
			wantErr: gate.ErrApprovalExpired, wantRPCCode: protocol.CodeAuthorizationDenied, wantSubCode: "approval_expired", wantPrompts: 1,
		},
		{
			name: "tampered_digest",
			buildPort: func() *sim.SimApprovalPort {
				p := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
				p.SetPolicy(ports.ApprovalDecisionApproved, "tamper", nil, true)
				return p
			},
			wantErr: gate.ErrApprovalMismatch, wantRPCCode: protocol.CodeAuthorizationDenied, wantSubCode: "authorization_denied", wantPrompts: 1,
		},
	}
	for _, tc := range cases {
		p := tc.buildPort()
		res, code, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"list_nodes"}`), p)
		if !errors.Is(err, tc.wantErr) || code != tc.wantRPCCode || !res.IsError ||
			!strings.Contains(string(res.StructuredContent), `"`+tc.wantSubCode+`"`) || p.PromptCount() != tc.wantPrompts {
			t.Fatalf("%s 失配: code=%d body=%s err=%v prompts=%d", tc.name, code, res.StructuredContent, err, p.PromptCount())
		}
		if hostTTY.PromptCount() != 0 {
			t.Fatalf("%s 严禁回落至宿主 TTY: ttyCount=%d", tc.name, hostTTY.PromptCount())
		}
	}
}

func assertZeroGuards(t *testing.T) {
	t.Helper()
	var zeroBinding tools.TransferBinding
	if zeroBinding.IsValid() || zeroBinding.TotalBytes() != 0 || zeroBinding.NodeID() != "" {
		t.Fatalf("零值 TransferBinding 必须无效")
	}
	var zeroReg tools.Registry
	if _, _, err := zeroReg.CallTool(context.Background(), protocol.ToolNameNodes, jsontext.Value(`{}`), nil); !errors.Is(err, tools.ErrRegistryNotInitialized) {
		t.Fatalf("零值 Registry 期望 ErrRegistryNotInitialized，实际=%v", err)
	}
	if _, err := tools.NewRegistry(tools.RegistryConfig{}); err == nil {
		t.Fatalf("缺少 Gate 的 RegistryConfig 必须失败关闭")
	}
}

func triggerStrictAgentHalt(t *testing.T, g *gate.Gate, clust *sim.SimAuditCluster, sink *sim.SimAuditSink) {
	t.Helper()
	sink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterAuthorized {
			clust.SetENOSPC(true)
		}
	})
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapInspect](), Tool: "test", Action: "probe", NodeID: "n1",
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	gReq, err := gate.NewGateRequest[security.CapInspect](gate.GateRequestSpec[security.CapInspect]{
		Binding: binding, Risk: security.RiskSafe, ScopeSummary: "trigger halt",
	})
	if err != nil {
		t.Fatalf("NewGateRequest: %v", err)
	}
	_ = gate.WithAuthorized[security.CapInspect](context.Background(), g, gReq, func(context.Context, gate.Authorized[security.CapInspect]) error {
		return nil
	})
	sink.SetBoundaryHook(nil)
	clust.SetENOSPC(false)
	if !g.IsHalted() {
		t.Fatalf("期望 Gate 进入 Halted")
	}
}

func TestRegistry_CallToolWithMeta_GateHaltedDominatesNonNilToolError(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260416)
	clust := sim.NewSimAuditCluster()
	sink, err := clust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	defer func() { _ = sink.Close() }()

	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink,
		Reconciler: clust, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	var emptyGraph inventory.Graph
	invStore, err := sim.NewSimInventoryStore(emptyGraph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: invStore, Gate: g, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{Gate: g, Inventory: invSvc, Clock: clk})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	// Simulate Gate.Halt() firing concurrently right as a tool returns a non-halted error (e.g., host not found).
	sink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterFinalized {
			g.Halt("concurrent_halt", ports.ErrAuditPostWrite)
		}
	})
	res, code, callErr := reg.CallTool(context.Background(), protocol.ToolNameNodes, jsontext.Value(`{"action":"get_host","id":"missing-host"}`), nil)
	sink.SetBoundaryHook(nil)
	if !g.IsHalted() {
		t.Fatalf("测试钩子未触发 Gate Halted")
	}
	if !errors.Is(callErr, gate.ErrGateHalted) || code != protocol.CodeGateHalted || !res.IsError {
		t.Fatalf("工具返回非空错误期间若 Gate Halted 必须主导返回 CodeGateHalted(-32001): code=%d err=%v res=%+v", code, callErr, res)
	}
}

func newNodesRegistryForHaltTests(t *testing.T, seed uint64, threshold security.RiskLevel) (*tools.Registry, *gate.Gate, *sim.SimAuditSink, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(seed)
	clust := sim.NewSimAuditCluster()
	sink, err := clust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: threshold})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink,
		Reconciler: clust, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	var emptyGraph inventory.Graph
	invStore, err := sim.NewSimInventoryStore(emptyGraph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: invStore, Gate: g, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{Gate: g, Inventory: invSvc, Clock: clk})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg, g, sink, func() { _ = sink.Close() }
}

func TestRegistry_CallToolWithMeta_ClientCancelVsOperatorCancelOnGateHalt(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertRegistryClientCancelNilErrStaysUnsupersededOnSiblingHalt(t)
	assertRegistryOperatorApprovalCanceledUpgradesOnSiblingHalt(t)
	assertRegistryClientCancelPreHaltedCheckNotUpgraded(t)
}

func assertRegistryClientCancelNilErrStaysUnsupersededOnSiblingHalt(t *testing.T) {
	t.Helper()
	reg, g, sink, cleanup := newNodesRegistryForHaltTests(t, 20260417, security.RiskDangerous)
	defer cleanup()

	reqCtx, cancelReq := context.WithCancelCause(context.Background())
	defer cancelReq(nil)

	// Tool completes cleanly (err == nil), while client cancels and a sibling halts Gate
	// right before CallToolWithMeta's post-call r.gate.IsHalted() check.
	sink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterFinalized {
			cancelReq(session.ErrClientCancelled)
			g.Halt("sibling_halt", ports.ErrAuditPostWrite)
		}
	})
	res, code, err := reg.CallTool(reqCtx, protocol.ToolNameNodes, jsontext.Value(`{"action":"list_nodes"}`), nil)
	sink.SetBoundaryHook(nil)
	if !g.IsHalted() {
		t.Fatal("expected Gate to be halted by boundary hook")
	}
	if err != nil || code == protocol.CodeGateHalted || res.IsError {
		t.Fatalf("client-cancelled err==nil with sibling halt must NOT upgrade to GateHalted: code=%d err=%v res=%+v", code, err, res)
	}
}

type haltAfterPromptApprovalPort struct {
	inner    ports.ApprovalPort
	onPrompt func()
}

func (p haltAfterPromptApprovalPort) CanApprove() bool               { return p.inner.CanApprove() }
func (p haltAfterPromptApprovalPort) Channel() ports.ApprovalChannel { return p.inner.Channel() }
func (p haltAfterPromptApprovalPort) PromptApproval(ctx context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
	resp, err := p.inner.PromptApproval(ctx, req)
	if p.onPrompt != nil {
		p.onPrompt()
	}
	return resp, err
}

func assertRegistryOperatorApprovalCanceledUpgradesOnSiblingHalt(t *testing.T) {
	t.Helper()
	reg, g, _, cleanup := newNodesRegistryForHaltTests(t, 20260418, security.RiskSafe)
	defer cleanup()

	// Operator cancels in the approval UI (ctxCause == nil) while a sibling halts Gate
	// (invoked outside recordDeniedAudit's deniedWriteMu.RLock() to avoid re-entrant self-deadlock).
	opCancelPort := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
	opCancelPort.SetDecision(ports.ApprovalDecisionCanceled)
	wrappedPort := haltAfterPromptApprovalPort{
		inner: opCancelPort,
		onPrompt: func() {
			g.Halt("sibling_halt_after_op_cancel", ports.ErrAuditPostWrite)
		},
	}
	res, code, err := reg.CallTool(context.Background(), protocol.ToolNameNodes, jsontext.Value(`{"action":"list_nodes"}`), wrappedPort)
	if !g.IsHalted() {
		t.Fatal("expected Gate to be halted by approval hook")
	}
	if !errors.Is(err, gate.ErrGateHalted) || code != protocol.CodeGateHalted || !res.IsError {
		t.Fatalf("operator ErrApprovalCanceled (ctxCause==nil) + sibling halt MUST upgrade to -32001: code=%d err=%v res=%+v", code, err, res)
	}
}

func assertRegistryClientCancelPreHaltedCheckNotUpgraded(t *testing.T) {
	t.Helper()
	reg, g, _, cleanup := newNodesRegistryForHaltTests(t, 20260419, security.RiskDangerous)
	defer cleanup()

	reqCtx, cancelReq := context.WithCancelCause(context.Background())
	defer cancelReq(nil)
	cancelReq(session.ErrClientCancelled)
	g.Halt("sibling_halt_pre_call", ports.ErrAuditPostWrite)

	_, code, err := reg.CallTool(reqCtx, protocol.ToolNameNodes, jsontext.Value(`{"action":"list_nodes"}`), nil)
	if code == protocol.CodeGateHalted || errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("already client-cancelled request entering pre-call halted check must NOT upgrade to GateHalted: code=%d err=%v", code, err)
	}
	if !errors.Is(err, session.ErrClientCancelled) {
		t.Fatalf("expected session.ErrClientCancelled, got code=%d err=%v", code, err)
	}
}

func newExecBatchRegistryForHaltTests(t *testing.T, seed uint64, threshold security.RiskLevel) (*tools.Registry, *gate.Gate, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(seed)
	clust := sim.NewSimAuditCluster()
	sink, err := clust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: threshold})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink,
		Reconciler: clust, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	graph := buildSingleNodeExecGraph(t)
	invStore, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: invStore, Gate: g, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{
		Gate: g, Inventory: invSvc, Clock: clk,
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg, g, func() {
		reg.CloseEphemeralHandles(context.Background())
		_ = sink.Close()
	}
}

func mustCompletedExecOutcome(t *testing.T) execution.ExecutionOutcome {
	t.Helper()
	out, err := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	if err != nil {
		t.Fatalf("NewOutcomeCompleted: %v", err)
	}
	return out
}

func buildSingleNodeExecGraph(t *testing.T) inventory.Graph {
	t.Helper()
	hID, err := inventory.ParseHostID("h-n1")
	if err != nil {
		t.Fatalf("ParseHostID: %v", err)
	}
	ep, err := netaddr.ParseEndpoint("10.50.0.1:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	host, err := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	iID, err := inventory.ParseIdentityID("id-ops")
	if err != nil {
		t.Fatalf("ParseIdentityID: %v", err)
	}
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: user, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	nID, err := inventory.ParseNodeID("n1")
	if err != nil {
		t.Fatalf("ParseNodeID: %v", err)
	}
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(iID), Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{node},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return graph
}

func TestRegistry_ExecAndBatchExec_ClientCancelVsSiblingHalt(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertExecNilErrClientCancelSuppressedOnSiblingHalt(t)
	assertExecUncancelledAndOpCancelUpgradeOnSiblingHalt(t)
	assertBatchExecNilErrClientCancelSuppressedOnSiblingHalt(t)
	assertBatchExecClientCancelErrSuppressedOnSiblingHalt(t)
	assertBatchExecUncancelledAndOpCancelUpgradeOnSiblingHalt(t)
}

func assertExecNilErrClientCancelSuppressedOnSiblingHalt(t *testing.T) {
	t.Helper()
	reg, g, cleanup := newExecBatchRegistryForHaltTests(t, 20260421, security.RiskDangerous)
	defer cleanup()

	reqCtx, cancelReq := context.WithCancelCause(context.Background())
	defer cancelReq(nil)
	okOut := mustCompletedExecOutcome(t)
	tools.SetExecBatchTestHooks(reg, func(_ context.Context, _ ucsess.ExecRequest) (execution.ExecutionOutcome, error) {
		cancelReq(session.ErrClientCancelled)
		g.Halt("sibling_halt_after_exec", ports.ErrAuditPostWrite)
		return okOut, nil
	}, func(_ context.Context, _ ucsess.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
		cancelReq(session.ErrClientCancelled)
		g.Halt("sibling_halt_after_exec_priv", ports.ErrAuditPostWrite)
		return okOut, nil
	}, nil)

	res, code, err := reg.CallTool(reqCtx, protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"exec","target":"n1","command":"echo hi"}`), nil)
	if !g.IsHalted() {
		t.Fatalf("expected Gate to be halted during exec: code=%d err=%v res=%+v", code, err, res)
	}
	if err != nil || code == protocol.CodeGateHalted || res.IsError {
		t.Fatalf("client-cancelled exec (execErr==nil) + sibling halt must stay suppressed: code=%d err=%v res=%+v", code, err, res)
	}

	// Also cover exec_privileged path through checkExecOutcomeError.
	reg2, g2, cleanup2 := newExecBatchRegistryForHaltTests(t, 20260428, security.RiskDangerous)
	defer cleanup2()
	privCtx, cancelPriv := context.WithCancelCause(context.Background())
	defer cancelPriv(nil)
	tools.SetExecBatchTestHooks(reg2, nil, func(_ context.Context, _ ucsess.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
		cancelPriv(session.ErrClientCancelled)
		g2.Halt("sibling_halt_after_exec_priv", ports.ErrAuditPostWrite)
		return okOut, nil
	}, nil)
	res2, code2, err2 := reg2.CallTool(privCtx, protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"exec_privileged","target":"n1","command":"echo hi","privilege_method":"sudo"}`), nil)
	if !g2.IsHalted() || err2 != nil || code2 == protocol.CodeGateHalted || res2.IsError {
		t.Fatalf("client-cancelled exec_privileged (execErr==nil) + sibling halt must stay suppressed: halted=%v code=%d err=%v res=%+v", g2.IsHalted(), code2, err2, res2)
	}
}

func assertExecUncancelledAndOpCancelUpgradeOnSiblingHalt(t *testing.T) {
	t.Helper()
	okOut := mustCompletedExecOutcome(t)
	// 1. Uncancelled exec (execErr==nil) + sibling halt -> upgrades to -32001.
	reg1, g1, cleanup1 := newExecBatchRegistryForHaltTests(t, 20260422, security.RiskDangerous)
	defer cleanup1()
	tools.SetExecBatchTestHooks(reg1, func(_ context.Context, _ ucsess.ExecRequest) (execution.ExecutionOutcome, error) {
		g1.Halt("sibling_halt_uncancelled_exec", ports.ErrAuditPostWrite)
		return okOut, nil
	}, nil, nil)
	res1, code1, err1 := reg1.CallTool(context.Background(), protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"exec","target":"n1","command":"echo hi"}`), nil)
	if !g1.IsHalted() || !errors.Is(err1, gate.ErrGateHalted) || code1 != protocol.CodeGateHalted || !res1.IsError {
		t.Fatalf("uncancelled exec + sibling halt MUST upgrade to -32001: halted=%v code=%d err=%v res=%+v", g1.IsHalted(), code1, err1, res1)
	}

	// 2. Operator ErrApprovalCanceled on exec + sibling halt -> upgrades to -32001.
	reg2, g2, cleanup2 := newExecBatchRegistryForHaltTests(t, 20260423, security.RiskModerate)
	defer cleanup2()
	tools.SetExecBatchTestHooks(reg2, func(_ context.Context, _ ucsess.ExecRequest) (execution.ExecutionOutcome, error) {
		g2.Halt("sibling_halt_op_cancel_exec", ports.ErrAuditPostWrite)
		return nil, gate.ErrApprovalCanceled
	}, nil, nil)
	res2, code2, err2 := reg2.CallTool(context.Background(), protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"exec","target":"n1","command":"echo hi","risk":"moderate"}`), nil)
	if !g2.IsHalted() || !errors.Is(err2, gate.ErrGateHalted) || code2 != protocol.CodeGateHalted || !res2.IsError {
		t.Fatalf("operator ErrApprovalCanceled on exec + sibling halt MUST upgrade to -32001: halted=%v code=%d err=%v res=%+v", g2.IsHalted(), code2, err2, res2)
	}
}

func assertBatchExecNilErrClientCancelSuppressedOnSiblingHalt(t *testing.T) {
	t.Helper()
	reg, g, cleanup := newExecBatchRegistryForHaltTests(t, 20260424, security.RiskDangerous)
	defer cleanup()

	reqCtx, cancelReq := context.WithCancelCause(context.Background())
	defer cancelReq(nil)
	tools.SetExecBatchTestHooks(reg, nil, nil, func(_ context.Context, _ ucauto.BatchExecRequest) (ucauto.BatchExecReport, error) {
		cancelReq(session.ErrClientCancelled)
		g.Halt("sibling_halt_after_batch_exec", ports.ErrAuditPostWrite)
		return algebraic.Zero[ucauto.BatchExecReport](), nil
	})
	_, code, err := reg.CallTool(reqCtx, protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"batch_exec","targets":["n1"],"command":"echo hi"}`), nil)
	if !g.IsHalted() {
		t.Fatalf("expected Gate to be halted during batch_exec: code=%d err=%v", code, err)
	}
	if code == protocol.CodeGateHalted || errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("client-cancelled batch_exec (runErr==nil) + sibling halt must stay suppressed (not upgraded to GateHalted): code=%d err=%v", code, err)
	}
}

func assertBatchExecClientCancelErrSuppressedOnSiblingHalt(t *testing.T) {
	t.Helper()
	reg, g, cleanup := newExecBatchRegistryForHaltTests(t, 20260425, security.RiskModerate)
	defer cleanup()

	reqCtx, cancelReq := context.WithCancelCause(context.Background())
	defer cancelReq(nil)
	tools.SetExecBatchTestHooks(reg, nil, nil, func(_ context.Context, _ ucauto.BatchExecRequest) (ucauto.BatchExecReport, error) {
		cancelReq(session.ErrClientCancelled)
		g.Halt("sibling_halt_after_batch_client_cancel", ports.ErrAuditPostWrite)
		return algebraic.Zero[ucauto.BatchExecReport](), fmt.Errorf("%w: %w", context.Canceled, session.ErrClientCancelled)
	})
	_, code, err := reg.CallTool(reqCtx, protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"batch_exec","targets":["n1"],"command":"echo hi","risk":"moderate"}`), nil)
	if !g.IsHalted() {
		t.Fatal("expected Gate to be halted during batch_exec client-cancel")
	}
	if code == protocol.CodeGateHalted || errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("client-cancelled batch_exec (client-cancel runErr) + sibling halt must stay suppressed: code=%d err=%v", code, err)
	}
	if !errors.Is(err, session.ErrClientCancelled) {
		t.Fatalf("expected session.ErrClientCancelled preserved, got code=%d err=%v", code, err)
	}
}

func assertBatchExecUncancelledAndOpCancelUpgradeOnSiblingHalt(t *testing.T) {
	t.Helper()
	// 1. Uncancelled batch_exec (runErr==nil) + sibling halt -> upgrades to -32001.
	reg1, g1, cleanup1 := newExecBatchRegistryForHaltTests(t, 20260426, security.RiskDangerous)
	defer cleanup1()
	tools.SetExecBatchTestHooks(reg1, nil, nil, func(_ context.Context, _ ucauto.BatchExecRequest) (ucauto.BatchExecReport, error) {
		g1.Halt("sibling_halt_uncancelled_batch", ports.ErrAuditPostWrite)
		return algebraic.Zero[ucauto.BatchExecReport](), nil
	})
	res1, code1, err1 := reg1.CallTool(context.Background(), protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"batch_exec","targets":["n1"],"command":"echo hi"}`), nil)
	if !g1.IsHalted() || !errors.Is(err1, gate.ErrGateHalted) || code1 != protocol.CodeGateHalted || !res1.IsError {
		t.Fatalf("uncancelled batch_exec + sibling halt MUST upgrade to -32001: halted=%v code=%d err=%v res=%+v", g1.IsHalted(), code1, err1, res1)
	}

	// 2. Operator ErrApprovalCanceled on batch_exec + sibling halt -> upgrades to -32001.
	reg2, g2, cleanup2 := newExecBatchRegistryForHaltTests(t, 20260427, security.RiskModerate)
	defer cleanup2()
	tools.SetExecBatchTestHooks(reg2, nil, nil, func(_ context.Context, _ ucauto.BatchExecRequest) (ucauto.BatchExecReport, error) {
		g2.Halt("sibling_halt_op_cancel_batch", ports.ErrAuditPostWrite)
		return algebraic.Zero[ucauto.BatchExecReport](), gate.ErrApprovalCanceled
	})
	res2, code2, err2 := reg2.CallTool(context.Background(), protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"batch_exec","targets":["n1"],"command":"echo hi","risk":"moderate"}`), nil)
	if !g2.IsHalted() || !errors.Is(err2, gate.ErrGateHalted) || code2 != protocol.CodeGateHalted || !res2.IsError {
		t.Fatalf("operator ErrApprovalCanceled on batch_exec + sibling halt MUST upgrade to -32001: halted=%v code=%d err=%v res=%+v", g2.IsHalted(), code2, err2, res2)
	}
}
