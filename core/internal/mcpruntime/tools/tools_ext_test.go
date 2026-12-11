package tools_test

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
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
