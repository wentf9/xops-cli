package tools

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestP2Fix_TunnelTTL_CloseRaceAndStrictSafeBusEvent 验证：
//  1. CloseEphemeralHandles 后 r.closed 置位，后续 registerForwardAndTTL / scheduleTunnelTTLLocked 立即返回 ErrClosed 且绝不重建 ttlNursery；
//  2. ApprovalThreshold=RiskSafe 下，TTL 到期仍无条件发射 SystemBus tunnel_ttl_expired 事件且不制造孤儿 pending challenge。
func TestP2Fix_TunnelTTL_CloseRaceAndStrictSafeBusEvent(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertClosedRegistryRejectsStartAndNoNursery(t)
	assertStrictSafePolicyStillPublishesTTLBusEvent(t)
}

func assertClosedRegistryRejectsStartAndNoNursery(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	h := newP2ToolHarness(t, false)
	h.reg.CloseEphemeralHandles(ctx)

	th := mustTestTunnelHandle(t, h.rng, 1)
	meta := &tunnelMetaRecord{kind: toolutil.TunnelKindForward, target: "n1", targetBinding: mustTestManagedPolicyBinding(t, "n1"), requestID: "req-closed"}
	if err := h.reg.registerForwardAndTTL(ctx, th, meta, 30, protocol.CallToolResult{}, nil); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("关闭后 registerForwardAndTTL 期望 ErrClosed，实际=%v", err)
	}
	h.reg.mu.Lock()
	hasNursery := h.reg.ttlNursery != nil
	tracked := len(h.reg.tunnelHandles)
	h.reg.mu.Unlock()
	if hasNursery || tracked != 0 {
		t.Fatalf("关闭后绝不可重建 ttlNursery 或登记句柄: hasNursery=%v tracked=%d", hasNursery, tracked)
	}
}

func assertStrictSafePolicyStillPublishesTTLBusEvent(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261203)
	bus, _ := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 16})
	sub, _ := bus.Subscribe()
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskSafe, NoElicitFallback: gate.NoElicitFallbackChallenge,
	})
	g, _ := gate.NewGate(gate.GateConfig{Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork()})
	reg, _ := NewRegistry(RegistryConfig{Gate: g, Clock: clk, SystemBus: bus})
	defer func() {
		reg.CloseEphemeralHandles(ctx)
		sub.Close()
		bus.Close()
		_ = auditSink.Close()
	}()

	h := mustTestTunnelHandle(t, rng, 1)
	tok := h.String()
	reg.mu.Lock()
	reg.tunnelHandles[tok] = h
	meta := &tunnelMetaRecord{
		kind: toolutil.TunnelKindForward, handleToken: tok, target: "n1", targetBinding: mustTestManagedPolicyBinding(t, "n1"),
		traceID: toolutil.DeriveTunnelTTLTraceID(ctx, tok),
	}
	reg.tunnelMeta[tok] = meta
	if err := reg.scheduleTunnelTTLLocked(meta, 10); err != nil {
		reg.mu.Unlock()
		t.Fatalf("scheduleTunnelTTLLocked: %v", err)
	}
	reg.mu.Unlock()

	clk.Advance(11 * time.Second)
	waitTunnelTTLExpiredDiagnostic(t, sub)
	if len(auditClust.Entries()) != 0 {
		t.Fatalf("ApprovalThreshold=RiskSafe 下后台 TTL 清理不得创建审批审计/挑战，实际=%d", len(auditClust.Entries()))
	}
}

// TestP2Fix_FoldBudgetTrueTailAndNonSpilledRemoteCacheOmitArtifactID 验证：
//  1. stdout=700B + stderr=700B 在 max_inline_bytes=1024 下联合预览严格 <= 1024B 且带 [output folded] 标记；
//  2. 输出超出 ExecCaptureBuffer 主上限时，FoldCapturePair 仍保留全流真实末尾字节；
//  3. remote_cache 未触发落盘且无错时省略 artifact_id。
func TestP2Fix_FoldBudgetTrueTailAndNonSpilledRemoteCacheOmitArtifactID(t *testing.T) {
	defer goleak.VerifyNone(t)
	outP, errP := toolutil.FoldPreviewPair([]byte(strings.Repeat("A", 700)), []byte(strings.Repeat("B", 700)), 1024)
	if len(outP)+len(errP) > 1024 {
		t.Fatalf("联合折叠预览超出 max_inline_bytes=1024: out=%d err=%d", len(outP), len(errP))
	}
	if !strings.Contains(outP, "[output folded]") || !strings.Contains(errP, "[output folded]") {
		t.Fatalf("双流均超限时必须携带折叠标记: out=%q err=%q", outP, errP)
	}

	capOut := toolutil.NewExecCaptureBuffer(8192)
	capErr := toolutil.NewExecCaptureBuffer(8192)
	_, _ = capOut.Write([]byte("HEAD_START_" + strings.Repeat("x", 16384) + "_TRUE_TAIL_END"))
	headTailOut, _ := toolutil.FoldCapturePair(capOut, capErr, 16384)
	if !strings.Contains(headTailOut, "HEAD_START_") || !strings.Contains(headTailOut, "_TRUE_TAIL_END") {
		t.Fatalf("超主缓冲上限时必须保留真头与真尾: got=%q", headTailOut)
	}

	smallOut := toolutil.NewExecCaptureBuffer(4096)
	_, _ = smallOut.Write([]byte("tiny"))
	completed, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	res, err := toolutil.FinalizeRemoteSpillResult("n1", ucsess.ExecSpillResult{
		Outcome: completed,
		Spill:   ucsess.RemoteSpillResult{ArtifactID: "should-not-appear", Spilled: false},
	}, smallOut, toolutil.NewExecCaptureBuffer(4096), 2048)
	if err != nil {
		t.Fatalf("FinalizeRemoteSpillResult: %v", err)
	}
	body := decodeToolResultMap(t, res)
	if _, hasID := body["artifact_id"]; hasID {
		t.Fatalf("未落盘且无 SpillError 时必须省略 artifact_id，实际=%+v", body)
	}
}
