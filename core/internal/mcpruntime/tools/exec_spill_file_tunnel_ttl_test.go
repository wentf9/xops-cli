package tools

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type p2ToolHarness struct {
	clk        *sim.SimClock
	rng        *sim.SeededRand
	bus        *events.SystemBus
	auditClust *sim.SimAuditCluster
	auditSink  *sim.SimAuditSink
	scopedFS   *sim.SimScopedRootFS
	artRoot    pathalg.LocalDir
	gate       *gate.Gate
	reg        *Registry
}

func newP2ToolHarness(t *testing.T, withArtRoot bool) *p2ToolHarness {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261201)
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 64})
	if err != nil {
		t.Fatalf("NewSystemBus: %v", err)
	}
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskModerate})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	scopedFS := sim.NewSimScopedRootFS(clk)
	artRoot, err := pathalg.ParseLocalDir("/mcp-artifacts")
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	var artOpt algebraic.Option[pathalg.LocalDir]
	if withArtRoot {
		artOpt = algebraic.Some(artRoot)
	}
	reg, err := NewRegistry(RegistryConfig{
		Gate:         g,
		ScopedFS:     scopedFS,
		ArtifactRoot: artOpt,
		Clock:        clk,
		SystemBus:    bus,
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	t.Cleanup(func() {
		reg.CloseEphemeralHandles(context.Background())
		bus.Close()
		_ = auditSink.Close()
	})
	return &p2ToolHarness{
		clk: clk, rng: rng, bus: bus, auditClust: auditClust, auditSink: auditSink,
		scopedFS: scopedFS, artRoot: artRoot, gate: g, reg: reg,
	}
}

func decodeToolResultMap(t *testing.T, res protocol.CallToolResult) map[string]any {
	t.Helper()
	if res.IsError || len(res.Content) == 0 {
		t.Fatalf("期望成功工具响应，实际=%+v", res)
	}
	var out map[string]any
	if err := jsonv2.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("Unmarshal tool result: %v", err)
	}
	return out
}

func TestExecFoldLocalArtifactDegradeAndRemoteSpill(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newP2ToolHarness(t, true)
	completed, err := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	if err != nil {
		t.Fatalf("NewOutcomeCompleted: %v", err)
	}
	payload := strings.Repeat("line-data-0123456789\n", 1200)
	stdout := toolutil.NewExecCaptureBuffer(toolutil.MaxLocalArtifactBytes)
	stderr := toolutil.NewExecCaptureBuffer(toolutil.MaxLocalArtifactBytes)
	_, _ = stdout.Write([]byte(payload))

	res, err := toolutil.FinalizeLocalOrTruncateResult(toolutil.LocalSpillFinalizeInput{
		NodeID: "node-a", Outcome: completed, Stdout: stdout, Stderr: stderr,
		MaxInline: toolutil.DefaultExecMaxInlineBytes, FoldEnabled: true,
		EffMode: toolutil.SpillModeLocalArtifact, ArtRoot: algebraic.Some(h.artRoot),
		ScopedFS: h.scopedFS, NextSeq: func() uint64 { return h.reg.artifactSeq.Add(1) },
	})
	if err != nil {
		t.Fatalf("FinalizeLocalOrTruncateResult(local_artifact): %v", err)
	}
	body := decodeToolResultMap(t, res)
	if body["folded"] != true || body["spill_mode"] != toolutil.SpillModeLocalArtifact {
		t.Fatalf("期望 folded=true 且 spill_mode=local_artifact，实际=%+v", body)
	}
	artPath, _ := body["artifact_path"].(string)
	if !strings.HasPrefix(artPath, "exec-") || !strings.HasSuffix(artPath, ".log") {
		t.Fatalf("artifact_path 格式异常: %q", artPath)
	}
	dest, err := pathalg.ParseLocalRootedDest(artPath)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	limits, err := ports.NewReadLimits(1 << 20)
	if err != nil {
		t.Fatalf("NewReadLimits: %v", err)
	}
	var persisted []byte
	if err := h.scopedFS.WithRoot(h.artRoot, func(root ports.RootHandle) error {
		var rErr error
		persisted, rErr = root.ReadAllBounded(dest, limits)
		return rErr
	}); err != nil {
		t.Fatalf("读取本地制品失败: %v", err)
	}
	if string(persisted) != payload {
		t.Fatalf("本地制品内容长度失配: got=%d want=%d", len(persisted), len(payload))
	}

	hNoArt := newP2ToolHarness(t, false)
	effMode, opt := toolutil.EffectiveLocalSpillMode(toolutil.SpillModeLocalArtifact, hNoArt.scopedFS, algebraic.None[pathalg.LocalDir]())
	if effMode != toolutil.SpillModeTruncateOnly || opt.IsSome() {
		t.Fatalf("artifactRoot 缺席必须降级为 truncate_only，实际=(%q, %v)", effMode, opt.IsSome())
	}

	resRem, err := toolutil.FinalizeRemoteSpillResult("node-a", ucsess.ExecSpillResult{
		Outcome: completed,
		Spill: ucsess.RemoteSpillResult{
			ArtifactID: "deadbeef01234567",
			SpillError: ports.ErrSymlinkRejected,
		},
	}, stdout, stderr, 2048)
	if err != nil {
		t.Fatalf("FinalizeRemoteSpillResult: %v", err)
	}
	remBody := decodeToolResultMap(t, resRem)
	if remBody["folded"] != true || remBody["artifact_id"] != "deadbeef01234567" || remBody["spill_error"] == nil {
		t.Fatalf("remote_cache 非致命 spill_error 响应失配: %+v", remBody)
	}
}

func TestFileSliceAndJSONLint(t *testing.T) {
	defer goleak.VerifyNone(t)
	s, e, hasRange, err := toolutil.ValidateFileReadLines(algebraic.Some(2), algebraic.Some(3))
	if err != nil || !hasRange || s != 2 || e != 3 {
		t.Fatalf("ValidateFileReadLines 失败: (%d,%d,%v,%v)", s, e, hasRange, err)
	}
	if _, _, _, err := toolutil.ValidateFileReadLines(algebraic.Some(4), algebraic.Some(2)); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("end_line < start_line 须返 ErrInvalidParams，实际=%v", err)
	}
	sl := toolutil.SliceUTF8Lines("alpha\nbeta\ngamma\ndelta\n", 2, 3, true, true)
	if sl.TotalLines != 4 || sl.ReturnedStartLine != 2 || sl.ReturnedEndLine != 3 || !sl.Truncated || sl.Content != "2: beta\n3: gamma" {
		t.Fatalf("SliceUTF8Lines 结果失配: %+v", sl)
	}
	if warn := toolutil.LintJSONBytes([]byte(`{"ok":true}`)); warn != "" {
		t.Fatalf("合法 JSON 不应返回 lint_warning: %q", warn)
	}
	if warn := toolutil.LintJSONBytes([]byte(`{"ok":true} trailing`)); warn == "" {
		t.Fatal("带尾部垃圾的 JSON 须返回非空 lint_warning")
	}
	if warn := toolutil.LintJSONBytes([]byte(`{"broken":`)); warn == "" {
		t.Fatal("非法 JSON 须返回非空 lint_warning")
	}
}

func runTunnelIdemWorker(ctx context.Context, reg *Registry, creates *atomic.Int32, slot *string) error {
	cached, hit, lease, err := reg.acquireTunnelIdemSlot(ctx, "req-concurrent-1", "digest-aaa")
	if err != nil {
		return err
	}
	if hit {
		*slot = cached.Content[0].Text
		return nil
	}
	defer lease.AbortIfPending()
	creates.Add(1)
	res, err := protocol.NewToolSuccessResult(map[string]any{"handle_token": "tok-1"})
	if err != nil {
		return err
	}
	reg.mu.Lock()
	lease.CommitLocked("tok-1", res)
	reg.mu.Unlock()
	*slot = res.Content[0].Text
	return nil
}

func TestTunnelIdempotencyConcurrencyDriftAndClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newP2ToolHarness(t, false)
	ctx := context.Background()

	var creates atomic.Int32
	results := make([]string, 8)
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for i := range 8 {
			idx := i
			if gErr := n.Go(func(gCtx context.Context) error {
				return runTunnelIdemWorker(gCtx, h.reg, &creates, &results[idx])
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	if err != nil || creates.Load() != 1 {
		t.Fatalf("concurrent acquireTunnelIdemSlot: creates=%d err=%v", creates.Load(), err)
	}
	for i, got := range results {
		if got != results[0] || !strings.Contains(got, "tok-1") {
			t.Fatalf("结果[%d] 未命中幂等缓存: got=%q want=%q", i, got, results[0])
		}
	}

	if _, _, _, err := h.reg.acquireTunnelIdemSlot(ctx, "req-concurrent-1", "digest-drifted"); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("specDigest 漂移期望 ErrInvalidParams，实际=%v", err)
	}

	h.reg.mu.Lock()
	h.reg.tunnelMeta["tok-1"] = &tunnelMetaRecord{kind: toolutil.TunnelKindForward, handleToken: "tok-1", requestID: "req-concurrent-1"}
	h.reg.markTunnelHandleClosedLocked("tok-1")
	h.reg.mu.Unlock()
	if _, _, _, err := h.reg.acquireTunnelIdemSlot(ctx, "req-concurrent-1", "digest-aaa"); !errors.Is(err, ErrHandleNotFound) {
		t.Fatalf("已关闭 request_id 期望终态错误，实际=%v", err)
	}
}

func mustTestTunnelHandle(t *testing.T, rng *sim.SeededRand, gen uint64) plan.ManagedHandle[plan.KindTunnel] {
	t.Helper()
	hid, err := plan.NewHandleIDFrom(rng.Fork())
	if err != nil {
		t.Fatalf("NewHandleID: %v", err)
	}
	rawDig := security.DigestBytes([]byte("plan-p2-t3"))
	pDig, err := plan.ParsePlanDigest(rawDig.String())
	if err != nil {
		t.Fatalf("ParsePlanDigest: %v", err)
	}
	bind, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapTunnel](), Tool: protocol.ToolNameTunnel, Action: "start_forward", NodeID: "n1",
		PlanDigest: algebraic.Some(rawDig),
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	h, err := plan.NewManagedHandle[plan.KindTunnel](hid, gen, pDig, bind)
	if err != nil {
		t.Fatalf("NewManagedHandle: %v", err)
	}
	return h
}

func waitTunnelTTLExpiredDiagnostic(t *testing.T, sub *events.SystemSubscription) {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for {
		ev, ok, err := sub.Next(waitCtx)
		if !ok || err != nil {
			t.Fatalf("等待 SystemBus tunnel_ttl_expired 事件失败: ok=%v err=%v", ok, err)
		}
		if dEv, okD := ev.(*events.DiagnosticEvent); okD && dEv.Code() == "tunnel_ttl_expired" {
			return
		}
	}
}

func assertTunnelTTLExpireAudited(t *testing.T, entries []ports.AuditEntry) {
	t.Helper()
	for _, entry := range entries {
		b := entry.Binding()
		if b.IsValid() && b.Tool() == protocol.ToolNameTunnel && b.Action() == "ttl_expire" {
			return
		}
	}
	t.Fatal("TTL 到期必须向 AuditSink 写入 CapTunnel ttl_expire 审计记录")
}

func mustTestManagedPolicyBinding(t *testing.T, nodeID string) plan.TargetPolicyBinding {
	t.Helper()
	ep, err := netaddr.ParseEndpoint("10.0.0.1:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop, err := plan.NewHopSpecFromAuth(0, nodeID, user, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	tb, err := plan.DeriveTargetPolicyBindingFromHop(nodeID, hop)
	if err != nil {
		t.Fatalf("DeriveTargetPolicyBindingFromHop: %v", err)
	}
	return tb
}

func TestTunnelTTLExpiryAndDeterministicCleanup(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newP2ToolHarness(t, false)
	sub, err := h.bus.Subscribe()
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	fwdH := mustTestTunnelHandle(t, h.rng, 1)
	spec, err := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:8080", "10.0.0.1:80")
	if err != nil {
		t.Fatalf("NewForwardSpec: %v", err)
	}
	tok := fwdH.String()
	now := h.clk.Now().UTC()
	n1Binding := mustTestManagedPolicyBinding(t, "n1")

	_, _, leaseTTL, err := h.reg.acquireTunnelIdemSlot(context.Background(), "req-ttl-1", "dig-ttl")
	if err != nil {
		t.Fatalf("acquireTunnelIdemSlot: %v", err)
	}
	h.reg.mu.Lock()
	h.reg.tunnelHandles[tok] = fwdH
	meta := &tunnelMetaRecord{
		kind: toolutil.TunnelKindForward, handleToken: tok, target: "n1", targetBinding: n1Binding,
		spec: &spec, boundAddr: "127.0.0.1:8080", createdAt: now, expiresAt: now.Add(30 * time.Second),
		requestID: "req-ttl-1",
	}
	h.reg.tunnelMeta[tok] = meta
	leaseTTL.CommitLocked(tok, protocol.CallToolResult{})
	if err := h.reg.scheduleTunnelTTLLocked(context.Background(), meta, 30); err != nil {
		h.reg.mu.Unlock()
		t.Fatalf("scheduleTunnelTTLLocked: %v", err)
	}
	h.reg.mu.Unlock()

	listRes, err := h.reg.tunnelList(context.Background())
	if err != nil {
		t.Fatalf("tunnelList: %v", err)
	}
	tunnels, _ := decodeToolResultMap(t, listRes)["tunnels"].([]any)
	if len(tunnels) != 1 {
		t.Fatalf("到期前期望 1 条活跃隧道，实际=%d", len(tunnels))
	}

	h.clk.Advance(31 * time.Second)
	waitTunnelTTLExpiredDiagnostic(t, sub)
	if _, _, _, err := h.reg.acquireTunnelIdemSlot(context.Background(), "req-ttl-1", "dig-ttl"); !errors.Is(err, ErrHandleNotFound) {
		t.Fatalf("TTL 到期后 request_id 须转为终态关闭，实际=%v", err)
	}
	assertTunnelTTLExpireAudited(t, h.auditClust.Entries())

	fwdH2 := mustTestTunnelHandle(t, h.rng, 2)
	h.reg.mu.Lock()
	h.reg.tunnelHandles[fwdH2.String()] = fwdH2
	meta2 := &tunnelMetaRecord{kind: toolutil.TunnelKindForward, handleToken: fwdH2.String(), target: "n1", targetBinding: n1Binding}
	h.reg.tunnelMeta[fwdH2.String()] = meta2
	if err := h.reg.scheduleTunnelTTLLocked(context.Background(), meta2, 3600); err != nil {
		h.reg.mu.Unlock()
		t.Fatalf("scheduleTunnelTTLLocked 2: %v", err)
	}
	h.reg.mu.Unlock()
	h.reg.ClearTrackedHandles()

	var zeroPlan plan.PlanDigest
	var emptyPol option.EffectivePolicy
	d1 := toolutil.ComputeMuxSpecDigest("n1", zeroPlan, "/s", "yes", "60s", emptyPol, 10)
	d2 := toolutil.ComputeMuxSpecDigest("n1", zeroPlan, "/s", "yes", "60s", emptyPol, 20)
	if d1 == d2 {
		t.Fatal("ComputeMuxSpecDigest 必须绑定 ttl_seconds 维度")
	}
}

func TestTunnelTTL_CloseRaceAndStrictSafeBusEvent(t *testing.T) {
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
		ApprovalThreshold: security.RiskSafe,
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
	if err := reg.scheduleTunnelTTLLocked(ctx, meta, 10); err != nil {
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

type postWriteFailAuditSink struct {
	*sim.SimAuditSink
	onFinalized func() error
}

func (s *postWriteFailAuditSink) Record(ctx context.Context, entry ports.AuditEntry) error {
	if entry.Phase() == ports.AuditPhaseFinalized && s.onFinalized != nil {
		return s.onFinalized()
	}
	return s.SimAuditSink.Record(ctx, entry)
}

func TestTunnelTTL_ExpiryPostWriteHaltDoesNotDeadlock(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("SelfHaltInsideTTLExpiry", func(t *testing.T) {
		assertTTLExpiryHaltNoDeadlock(t, false)
	})
	t.Run("ConcurrentHaltABBAWithTTLExpiry", func(t *testing.T) {
		assertTTLExpiryHaltNoDeadlock(t, true)
	})
}

func assertTTLExpiryHaltNoDeadlock(t *testing.T, externalHaltFirst bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261217)
	auditClust := sim.NewSimAuditCluster()
	baseSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	finEntered := make(chan struct{})
	releaseFin := make(chan struct{})
	var finOnce sync.Once
	faultSink := &postWriteFailAuditSink{
		SimAuditSink: baseSink,
		onFinalized: func() error {
			finOnce.Do(func() { close(finEntered) })
			if externalHaltFirst {
				<-releaseFin
			}
			return ports.ErrAuditPostWrite
		},
	}

	var regPtr atomic.Pointer[Registry]
	onHaltDone := make(chan struct{})
	var haltOnce sync.Once
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskModerate})
	g, err := gate.NewGate(gate.GateConfig{
		Profile:   gate.PolicyProfileStrictAgent,
		Policy:    pol,
		AuditSink: faultSink,
		Clock:     clk,
		Entropy:   rng.Fork(),
		OnHalt: func(gate.HaltInfo) {
			if reg := regPtr.Load(); reg != nil {
				reg.ClearTrackedHandles()
			}
			haltOnce.Do(func() { close(onHaltDone) })
		},
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	reg, err := NewRegistry(RegistryConfig{Gate: g, Clock: clk})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	regPtr.Store(reg)
	defer func() {
		reg.CloseEphemeralHandles(ctx)
		_ = baseSink.Close()
	}()

	h := mustTestTunnelHandle(t, rng, 1)
	tok := h.String()
	reg.mu.Lock()
	reg.tunnelHandles[tok] = h
	meta := &tunnelMetaRecord{
		kind:          toolutil.TunnelKindForward,
		handleToken:   tok,
		target:        "n1",
		targetBinding: mustTestManagedPolicyBinding(t, "n1"),
		traceID:       toolutil.DeriveTunnelTTLTraceID(ctx, tok),
	}
	reg.tunnelMeta[tok] = meta
	if err := reg.scheduleTunnelTTLLocked(ctx, meta, 5); err != nil {
		reg.mu.Unlock()
		t.Fatalf("scheduleTunnelTTLLocked: %v", err)
	}
	reg.mu.Unlock()

	clk.Advance(6 * time.Second)
	select {
	case <-finEntered:
	case <-ctx.Done():
		t.Fatal("TTL expiry did not reach finalizeAudit Record in time")
	}

	if externalHaltFirst {
		extDone := make(chan struct{})
		n, nErr := conc.NewNursery(ctx)
		if nErr != nil {
			close(releaseFin)
			t.Fatalf("NewNursery: %v", nErr)
		}
		if gErr := n.Go(func(context.Context) error {
			g.Halt("external_halt", ports.ErrAuditPostWrite)
			close(extDone)
			return nil
		}); gErr != nil {
			close(releaseFin)
			t.Fatalf("Nursery.Go: %v", gErr)
		}
		select {
		case <-extDone:
		case <-ctx.Done():
			close(releaseFin)
			_ = n.Wait()
			t.Fatal("external Gate.Halt deadlocked waiting on ttlNursery while expiry was in finalizeAudit")
		}
		close(releaseFin)
		if wErr := n.Wait(); wErr != nil {
			t.Fatalf("Nursery.Wait: %v", wErr)
		}
	}

	select {
	case <-onHaltDone:
	case <-ctx.Done():
		t.Fatal("OnHalt -> ClearTrackedHandles deadlocked inside ttlNursery expiry callback")
	}
	reg.CloseEphemeralHandles(ctx)
}

func TestFoldBudgetTrueTailAndNonSpilledRemoteCacheOmitArtifactID(t *testing.T) {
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

func TestMCPTransfer_UploadDownloadRejectsExpectedAnchorE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newCallToolRig(t)
	root, err := pathalg.ParseLocalDir("/sandbox/transfers")
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	var zeroTrans uctrans.Service
	rig.reg.transfer = &zeroTrans
	rig.reg.transferRoot = algebraic.Some(root)
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{
			"upload_with_anchor",
			`{"action":"upload","target":"n1","local_path":"a.bin","remote_path":"/srv/a.bin","expected_anchor":{"file_type":"regular"}}`,
		},
		{
			"download_with_anchor",
			`{"action":"download","target":"n1","remote_path":"/srv/a.bin","local_dest":"a.bin","expected_anchor":{"file_type":"regular"}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, code, callErr := rig.reg.CallTool(ctx, protocol.ToolNameTransfer, jsontext.Value(tc.payload), nil)
			if callErr != nil {
				if !errors.Is(callErr, protocol.ErrInvalidParams) {
					t.Fatalf("%s 期望 ErrInvalidParams，实际 err=%v code=%d", tc.name, callErr, code)
				}
				return
			}
			if !res.IsError || !strings.Contains(string(res.StructuredContent), `"invalid_params"`) {
				t.Fatalf("%s 期望 invalid_params 工具错误响应，实际 code=%d isErr=%v body=%s", tc.name, code, res.IsError, res.StructuredContent)
			}
		})
	}
}
