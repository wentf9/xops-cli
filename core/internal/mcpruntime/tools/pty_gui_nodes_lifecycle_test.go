package tools

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustTestPTYHandleForTools(t *testing.T, rng *sim.SeededRand, gen uint64) plan.ManagedHandle[plan.KindPTY] {
	t.Helper()
	hid, err := plan.NewHandleIDFrom(rng.Fork())
	if err != nil {
		t.Fatalf("NewHandleIDFrom: %v", err)
	}
	rawDig := security.DigestBytes([]byte("plan-pty-tools"))
	pDig, err := plan.ParsePlanDigest(rawDig.String())
	if err != nil {
		t.Fatalf("ParsePlanDigest: %v", err)
	}
	bind, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapExecute](),
		Tool:       protocol.ToolNameTerminalSession,
		Action:     "pty_open",
		NodeID:     "n1",
		PlanDigest: algebraic.Some(rawDig),
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	h, err := plan.NewManagedHandle[plan.KindPTY](hid, gen, pDig, bind)
	if err != nil {
		t.Fatalf("NewManagedHandle: %v", err)
	}
	return h
}

func TestPTYWritePreValidationAndMetaLifecycle(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newP2ToolHarness(t, false)
	ctx := context.Background()
	ptyH := mustTestPTYHandleForTools(t, h.rng, 1)

	for _, badWait := range []int{-5, 0, 30001} {
		if _, err := h.reg.ptyWrite(ctx, ptyH, terminalSessionArgs{
			Data:   algebraic.Some("echo hi\n"),
			WaitMS: algebraic.Some(badWait),
		}); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("非法 wait_ms=%d 期望写前返 ErrInvalidParams，实际=%v", badWait, err)
		}
	}
	if _, err := h.reg.ptyWrite(ctx, ptyH, terminalSessionArgs{
		Data:     algebraic.Some("echo hi\n"),
		WaitMS:   algebraic.Some(100),
		MaxBytes: -1,
	}); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("负数 max_bytes 期望写前返 ErrInvalidParams，实际=%v", err)
	}

	h.reg.maxHandles = 1
	p1 := mustTestPTYHandleForTools(t, h.rng, 1)
	p2 := mustTestPTYHandleForTools(t, h.rng, 2)
	h.reg.mu.Lock()
	tok1, _, _ := toolutil.StoreHandleMapWithEvict(h.reg.ptyHandles, h.reg.maxHandles, p1)
	h.reg.ptyMeta[tok1] = toolutil.PTYMeta{HandleToken: tok1, Target: "n1", NodeID: "n1", Term: "xterm", Cols: 80, Rows: 24}
	tok2, evKey, evicted := toolutil.StoreHandleMapWithEvict(h.reg.ptyHandles, h.reg.maxHandles, p2)
	if evicted {
		delete(h.reg.ptyMeta, evKey)
	}
	h.reg.ptyMeta[tok2] = toolutil.PTYMeta{HandleToken: tok2, Target: "n2", NodeID: "n2", Term: "xterm", Cols: 100, Rows: 30}
	metaCount := len(h.reg.ptyMeta)
	_, hasOld := h.reg.ptyMeta[tok1]
	h.reg.mu.Unlock()
	if !evicted || metaCount != 1 || hasOld {
		t.Fatalf("ptyMeta 淘汰未同步: evicted=%v count=%d hasOld=%v", evicted, metaCount, hasOld)
	}

	h.reg.ClearTrackedHandles()
	h.reg.mu.Lock()
	afterClear := len(h.reg.ptyMeta)
	h.reg.ptyHandles[tok2] = p2
	h.reg.ptyMeta[tok2] = toolutil.PTYMeta{HandleToken: tok2, Target: "n2"}
	h.reg.mu.Unlock()
	if afterClear != 0 {
		t.Fatalf("ClearTrackedHandles 后 ptyMeta 须为空，实际=%d", afterClear)
	}
	h.reg.CloseEphemeralHandles(ctx)
	h.reg.mu.Lock()
	afterClose := len(h.reg.ptyMeta)
	h.reg.mu.Unlock()
	if afterClose != 0 {
		t.Fatalf("CloseEphemeralHandles 后 ptyMeta 须为空，实际=%d", afterClose)
	}
}

func waitGUITTLExpiredDiagnostic(t *testing.T, sub *events.SystemSubscription) {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for {
		ev, ok, err := sub.Next(waitCtx)
		if !ok || err != nil {
			t.Fatalf("等待 SystemBus gui_ttl_expired 事件失败: ok=%v err=%v", ok, err)
		}
		if dEv, okD := ev.(*events.DiagnosticEvent); okD && dEv.Code() == "gui_ttl_expired" {
			return
		}
	}
}

func assertGUITTLExpireAudited(t *testing.T, entries []ports.AuditEntry) {
	t.Helper()
	for _, entry := range entries {
		b := entry.Binding()
		if b.IsValid() && b.Tool() == protocol.ToolNameGUI && b.Action() == "ttl_expire" {
			return
		}
	}
	t.Fatal("GUI TTL 到期必须向 AuditSink 写入 tool=gui, action=ttl_expire 审计记录")
}

func TestGUISession_TTLIdempotencyAndClosedRace(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newP2ToolHarness(t, false)
	sub, err := h.bus.Subscribe()
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	assertGUIStartControlValidation(t, h.reg)

	tok, expiresStr := registerTestGUISessionWithTTL(t, ctx, h, "req-gui-ttl-1", "gui-spec-digest-1", 30)
	assertGUIIdemAndListBeforeExpiry(t, ctx, h, tok, "req-gui-ttl-1", "gui-spec-digest-1", expiresStr)

	h.clk.Advance(31 * time.Second)
	waitGUITTLExpiredDiagnostic(t, sub)
	assertGUITTLExpireAudited(t, h.auditClust.Entries())
	if _, _, _, err := h.reg.guiIdem.Acquire(ctx, &h.reg.mu, "req-gui-ttl-1", "gui-spec-digest-1", ErrHandleNotFound); !errors.Is(err, ErrHandleNotFound) {
		t.Fatalf("TTL 到期后 request_id 须返 ErrHandleNotFound，实际=%v", err)
	}
	afterList, _ := h.reg.guiListSessions(ctx)
	if len(decodeToolResultMap(t, afterList)["sessions"].([]any)) != 0 {
		t.Fatal("TTL 到期后 list_sessions 须为空")
	}

	assertClosedRegistryRejectsGUITTL(t, ctx, h)
}

func assertGUIStartControlValidation(t *testing.T, reg *Registry) {
	t.Helper()
	if _, _, err := reg.validateStartControls(" bad ", algebraic.None[uint64]()); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("带空白 request_id 期望 ErrInvalidParams，实际=%v", err)
	}
	if _, _, err := reg.validateStartControls("", algebraic.Some(uint64(0))); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("ttl_seconds=0 期望 ErrInvalidParams，实际=%v", err)
	}
	if _, _, err := reg.validateStartControls("", algebraic.Some(uint64(86401))); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("ttl_seconds=86401 期望 ErrInvalidParams，实际=%v", err)
	}
}

func registerTestGUISessionWithTTL(t *testing.T, ctx context.Context, h *p2ToolHarness, reqID, digest string, ttlSec uint64) (string, string) {
	t.Helper()
	guiH := mustTestTunnelHandle(t, h.rng, 1)
	tok := guiH.String()
	createdAt, _, expiresStr := toolutil.ComputeTunnelTimestamps(h.clk, ttlSec)
	cachedRes, err := protocol.NewToolSuccessResult(map[string]any{
		"handle_token": tok, "request_id": reqID, "expires_at": expiresStr,
	})
	if err != nil {
		t.Fatalf("NewToolSuccessResult: %v", err)
	}
	_, hit, lease, err := h.reg.guiIdem.Acquire(ctx, &h.reg.mu, reqID, digest, ErrHandleNotFound)
	if err != nil || hit || lease == nil {
		t.Fatalf("guiIdem.Acquire 失败: hit=%v err=%v", hit, err)
	}
	meta := &guiMetaRecord{
		item: wirecodec.GUISessionItem{
			HandleToken: tok, Target: "n1", SessionKind: "vnc", DisplayNum: 1,
			BoundAddr: "127.0.0.1:5901", RemoteTarget: "127.0.0.1:5901",
			CreatedAt: toolutil.FormatOptionalUTC(createdAt), ExpiresAt: expiresStr, RequestID: reqID,
		},
		targetBinding: mustTestManagedPolicyBinding(t, "n1"),
		traceID:       toolutil.DeriveTunnelTTLTraceID(ctx, tok),
	}
	if err := h.reg.registerGUISessionAndTTL(ctx, guiH, meta, ttlSec, cachedRes, lease); err != nil {
		t.Fatalf("registerGUISessionAndTTL: %v", err)
	}
	return tok, expiresStr
}

func assertGUIIdemAndListBeforeExpiry(t *testing.T, ctx context.Context, h *p2ToolHarness, tok, reqID, digest, expiresStr string) {
	t.Helper()
	gotCached, hit2, lease2, err := h.reg.guiIdem.Acquire(ctx, &h.reg.mu, reqID, digest, ErrHandleNotFound)
	if err != nil || !hit2 || lease2 != nil || decodeToolResultMap(t, gotCached)["handle_token"] != tok {
		t.Fatalf("同规格 request_id 期望命中缓存: hit=%v err=%v", hit2, err)
	}
	if _, _, _, err := h.reg.guiIdem.Acquire(ctx, &h.reg.mu, reqID, "gui-spec-drift", ErrHandleNotFound); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("漂移规格期望 ErrInvalidParams，实际=%v", err)
	}
	listRes, err := h.reg.guiListSessions(ctx)
	if err != nil {
		t.Fatalf("guiListSessions: %v", err)
	}
	sessions := decodeToolResultMap(t, listRes)["sessions"].([]any)
	if len(sessions) != 1 {
		t.Fatalf("到期前期望 1 条 GUI 会话，实际=%d", len(sessions))
	}
	s0 := sessions[0].(map[string]any)
	if s0["request_id"] != reqID || s0["expires_at"] != expiresStr || s0["created_at"] == "" {
		t.Fatalf("list_sessions 缺少 TTL/幂等元数据: %+v", s0)
	}
}

func assertClosedRegistryRejectsGUITTL(t *testing.T, ctx context.Context, h *p2ToolHarness) {
	t.Helper()
	h.reg.CloseEphemeralHandles(ctx)
	guiH2 := mustTestTunnelHandle(t, h.rng, 2)
	meta2 := &guiMetaRecord{
		item:          wirecodec.GUISessionItem{HandleToken: guiH2.String(), Target: "n1", SessionKind: "x11"},
		targetBinding: mustTestManagedPolicyBinding(t, "n1"),
	}
	if err := h.reg.registerGUISessionAndTTL(ctx, guiH2, meta2, 60, protocol.CallToolResult{}, nil); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("关闭后 registerGUISessionAndTTL 期望 ErrClosed，实际=%v", err)
	}
	h.reg.mu.Lock()
	hasNursery := h.reg.ttlNursery != nil
	h.reg.mu.Unlock()
	if hasNursery {
		t.Fatal("关闭后绝不可重建 ttlNursery")
	}
}

func TestCallTool_NodesListFilterAndResolved(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(202612055)
	sink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	defer func() { _ = sink.Close() }()
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	g, _ := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})

	hID, _ := inventory.ParseHostID("h-edge")
	ep, _ := netaddr.ParseEndpoint("192.0.2.10:2222")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	iID, _ := inventory.ParseIdentityID("id-ops")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: u, Auth: auth})
	nID, _ := inventory.ParseNodeID("edge-01")
	tEdge, _ := inventory.ParseTag("edge")
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(iID),
		Tags: []inventory.Tag{tEdge}, Origin: inventory.NewOriginManaged(), Description: "Tokyo Edge Relay",
	})
	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{node},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	store, _ := sim.NewSimInventoryStore(graph)
	inv, _ := ucinv.NewService(ucinv.ServiceConfig{Store: store, Gate: g, Clock: clk, Entropy: rng.Fork()})
	reg, err := NewRegistry(RegistryConfig{Gate: g, Inventory: inv, Clock: clk})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	defer reg.CloseEphemeralHandles(ctx)

	res, code, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"list_nodes","tag":"edge","query":"tokyo","include_resolved":true}`), nil)
	if err != nil || code != 0 || res.IsError {
		t.Fatalf("CallTool nodes(list_nodes) 失败: code=%d isErr=%v err=%v", code, res.IsError, err)
	}
	nodes := decodeToolResultMap(t, res)["nodes"].([]any)
	if len(nodes) != 1 {
		t.Fatalf("期望命中 1 个节点，实际=%d", len(nodes))
	}
	n0 := nodes[0].(map[string]any)
	if n0["id"] != "edge-01" || n0["endpoint"] != "192.0.2.10:2222" || n0["user"] != "ops" {
		t.Fatalf("CallTool include_resolved 摘要失配: %+v", n0)
	}
}

func TestPureClientCancelPreservedOnSiblingGateHaltInToolInternalChecks(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newP2ToolHarness(t, false)
	h.gate.Halt("sibling_audit_post_write", ports.ErrAuditPostWrite)

	cancelCtx, cancelFn := context.WithCancelCause(context.Background())
	defer cancelFn(nil)
	cancelFn(session.ErrClientCancelled)

	assertPureCancelNotHalted := func(label string, err error) {
		t.Helper()
		if !errors.Is(err, session.ErrClientCancelled) || errors.Is(err, gate.ErrGateHalted) {
			t.Fatalf("%s expected ErrClientCancelled (NOT ErrGateHalted), got=%v", label, err)
		}
	}

	_, err := h.reg.ptyList(cancelCtx)
	assertPureCancelNotHalted("ptyList", err)
	_, err = h.reg.tunnelList(cancelCtx)
	assertPureCancelNotHalted("tunnelList", err)
	_, err = h.reg.guiListSessions(cancelCtx)
	assertPureCancelNotHalted("guiListSessions", err)

	ptyH := mustTestPTYHandleForTools(t, h.rng, 1)
	_, err = h.reg.registerPTYHandle(cancelCtx, ptyH, toolutil.PTYMeta{Target: "n1"})
	assertPureCancelNotHalted("registerPTYHandle", err)

	fwdH := mustTestTunnelHandle(t, h.rng, 1)
	fwdMeta := &tunnelMetaRecord{kind: toolutil.TunnelKindForward, target: "n1", targetBinding: mustTestManagedPolicyBinding(t, "n1")}
	err = h.reg.registerForwardAndTTL(cancelCtx, fwdH, fwdMeta, 30, protocol.CallToolResult{}, nil)
	assertPureCancelNotHalted("registerForwardAndTTL", err)

	guiH := mustTestTunnelHandle(t, h.rng, 2)
	guiMeta := &guiMetaRecord{item: wirecodec.GUISessionItem{Target: "n1", SessionKind: "vnc"}, targetBinding: mustTestManagedPolicyBinding(t, "n1")}
	err = h.reg.registerGUISessionAndTTL(cancelCtx, guiH, guiMeta, 30, protocol.CallToolResult{}, nil)
	assertPureCancelNotHalted("registerGUISessionAndTTL", err)

	_, code, err := h.reg.CallTool(cancelCtx, protocol.ToolNameNodes, jsontext.Value(`{"action":"get_node","id":"n1"}`), nil)
	if code == protocol.CodeGateHalted || !errors.Is(err, session.ErrClientCancelled) || errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("CallTool get_node pure client cancel expected ErrClientCancelled (code!=CodeGateHalted), got code=%d err=%v", code, err)
	}

	// Verify fail-closed: zero handles were registered while Gate is halted.
	h.reg.mu.Lock()
	totalHandles := len(h.reg.ptyHandles) + len(h.reg.tunnelHandles) + len(h.reg.guiHandles)
	h.reg.mu.Unlock()
	if totalHandles != 0 {
		t.Fatalf("halted registry must remain fail-closed with 0 registered handles, got=%d", totalHandles)
	}

	// Contrast: uncancelled context still returns gate.ErrGateHalted.
	if _, err := h.reg.ptyList(context.Background()); !errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("uncancelled ptyList on halted Gate expected ErrGateHalted, got=%v", err)
	}
}
