package mcpruntime

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestCheckLoopbackHostName_PreservesPolicyMessage(t *testing.T) {
	err := checkLoopbackHostName("8.8.8.8")
	if !errors.Is(err, ErrNonLoopbackAddress) {
		t.Fatalf("非回环主机期望 ErrNonLoopbackAddress，实际=%v", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != domi18n.KeyMCPNonLoopbackHost {
		t.Fatalf("ErrorID 期望 %q，实际 ok=%v id=%q", domi18n.KeyMCPNonLoopbackHost, ok, id)
	}
	if !strings.Contains(err.Error(), "127.0.0.1 / ::1 / localhost") || !strings.Contains(err.Error(), "8.8.8.8") {
		t.Fatalf("错误文本必须保留回环策略说明与主机地址，实际=%q", err.Error())
	}
}

func TestValidateHTTPBindPolicy_FailClosedNonLoopbackRequiresTokenVerifier(t *testing.T) {
	if err := validateHTTPBindPolicy("127.0.0.1:8080", false, false); err != nil {
		t.Fatalf("回环地址默认应放行，实际=%v", err)
	}
	if err := validateHTTPBindPolicy("localhost:8080", false, false); err != nil {
		t.Fatalf("localhost 默认应放行，实际=%v", err)
	}
	if err := validateHTTPBindPolicy("[::1]:8080", false, false); err != nil {
		t.Fatalf("IPv6 回环默认应放行，实际=%v", err)
	}
	for _, addr := range []string{"0.0.0.0:8080", "[::]:8080", ":8080", "10.0.0.5:8080"} {
		if err := validateHTTPBindPolicy(addr, false, false); !errors.Is(err, ErrNonLoopbackAddress) {
			t.Fatalf("未放行非回环 %q 期望 ErrNonLoopbackAddress，实际=%v", addr, err)
		}
		if err := validateHTTPBindPolicy(addr, false, true); !errors.Is(err, ErrNonLoopbackAddress) {
			t.Fatalf("未设 AllowNonLoopbackHTTP 时 %q 即使有 TokenVerifier 仍应返回 ErrNonLoopbackAddress，实际=%v", addr, err)
		}
		if err := validateHTTPBindPolicy(addr, true, false); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("非回环 %q 且缺 TokenVerifier 必须 fail-closed 返回 ErrInvalidConfig，实际=%v", addr, err)
		}
		if err := validateHTTPBindPolicy(addr, true, true); err != nil {
			t.Fatalf("非回环 %q 且已配 TokenVerifier 应放行，实际=%v", addr, err)
		}
	}
	if err := validateHTTPBindPolicy("127.0.0.1:8080", true, false); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("AllowNonLoopbackHTTP=true 且缺 TokenVerifier 即使监听回环也须 fail-closed，实际=%v", err)
	}
}

func TestHTTPConnTracker_ConcurrentEnterHandlerAndDrain(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	for range 25 {
		runHTTPConnTrackerDrainRound(t, ctx)
	}
}

func runHTTPConnTrackerDrainRound(t *testing.T, ctx context.Context) {
	t.Helper()
	tracker := newHTTPConnTracker()
	var (
		drained    atomic.Bool
		lateInvoke atomic.Bool
		baseCalls  atomic.Int64
	)
	wrapped := wrapDrainingHTTPHandler(tracker, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if drained.Load() {
			lateInvoke.Store(true)
		}
		baseCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	start := make(chan struct{})
	if err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := spawnTrackerHandlerStorm(n, start, wrapped); err != nil {
			return err
		}
		if err := spawnConcurrentDrainers(n, start, tracker); err != nil {
			return err
		}
		close(start)
		return nil
	}); err != nil {
		t.Fatalf("并发 EnterHandler/Drain 压测失败: %v", err)
	}

	drained.Store(true)
	assertPostDrainRejected(t, tracker, wrapped, &baseCalls, &lateInvoke)
}

func spawnTrackerHandlerStorm(n *conc.Nursery, start <-chan struct{}, h http.Handler) error {
	for range 12 {
		if err := n.Go(func(context.Context) error {
			<-start
			for range 40 {
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", nil)
				h.ServeHTTP(rec, req)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func spawnConcurrentDrainers(n *conc.Nursery, start <-chan struct{}, tracker *httpConnTracker) error {
	for range 3 {
		if err := n.Go(func(context.Context) error {
			<-start
			tracker.Drain()
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func assertPostDrainRejected(
	t *testing.T,
	tracker *httpConnTracker,
	wrapped http.Handler,
	baseCalls *atomic.Int64,
	lateInvoke *atomic.Bool,
) {
	t.Helper()
	before := baseCalls.Load()
	if tracker.EnterHandler() {
		t.Fatal("Drain 返回后 EnterHandler 必须返回 false")
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", nil)
	wrapped.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "server_closed") {
		t.Fatalf("draining 后请求期望 503 server_closed，实际 code=%d body=%q", rec.Code, rec.Body.String())
	}
	if baseCalls.Load() != before || lateInvoke.Load() {
		t.Fatalf("draining 完成后严禁再进入 baseHandler: before=%d after=%d late=%v", before, baseCalls.Load(), lateInvoke.Load())
	}
	tracker.Drain()
}

func TestRejectUnsupportedApprovalHeader_ADR023(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name   string
		method string
		header string
		val    string
	}{
		{"put_json_approval", http.MethodPut, "X-Xops-Approval", `{"verdict":"allow"}`},
		{"post_token_approval", http.MethodPost, "X-Xops-Approval", "allow-token"},
		{"get_lowercase_header", http.MethodGet, "x-xops-approval", "secret-should-not-echo\x1b[31m"},
	} {
		assertUnsupportedApprovalHeaderRejected(t, tc.name, tc.method, tc.header, tc.val)
	}

	for _, val := range []string{"", "   \t  "} {
		req := httptest.NewRequest(http.MethodPut, "http://127.0.0.1/transfers/op-1/stream", nil)
		if val != "" {
			req.Header.Set("X-Xops-Approval", val)
		}
		rec := httptest.NewRecorder()
		if rejectUnsupportedApprovalHeader(rec, req) || rec.Body.Len() != 0 {
			t.Fatalf("空或纯空白 X-Xops-Approval(%q) 不得拦截: body=%s", val, rec.Body.String())
		}
	}

	var zeroBinding tools.TransferBinding
	base := mcpTransferCallBase(zeroBinding)
	if base.Approver == nil || base.Approver.CanApprove() || base.Privilege.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("mcpTransferCallBase 必须恒配 DeniedApprovalPort 且 PromptMode=Deny: %+v", base)
	}
}

func assertUnsupportedApprovalHeaderRejected(t *testing.T, name, method, header, val string) {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1/transfers/op-1/stream", nil)
	req.Header.Set(header, val)
	rec := httptest.NewRecorder()
	if !rejectUnsupportedApprovalHeader(rec, req) || rec.Code != http.StatusBadRequest {
		t.Fatalf("%s 期望拦截返回 400 Bad Request，实际=%d body=%s", name, rec.Code, rec.Body.String())
	}
	var payload protocol.ToolErrorPayload
	if err := jsonv2.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("%s 解析响应 JSON 失败: %v body=%s", name, err, rec.Body.String())
	}
	if payload.Code != "invalid_header" || payload.Retryable || !strings.Contains(payload.Message, "X-Xops-Approval") {
		t.Fatalf("%s 错误载荷失配: %+v", name, payload)
	}
	if strings.Contains(rec.Body.String(), "secret-should-not-echo") || strings.Contains(rec.Body.String(), "verdict") {
		t.Fatalf("%s 不得回显原始请求头内容: %s", name, rec.Body.String())
	}
}

func TestWriteClassifiedHTTPError_ADR023ApprovalMappings(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"channel_unavailable", ports.ErrApprovalChannelUnavailable, http.StatusPreconditionRequired, "elicitation_unsupported"},
		{"approval_required", gate.ErrApprovalRequired, http.StatusPreconditionRequired, "elicitation_unsupported"},
		{"approval_canceled", gate.ErrApprovalCanceled, http.StatusForbidden, "approval_canceled"},
		{"approval_expired", gate.ErrApprovalExpired, http.StatusForbidden, "approval_expired"},
		{"approval_rejected", gate.ErrApprovalRejected, http.StatusForbidden, "approval_rejected"},
		{"scope_escalated", gate.ErrScopeEscalated, http.StatusForbidden, "scope_escalated"},
		{"escalation_scope_changed", ucsess.ErrEscalationScopeChanged, http.StatusForbidden, "scope_escalated"},
		{"approval_queue_full", gate.ErrPendingLimitExceeded, http.StatusForbidden, "approval_queue_full"},
	} {
		rec := httptest.NewRecorder()
		writeClassifiedHTTPError(rec, tc.err)
		if rec.Code != tc.wantStatus {
			t.Fatalf("%s 状态码失配: got=%d want=%d body=%s", tc.name, rec.Code, tc.wantStatus, rec.Body.String())
		}
		var payload protocol.ToolErrorPayload
		if err := jsonv2.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("%s 解析 JSON 失败: %v", tc.name, err)
		}
		if payload.Code != tc.wantCode {
			t.Fatalf("%s 子码失配: got=%q want=%q", tc.name, payload.Code, tc.wantCode)
		}
		if strings.Contains(rec.Body.String(), "approval_challenge") {
			t.Fatalf("%s 载荷不得包含已删除的 approval_challenge: %s", tc.name, rec.Body.String())
		}
	}
}

func TestServerOnGateHalted_DefensiveNilRegistry(t *testing.T) {
	defer goleak.VerifyNone(t)
	s := &Server{valid: true}
	s.OnGateHalted(gate.ErrGateHalted)
}

func newMinimalGateServer(t *testing.T) (*Server, *gate.Gate, *sim.SimClock, *session.Session, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260415)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskModerate})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink,
		Reconciler: cluster, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	srv, err := NewServer(ServerConfig{
		Gate: g, AllowOptionalReconciler: true, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	sess, err := session.NewSession("sid-halt-race", clk.Now().UTC(), 1, 4)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	caps, err := protocol.ParseClientCapabilities(protocol.LatestProtocolVersion, jsontext.Value(`{"elicitation":{"form":{}}}`))
	if err != nil {
		t.Fatalf("ParseClientCapabilities: %v", err)
	}
	if err := sess.CompleteInitialize(protocol.LatestProtocolVersion, caps); err != nil {
		t.Fatalf("CompleteInitialize: %v", err)
	}
	cleanup := func() {
		sess.Close(nil)
		_ = srv.Close(context.Background())
		_ = sink.Close()
	}
	return srv, g, clk, sess, cleanup
}

func mustDecodeInboundReq(t *testing.T, raw string) *protocol.InboundRequest {
	t.Helper()
	msg, err := protocol.DecodeInboundMessage([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeInboundMessage: %v", err)
	}
	req, ok := msg.(*protocol.InboundRequest)
	if !ok {
		t.Fatalf("expected *protocol.InboundRequest, got %T", msg)
	}
	return req
}

func TestGateHaltedDominatesClientCancelSuppression(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertStdioWorkerGateHaltedDominatesPreCancel(t)
	assertHTTPInflightGateHaltedDominatesPreCancelAndErrors(t)
}

func assertStdioWorkerGateHaltedDominatesPreCancel(t *testing.T) {
	t.Helper()
	srv, g, _, sess, cleanup := newMinimalGateServer(t)
	defer cleanup()

	reqID := protocol.IntRequestID(41)
	req := mustDecodeInboundReq(t, `{"jsonrpc":"2.0","id":41,"method":"ping"}`)
	reqCtx, reqCancel := context.WithCancelCause(context.Background())
	defer reqCancel(nil)

	entry, err := sess.BeginInflight(reqID, reqCancel, true)
	if err != nil {
		t.Fatalf("BeginInflight: %v", err)
	}
	defer sess.EndInflight(reqID, entry)

	// 1. Client cancels solely (sibling halts Gate later) -> response remains suppressed.
	sess.CancelInflight(reqID, "client cancel only")
	g.Halt("sibling_halt", ports.ErrAuditPostWrite)
	var suppressedBuf bytes.Buffer
	if err := srv.runStdioWorker(context.Background(), reqCtx, session.NewNDJSONFrameSink(&suppressedBuf), sess, req, entry); err != nil {
		t.Fatalf("runStdioWorker(client cancel + sibling halt): %v", err)
	}
	if suppressedBuf.Len() != 0 {
		t.Fatalf("纯客户端取消且非自身 GateHalted 应继续抑制响应，实际输出=%q", suppressedBuf.String())
	}

	// 2. Request whose own reqCtx cause IS ErrGateHalted (haltedOwn) even if entry.WasCancelledByClient() is true -> MUST emit -32001!
	haltCtx, haltCancel := context.WithCancelCause(context.Background())
	haltCancel(gate.ErrGateHalted)
	reqID2 := protocol.IntRequestID(42)
	req2 := mustDecodeInboundReq(t, `{"jsonrpc":"2.0","id":42,"method":"ping"}`)
	entry2, err := sess.BeginInflight(reqID2, haltCancel, true)
	if err != nil {
		t.Fatalf("BeginInflight 42: %v", err)
	}
	defer sess.EndInflight(reqID2, entry2)
	sess.CancelInflight(reqID2, "late client cancel after halt")

	var haltedBuf bytes.Buffer
	if err := srv.runStdioWorker(context.Background(), haltCtx, session.NewNDJSONFrameSink(&haltedBuf), sess, req2, entry2); err != nil {
		t.Fatalf("runStdioWorker(haltedOwn+cancelled): %v", err)
	}
	var resp protocol.Response
	if err := jsonv2.Unmarshal(bytes.TrimSpace(haltedBuf.Bytes()), &resp); err != nil {
		t.Fatalf("Unmarshal stdio halted response: %v raw=%q", err, haltedBuf.String())
	}
	if resp.Error == nil || resp.Error.Code != protocol.CodeGateHalted {
		t.Fatalf("自身 GateHalted(haltedOwn) 必须主导输出 -32001 且不得被客户端取消抑制，实际=%+v", resp)
	}
}

func assertHTTPInflightGateHaltedDominatesPreCancelAndErrors(t *testing.T) {
	t.Helper()
	srv, g, _, sess, cleanup := newMinimalGateServer(t)
	defer cleanup()

	reqID := protocol.IntRequestID(51)
	reqCtx, reqCancel := context.WithCancelCause(context.Background())
	defer reqCancel(nil)
	entry, err := sess.BeginInflight(reqID, reqCancel, true)
	if err != nil {
		t.Fatalf("BeginInflight: %v", err)
	}
	defer sess.EndInflight(reqID, entry)
	sess.CancelInflight(reqID, "client cancel")

	// 1. Client-cancelled request (non-haltedOwn) in buffered error path -> 204 No Content.
	httpReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", nil)
	httpReq.Header.Set(headerAccept, "application/json, text/event-stream")
	recCancel := httptest.NewRecorder()
	sinkCancel := newHTTPPostFrameSink(recCancel, httpReq, sess.ID())
	srv.finishHTTPInflightError(recCancel, reqCtx, sinkCancel, reqID, entry, context.Canceled)
	sinkCancel.Close()
	if recCancel.Code != http.StatusNoContent {
		t.Fatalf("未 Halted 客户端取消错误路径期望 204，实际=%d body=%q", recCancel.Code, recCancel.Body.String())
	}

	// 2. Halt Gate; test BOTH buffered and streaming SSE error paths:
	//    (a) haltedOwn (dispatchErr=ErrGateHalted) even when WasCancelledByClient() -> 503 -32001 (NOT 500, NOT 204!)
	//    (b) uncancelled entry with non-halted dispatchErr (ErrSessionClosed) while gate.IsHalted() -> -32001!
	g.Halt("audit_post_write", ports.ErrAuditPostWrite)

	recBuf := httptest.NewRecorder()
	sinkBuf := newHTTPPostFrameSink(recBuf, httpReq, sess.ID())
	srv.finishHTTPInflightError(recBuf, reqCtx, sinkBuf, reqID, entry, gate.ErrGateHalted)
	sinkBuf.Close()
	if recBuf.Code != http.StatusServiceUnavailable || !strings.Contains(recBuf.Body.String(), `"code":-32001`) {
		t.Fatalf("HTTP buffered haltedOwn+Cancelled 期望 503 -32001（不得退化 500 或 204），实际=%d body=%q", recBuf.Code, recBuf.Body.String())
	}

	reqIDUncancel := protocol.IntRequestID(53)
	uncancelCtx, uncancelFn := context.WithCancelCause(context.Background())
	defer uncancelFn(nil)
	uncancelEntry, err := sess.BeginInflight(reqIDUncancel, uncancelFn, true)
	if err != nil {
		t.Fatalf("BeginInflight 53: %v", err)
	}
	defer sess.EndInflight(reqIDUncancel, uncancelEntry)

	recSSE := httptest.NewRecorder()
	sinkSSE := newHTTPPostFrameSink(recSSE, httpReq, sess.ID())
	if err := sinkSSE.SendFrame(context.Background(), []byte(`{"jsonrpc":"2.0","id":"el-1","method":"elicitation/create"}`)); err != nil {
		t.Fatalf("upgrade sink to SSE: %v", err)
	}
	srv.finishHTTPInflightError(recSSE, uncancelCtx, sinkSSE, reqIDUncancel, uncancelEntry, session.ErrSessionClosed)
	sinkSSE.Close()
	if !strings.Contains(recSSE.Body.String(), `"code":-32001`) {
		t.Fatalf("HTTP streaming SSE 未取消请求遇 Halted 必须输出 -32001 尾帧，实际=%q", recSSE.Body.String())
	}

	// 3. Also verify handleToolsCall upgrades non-nil tool error (non-client-cancel) when Gate is halted.
	toolResp, err := srv.handleToolsCall(uncancelCtx, protocol.IntRequestID(52), jsontext.Value(`{"name":"nodes","arguments":{"action":"list_nodes"}}`), tools.CallMeta{})
	if err != nil || toolResp.Error == nil || toolResp.Error.Code != protocol.CodeGateHalted {
		t.Fatalf("handleToolsCall Halted 期望 -32001，实际 err=%v resp=%+v", err, toolResp)
	}
}

func newNodesGateServer(t *testing.T, seed uint64, threshold security.RiskLevel) (*Server, *gate.Gate, *sim.SimAuditSink, *session.Session, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(seed)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: threshold})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink,
		Reconciler: cluster, Clock: clk, Entropy: rng.Fork(),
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
	srv, err := NewServer(ServerConfig{
		Gate: g, Inventory: invSvc, AllowOptionalReconciler: true, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	sess, err := session.NewSession("sid-r2-fix", clk.Now().UTC(), 1, 4)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	caps, err := protocol.ParseClientCapabilities(protocol.LatestProtocolVersion, jsontext.Value(`{"elicitation":{"form":{}}}`))
	if err != nil {
		t.Fatalf("ParseClientCapabilities: %v", err)
	}
	if err := sess.CompleteInitialize(protocol.LatestProtocolVersion, caps); err != nil {
		t.Fatalf("CompleteInitialize: %v", err)
	}
	cleanup := func() {
		sess.Close(nil)
		_ = srv.Close(context.Background())
		_ = sink.Close()
	}
	return srv, g, sink, sess, cleanup
}

func TestDispatchAndTransport_ClientCancelNilErrAndOperatorCancelOnGateHalt(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertClientCancelNilErrSuppressedOnSiblingHalt(t)
	assertOperatorApprovalCancelUpgradesOnSiblingHalt(t)
	assertDispatchPreHaltedClientCancelNotUpgraded(t)
}

func assertClientCancelNilErrSuppressedOnSiblingHalt(t *testing.T) {
	t.Helper()
	srv, g, sink, sess, cleanup := newNodesGateServer(t, 20260420, security.RiskDangerous)
	defer cleanup()

	reqID := protocol.IntRequestID(61)
	req := mustDecodeInboundReq(t, `{"jsonrpc":"2.0","id":61,"method":"tools/call","params":{"name":"nodes","arguments":{"action":"list_nodes"}}}`)
	reqCtx, reqCancel := context.WithCancelCause(context.Background())
	defer reqCancel(nil)
	entry, err := sess.BeginInflight(reqID, reqCancel, true)
	if err != nil {
		t.Fatalf("BeginInflight: %v", err)
	}
	defer sess.EndInflight(reqID, entry)

	// Tool returns err == nil while client cancels and a sibling halts Gate.
	sink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterFinalized {
			sess.CancelInflight(reqID, "client cancel during side effect")
			g.Halt("sibling_halt", ports.ErrAuditPostWrite)
		}
	})
	var stdioOut bytes.Buffer
	err = srv.runStdioWorker(context.Background(), reqCtx, session.NewNDJSONFrameSink(&stdioOut), sess, req, entry)
	sink.SetBoundaryHook(nil)
	if err != nil {
		t.Fatalf("runStdioWorker: %v", err)
	}
	if !g.IsHalted() {
		t.Fatal("expected Gate to be halted")
	}
	if stdioOut.Len() != 0 {
		t.Fatalf("client-cancelled err==nil + sibling halt must stay suppressed on stdio, got=%q", stdioOut.String())
	}

	// Verify HTTP transport path as well (pre-cancelled + already halted -> 204 No Content, NOT 503 -32001).
	reqIDHTTP := protocol.IntRequestID(62)
	httpInbound := mustDecodeInboundReq(t, `{"jsonrpc":"2.0","id":62,"method":"tools/call","params":{"name":"nodes","arguments":{"action":"list_nodes"}}}`)
	httpReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", nil)
	httpReq.Header.Set(headerAccept, "application/json, text/event-stream")
	rec := httptest.NewRecorder()
	httpCtx, httpCancel := context.WithCancelCause(httpReq.Context())
	defer httpCancel(nil)
	httpEntry, err := sess.BeginInflight(reqIDHTTP, httpCancel, true)
	if err != nil {
		t.Fatalf("BeginInflight HTTP: %v", err)
	}
	defer sess.EndInflight(reqIDHTTP, httpEntry)
	sess.CancelInflight(reqIDHTTP, "client cancel before halt check")

	httpSink := newHTTPPostFrameSink(rec, httpReq, sess.ID())
	resp, dErr := srv.dispatchSessionRequest(httpCtx, sess.ID(), httpInbound, ports.DeniedApprovalPort())
	if dErr != nil {
		srv.finishHTTPInflightError(rec, httpCtx, httpSink, reqIDHTTP, httpEntry, dErr)
	} else {
		httpSink.Finish(resp, true, httpEntry.WasCancelledByClient(), isGateHaltedResponse(resp))
	}
	httpSink.Close()
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("client-cancelled request with sibling halt must return 204 suppressed on HTTP, got=%d body=%q", rec.Code, rec.Body.String())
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

func assertOperatorApprovalCancelUpgradesOnSiblingHalt(t *testing.T) {
	t.Helper()
	srv, g, _, sess, cleanup := newNodesGateServer(t, 20260421, security.RiskSafe)
	defer cleanup()

	opCancelPort := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
	opCancelPort.SetDecision(ports.ApprovalDecisionCanceled)
	// Halt Gate outside recordDeniedAudit's deniedWriteMu.RLock() so no re-entrant RLock->Lock self-deadlock occurs.
	wrappedPort := haltAfterPromptApprovalPort{
		inner: opCancelPort,
		onPrompt: func() {
			g.Halt("sibling_halt_during_op_cancel", ports.ErrAuditPostWrite)
		},
	}
	resp, err := srv.handleToolsCall(
		context.Background(),
		protocol.IntRequestID(63),
		jsontext.Value(`{"name":"nodes","arguments":{"action":"list_nodes"}}`),
		tools.CallMeta{Approver: wrappedPort, SessionID: sess.ID()},
	)
	if !g.IsHalted() {
		t.Fatal("expected Gate to be halted")
	}
	if err != nil || resp.Error == nil || resp.Error.Code != protocol.CodeGateHalted {
		t.Fatalf("operator ErrApprovalCanceled (ctxCause==nil) + sibling halt MUST upgrade to -32001: err=%v resp=%+v", err, resp)
	}
}

func assertDispatchPreHaltedClientCancelNotUpgraded(t *testing.T) {
	t.Helper()
	srv, g, _, sess, cleanup := newNodesGateServer(t, 20260422, security.RiskDangerous)
	defer cleanup()

	reqCtx, reqCancel := context.WithCancelCause(context.Background())
	defer reqCancel(nil)
	reqCancel(session.ErrClientCancelled)
	g.Halt("sibling_halt_pre_dispatch", ports.ErrAuditPostWrite)

	req := mustDecodeInboundReq(t, `{"jsonrpc":"2.0","id":64,"method":"ping"}`)
	resp, err := srv.dispatchSessionRequest(reqCtx, sess.ID(), req, ports.DeniedApprovalPort())
	if !errors.Is(err, session.ErrClientCancelled) || isGateHaltedResponse(resp) {
		t.Fatalf("pre-dispatch halted check must NOT upgrade already client-cancelled request: err=%v resp=%+v", err, resp)
	}
}

type failingSSEWriter struct {
	mu               sync.Mutex
	header           http.Header
	statusCode       int
	writeHeaderCalls int
	writesAllowed    int
	writesDone       int
	body             bytes.Buffer
	writeErr         error
}

func newFailingSSEWriter(writesAllowed int, writeErr error) *failingSSEWriter {
	return &failingSSEWriter{
		header:        make(http.Header),
		writesAllowed: writesAllowed,
		writeErr:      writeErr,
	}
}

func (f *failingSSEWriter) Header() http.Header { return f.header }

func (f *failingSSEWriter) WriteHeader(code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writeHeaderCalls++
	if f.statusCode == 0 {
		f.statusCode = code
	}
}

func (f *failingSSEWriter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusCode == 0 {
		f.statusCode = http.StatusOK
		f.writeHeaderCalls++
	}
	if f.writesDone >= f.writesAllowed {
		return 0, f.writeErr
	}
	f.writesDone++
	return f.body.Write(p)
}

func (f *failingSSEWriter) Flush() {}

func TestHTTPInflightError_ClosedSSESinkNeverWritesRaw500JSON(t *testing.T) {
	defer goleak.VerifyNone(t)
	srv, _, _, sess, cleanup := newMinimalGateServer(t)
	defer cleanup()

	httpReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", nil)
	httpReq.Header.Set(headerAccept, "application/json, text/event-stream")

	reqID := protocol.IntRequestID(71)
	reqCtx, reqCancel := context.WithCancelCause(context.Background())
	defer reqCancel(nil)
	entry, err := sess.BeginInflight(reqID, reqCancel, true)
	if err != nil {
		t.Fatalf("BeginInflight: %v", err)
	}
	defer sess.EndInflight(reqID, entry)

	// Case 1: SendFrame upgrades to SSE and writes 1 frame (3 writes: prefix, json, suffix), then keepalive fails -> closed.
	fwKeepalive := newFailingSSEWriter(3, io.ErrClosedPipe)
	sinkKA := newHTTPPostFrameSink(fwKeepalive, httpReq, sess.ID())
	if err := sinkKA.SendFrame(context.Background(), []byte(`{"jsonrpc":"2.0","id":"el-ka","method":"elicitation/create"}`)); err != nil {
		t.Fatalf("SendFrame initial SSE frame: %v", err)
	}
	if err := sinkKA.SendKeepalive(context.Background()); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected keepalive io.ErrClosedPipe, got=%v", err)
	}
	srv.finishHTTPInflightError(fwKeepalive, reqCtx, sinkKA, reqID, entry, ports.ErrApprovalChannelUnavailable)
	if fwKeepalive.writeHeaderCalls != 1 || fwKeepalive.statusCode != http.StatusOK {
		t.Fatalf("closed SSE sink must NEVER write HTTP 500 header: calls=%d status=%d", fwKeepalive.writeHeaderCalls, fwKeepalive.statusCode)
	}
	if ct := fwKeepalive.Header().Get(headerContentType); ct != mimeEventStream {
		t.Fatalf("closed SSE sink must keep Content-Type=text/event-stream, got=%q", ct)
	}
	if strings.Contains(fwKeepalive.body.String(), "internal_error") {
		t.Fatalf("closed SSE sink must NEVER append raw HTTP 500 JSON: body=%q", fwKeepalive.body.String())
	}

	// Case 2: SendFrame upgrades to SSE (WriteHeader(200)) and fails immediately on first write -> closed.
	fwInitFail := newFailingSSEWriter(0, io.ErrClosedPipe)
	sinkInit := newHTTPPostFrameSink(fwInitFail, httpReq, sess.ID())
	if err := sinkInit.SendFrame(context.Background(), []byte(`{"jsonrpc":"2.0","id":"el-init","method":"elicitation/create"}`)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected initial SSE write io.ErrClosedPipe, got=%v", err)
	}
	srv.finishHTTPInflightError(fwInitFail, reqCtx, sinkInit, reqID, entry, ports.ErrApprovalChannelUnavailable)
	if fwInitFail.writeHeaderCalls != 1 || fwInitFail.statusCode != http.StatusOK || fwInitFail.Header().Get(headerContentType) != mimeEventStream {
		t.Fatalf("SSE sink closed on initial write must NEVER fall through to raw 500 JSON: calls=%d status=%d ct=%q",
			fwInitFail.writeHeaderCalls, fwInitFail.statusCode, fwInitFail.Header().Get(headerContentType))
	}

	// Case 3: Already-closed buffered sink also writes nothing on finishHTTPInflightError.
	recClosed := httptest.NewRecorder()
	sinkClosed := newHTTPPostFrameSink(recClosed, httpReq, sess.ID())
	sinkClosed.Close()
	srv.finishHTTPInflightError(recClosed, reqCtx, sinkClosed, reqID, entry, errors.New("late dispatch err"))
	if recClosed.Body.Len() != 0 {
		t.Fatalf("closed buffered sink must not write raw 500 JSON, got=%q", recClosed.Body.String())
	}
}

func TestStdioWorker_HaltedOwnWritesFrameEvenWhenScopeCtxCancelled(t *testing.T) {
	defer goleak.VerifyNone(t)
	srv, g, _, sess, cleanup := newMinimalGateServer(t)
	defer cleanup()

	cancelledScope, cancelScope := context.WithCancelCause(context.Background())
	cancelScope(ErrServerClosed)

	// Case 1: Non-halted request respects cancelled scopeCtx and drops normal response.
	reqNormalID := protocol.IntRequestID(81)
	reqNormal := mustDecodeInboundReq(t, `{"jsonrpc":"2.0","id":81,"method":"ping"}`)
	normalCtx, cancelNormal := context.WithCancelCause(context.Background())
	defer cancelNormal(nil)
	normalEntry, err := sess.BeginInflight(reqNormalID, cancelNormal, true)
	if err != nil {
		t.Fatalf("BeginInflight 81: %v", err)
	}
	defer sess.EndInflight(reqNormalID, normalEntry)

	var normalOut bytes.Buffer
	if err := srv.runStdioWorker(cancelledScope, normalCtx, session.NewNDJSONFrameSink(&normalOut), sess, reqNormal, normalEntry); !errors.Is(err, context.Canceled) {
		t.Fatalf("non-halted stdio response with cancelled scopeCtx: err=%v want context.Canceled", err)
	}
	if normalOut.Len() != 0 {
		t.Fatalf("non-halted stdio response must not write when scopeCtx cancelled, got=%q", normalOut.String())
	}

	// Case 2: Pre-dispatch haltedOwn (reqCtx cause == ErrGateHalted) + WasCancelledByClient + cancelled scopeCtx -> MUST emit -32001!
	haltCtx, cancelHalt := context.WithCancelCause(context.Background())
	cancelHalt(gate.ErrGateHalted)
	reqPreID := protocol.IntRequestID(82)
	reqPre := mustDecodeInboundReq(t, `{"jsonrpc":"2.0","id":82,"method":"ping"}`)
	preEntry, err := sess.BeginInflight(reqPreID, cancelHalt, true)
	if err != nil {
		t.Fatalf("BeginInflight 82: %v", err)
	}
	defer sess.EndInflight(reqPreID, preEntry)
	sess.CancelInflight(reqPreID, "client cancel after halt")

	var preOut bytes.Buffer
	if err := srv.runStdioWorker(cancelledScope, haltCtx, session.NewNDJSONFrameSink(&preOut), sess, reqPre, preEntry); err != nil {
		t.Fatalf("runStdioWorker(pre haltedOwn + cancelled scopeCtx): %v", err)
	}
	assertStdioHaltedJSONFrame(t, preOut.Bytes(), "82")

	// Case 3: Post-dispatch gate.IsHalted() + uncancelled entry + cancelled scopeCtx -> MUST emit -32001!
	g.Halt("audit_post_write", ports.ErrAuditPostWrite)
	reqPostID := protocol.IntRequestID(83)
	reqPost := mustDecodeInboundReq(t, `{"jsonrpc":"2.0","id":83,"method":"ping"}`)
	postCtx, cancelPost := context.WithCancelCause(context.Background())
	defer cancelPost(nil)
	postEntry, err := sess.BeginInflight(reqPostID, cancelPost, true)
	if err != nil {
		t.Fatalf("BeginInflight 83: %v", err)
	}
	defer sess.EndInflight(reqPostID, postEntry)

	var postOut bytes.Buffer
	if err := srv.runStdioWorker(cancelledScope, postCtx, session.NewNDJSONFrameSink(&postOut), sess, reqPost, postEntry); err != nil {
		t.Fatalf("runStdioWorker(post haltedOwn + cancelled scopeCtx): %v", err)
	}
	assertStdioHaltedJSONFrame(t, postOut.Bytes(), "83")
}

func assertStdioHaltedJSONFrame(t *testing.T, raw []byte, wantID string) {
	t.Helper()
	var resp protocol.Response
	if err := jsonv2.Unmarshal(bytes.TrimSpace(raw), &resp); err != nil {
		t.Fatalf("Unmarshal stdio -32001 response: %v raw=%q", err, string(raw))
	}
	id, ok := resp.ID.Get()
	if !ok || id.String() != wantID || resp.Error == nil || resp.Error.Code != protocol.CodeGateHalted {
		t.Fatalf("want -32001 response for id=%s, got=%+v", wantID, resp)
	}
}

type notifyOnWriteSSEWriter struct {
	*failingSSEWriter
	onFail func()
}

func (w *notifyOnWriteSSEWriter) Write(p []byte) (int, error) {
	n, err := w.failingSSEWriter.Write(p)
	if err != nil && w.onFail != nil {
		fn := w.onFail
		w.onFail = nil
		fn()
	}
	return n, err
}

func TestHTTPPostSSESink_KeepaliveWriteErrorSuppressesCancelNotification(t *testing.T) {
	defer goleak.VerifyNone(t)
	srv, _, _, sess, cleanup := newNodesGateServer(t, 20260425, security.RiskSafe)
	defer cleanup()

	clk := srv.clock.(*sim.SimClock)
	httpReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", nil)
	httpReq.Header.Set(headerAccept, "application/json, text/event-stream")

	fw := &notifyOnWriteSSEWriter{
		failingSSEWriter: newFailingSSEWriter(3, io.ErrClosedPipe),
		onFail: func() {
			// Race Session.Close(ErrGateHalted) right as keepalive write fails.
			sess.Close(gate.ErrGateHalted)
		},
	}
	sink := newHTTPPostFrameSink(fw, httpReq, sess.ID())
	approver, err := session.NewElicitationApprover(sess, sink, clk, srv.entropy, 5*time.Second)
	if err != nil {
		t.Fatalf("NewElicitationApprover: %v", err)
	}

	reqID := protocol.IntRequestID(91)
	reqCtx, reqCancel := context.WithCancelCause(context.Background())
	defer reqCancel(nil)
	entry, err := sess.BeginInflight(reqID, reqCancel, true)
	if err != nil {
		t.Fatalf("BeginInflight: %v", err)
	}
	defer sess.EndInflight(reqID, entry)

	var (
		resp protocol.Response
		dErr error
	)
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			resp, dErr = srv.handleToolsCall(
				reqCtx,
				reqID,
				jsontext.Value(`{"name":"nodes","arguments":{"action":"list_nodes"}}`),
				tools.CallMeta{Approver: approver, SessionID: sess.ID()},
			)
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			waitCtx, cancelWait := context.WithTimeout(c, 5*time.Second)
			defer cancelWait()
			if err := clk.WaitPending(waitCtx, 2); err != nil {
				return err
			}
			clk.Advance(5 * time.Second)
			return nil
		})
	})
	if runErr != nil {
		t.Fatalf("RunWait: %v", runErr)
	}
	if dErr != nil || resp.Error == nil || resp.Error.Code != protocol.CodeGateHalted {
		t.Fatalf("keepalive write fail + halt race must classify as -32001: dErr=%v resp=%+v", dErr, resp)
	}
	if !sink.hasStartedSSE() || !sink.isClosed() {
		t.Fatalf("sink must be startedSSE=true and closed=true, got started=%v closed=%v", sink.hasStartedSSE(), sink.isClosed())
	}
	sink.Finish(resp, true, entry.WasCancelledByClient(), true)
	body := fw.body.String()
	if !strings.Contains(body, protocol.MethodElicitationCreate) {
		t.Fatalf("expected initial elicitation/create frame in SSE body, got=%q", body)
	}
	if strings.Contains(body, protocol.MethodCancelledNote) {
		t.Fatalf("closed SSE sink after keepalive write error MUST NOT write notifications/cancelled, got=%q", body)
	}
	if strings.Contains(body, `"code":-32001`) || fw.writeHeaderCalls != 1 || fw.statusCode != http.StatusOK {
		t.Fatalf("closed SSE sink must drop final frame cleanly without raw 500 JSON: calls=%d status=%d body=%q",
			fw.writeHeaderCalls, fw.statusCode, body)
	}
}

func TestCancelInflightVsCloseHaltedUnlockWindow_NeverSuppressesHalt(t *testing.T) {
	defer goleak.VerifyNone(t)
	srv, _, _, sess, cleanup := newMinimalGateServer(t)
	defer cleanup()

	reqCtx, reqCancel := context.WithCancelCause(context.Background())
	defer reqCancel(nil)

	entered := make(chan struct{})
	release := make(chan struct{})
	reqID := protocol.IntRequestID(95)
	entry, err := sess.BeginInflight(reqID, func(cause error) {
		close(entered)
		<-release
		reqCancel(cause)
	}, true)
	if err != nil {
		t.Fatalf("BeginInflight: %v", err)
	}

	var stdioOut bytes.Buffer
	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", nil)
	httpReq.Header.Set(headerAccept, "application/json, text/event-stream")
	httpSink := newHTTPPostFrameSink(rec, httpReq, sess.ID())
	inbound := mustDecodeInboundReq(t, `{"jsonrpc":"2.0","id":95,"method":"ping"}`)

	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			sess.Close(gate.ErrGateHalted)
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			<-entered
			// Right inside the unlock window: Session.Close(ErrGateHalted) unlocked s.mu,
			// reqCtx is STILL uncancelled (Cause == nil), yet entry.CancelCause() == ErrGateHalted!
			if context.Cause(reqCtx) != nil {
				close(release)
				return errors.New("expected reqCtx still uncancelled inside unlock window")
			}
			if wErr := srv.runStdioWorker(context.Background(), reqCtx, session.NewNDJSONFrameSink(&stdioOut), sess, inbound, entry); wErr != nil {
				close(release)
				return wErr
			}
			srv.finishHTTPInflightError(rec, reqCtx, httpSink, reqID, entry, session.ErrSessionClosed)
			httpSink.Close()
			close(release)
			return nil
		})
	})
	if runErr != nil {
		t.Fatalf("RunWait: %v", runErr)
	}
	assertStdioHaltedJSONFrame(t, stdioOut.Bytes(), "95")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"code":-32001`) {
		t.Fatalf("HTTP unlock-window halt must emit 503 -32001, got=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestHTTP_LookupSessionAndBeginInflight_GateHaltedAndServerClosePrecedence(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertHTTPLookupAfterOnGateHaltedReturns503GateHalted(t)
	assertHTTPServerClosePrecedesGateHalted(t)
}

func assertHTTPLookupAfterOnGateHaltedReturns503GateHalted(t *testing.T) {
	t.Helper()
	srv, g, _, _, cleanup := newMinimalGateServer(t)
	defer cleanup()

	caps, err := protocol.ParseClientCapabilities(protocol.LatestProtocolVersion, jsontext.Value(`{"elicitation":{"form":{}}}`))
	if err != nil {
		t.Fatalf("ParseClientCapabilities: %v", err)
	}
	sess, err := srv.createHTTPSession(protocol.LatestProtocolVersion, caps)
	if err != nil {
		t.Fatalf("createHTTPSession: %v", err)
	}

	// Simulate OnGateHalted racing AFTER ensureHTTPServiceReady passed and BEFORE lookupHTTPSession!
	g.Halt("audit_post_write", ports.ErrAuditPostWrite)
	srv.OnGateHalted(gate.ErrGateHalted)

	reqInbound := mustDecodeInboundReq(t, `{"jsonrpc":"2.0","id":101,"method":"ping"}`)
	noteMsg, err := protocol.DecodeInboundMessage([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if err != nil {
		t.Fatalf("DecodeInboundMessage note: %v", err)
	}
	respMsg, err := protocol.DecodeInboundMessage([]byte(`{"jsonrpc":"2.0","id":"xops-elicit-1","result":{"action":"decline"}}`))
	if err != nil {
		t.Fatalf("DecodeInboundMessage resp: %v", err)
	}

	check503Halted := func(label string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"code":"gate_halted"`) || !strings.Contains(rec.Body.String(), `"halted":true`) {
			t.Fatalf("%s expected 503 gate_halted (halted=true), got status=%d body=%q", label, rec.Code, rec.Body.String())
		}
	}

	newReq := func(method string) *http.Request {
		r := httptest.NewRequest(method, "http://127.0.0.1/mcp", nil)
		r.Header.Set(headerMCPSessionID, sess.ID())
		return r
	}

	recReq := httptest.NewRecorder()
	srv.handleMCPHTTPInboundRequest(recReq, newReq(http.MethodPost), reqInbound)
	check503Halted("POST request", recReq)

	recNote := httptest.NewRecorder()
	srv.handleMCPHTTPInboundNotification(recNote, newReq(http.MethodPost), noteMsg.(*protocol.InboundNotification))
	check503Halted("POST notification", recNote)

	recResp := httptest.NewRecorder()
	srv.handleMCPHTTPInboundResponse(recResp, newReq(http.MethodPost), respMsg.(*protocol.InboundResponse))
	check503Halted("POST response", recResp)

	recSSE := httptest.NewRecorder()
	sseReq := newReq(http.MethodGet)
	sseReq.Header.Set(headerAccept, mimeEventStream)
	srv.handleMCPHTTPGetSSE(recSSE, sseReq)
	check503Halted("GET SSE", recSSE)

	recDel := httptest.NewRecorder()
	srv.handleMCPHTTPDelete(recDel, newReq(http.MethodDelete))
	check503Halted("DELETE session", recDel)
}

func assertHTTPServerClosePrecedesGateHalted(t *testing.T) {
	t.Helper()
	srv, g, _, _, cleanup := newMinimalGateServer(t)
	defer cleanup()

	if err := srv.Close(context.Background()); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	g.Halt("audit_post_write", ports.ErrAuditPostWrite)
	srv.OnGateHalted(gate.ErrGateHalted)

	check503Closed := func(label string, rec *httptest.ResponseRecorder) {
		t.Helper()
		var payload protocol.ToolErrorPayload
		if err := jsonv2.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("%s unmarshal payload failed: %v body=%q", label, err, rec.Body.String())
		}
		if rec.Code != http.StatusServiceUnavailable || payload.Code != "server_closed" || payload.Halted {
			t.Fatalf("%s expected 503 server_closed (halted=false) when Server.Close preceded Gate.Halt, got status=%d payload=%+v", label, rec.Code, payload)
		}
	}

	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", nil)
	r.Header.Set(headerMCPSessionID, "closed-sid")

	recReady := httptest.NewRecorder()
	_ = srv.ensureHTTPServiceReady(recReady, r)
	check503Closed("ensureHTTPServiceReady", recReady)

	recLookup := httptest.NewRecorder()
	srv.handleMCPHTTPInboundRequest(recLookup, r, mustDecodeInboundReq(t, `{"jsonrpc":"2.0","id":102,"method":"ping"}`))
	check503Closed("handleMCPHTTPInboundRequest", recLookup)

	recBegin := httptest.NewRecorder()
	srv.writeHTTPBeginInflightErr(recBegin, protocol.IntRequestID(103), gate.ErrGateHalted)
	check503Closed("writeHTTPBeginInflightErr", recBegin)

	recCreate := httptest.NewRecorder()
	srv.writeHTTPSessionCreateErr(recCreate, gate.ErrGateHalted)
	check503Closed("writeHTTPSessionCreateErr", recCreate)
}

func TestHTTPAuth_RejectsUnicodeCaseFoldBypassOnLoopbackHostAndOrigin(t *testing.T) {
	if err := validateHTTPBindPolicy("localho\u017ft:8080", false, false); !errors.Is(err, ErrNonLoopbackAddress) {
		t.Fatalf("validateHTTPBindPolicy(localho\\u017ft:8080) = %v, want ErrNonLoopbackAddress", err)
	}
	if err := checkLoopbackHostName("localho\u017ft"); !errors.Is(err, ErrNonLoopbackAddress) {
		t.Fatalf("checkLoopbackHostName(localho\\u017ft) = %v, want ErrNonLoopbackAddress", err)
	}

	s := &Server{
		allowedHosts:   []string{"xops.example.com", "k8s.local"},
		allowedOrigins: []string{"https://xops.example.com", "https://k8s.local"},
		valid:          true,
	}
	for _, goodHost := range []string{"localhost", "LOCALHOST:8080", "XOPS.Example.COM", "K8S.LOCAL:8443"} {
		if err := s.validateAllowedHost(goodHost); err != nil {
			t.Fatalf("validateAllowedHost(%q) unexpected error: %v", goodHost, err)
		}
	}
	for _, badHost := range []string{"localho\u017ft", "localho\u017ft:8080", "xop\u017f.example.com", "xop\u017f.example.com:8443", "\u212a8s.local"} {
		if err := s.validateAllowedHost(badHost); err == nil {
			t.Fatalf("validateAllowedHost(%q) succeeded, want Unicode case-fold rejection", badHost)
		}
	}
	for _, goodOrigin := range []string{"http://localhost", "https://LOCALHOST:8443", "HTTPS://XOPS.EXAMPLE.COM", "https://K8S.LOCAL"} {
		if err := s.validateAllowedOrigin(goodOrigin); err != nil {
			t.Fatalf("validateAllowedOrigin(%q) unexpected error: %v", goodOrigin, err)
		}
	}
	for _, badOrigin := range []string{"http://localho\u017ft", "https://localho\u017ft:8443", "https://xop\u017f.example.com", "https://\u212a8s.local"} {
		if err := s.validateAllowedOrigin(badOrigin); err == nil {
			t.Fatalf("validateAllowedOrigin(%q) succeeded, want Unicode case-fold rejection", badOrigin)
		}
	}
	merged := appendUniqueCaseFold([]string{"https://xop\u017f.example.com"}, "https://xops.example.com")
	if len(merged) != 2 {
		t.Fatalf("appendUniqueCaseFold must not treat U+017F lookalike as duplicate of ASCII origin: %v", merged)
	}
}
