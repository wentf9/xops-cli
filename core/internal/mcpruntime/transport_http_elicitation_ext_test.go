package mcpruntime_test

import (
	"bufio"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestMCPRuntime_Phase4ConfigBoundsFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260410)
	bus, _ := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 16})
	defer bus.Close()
	cluster := sim.NewSimAuditCluster()
	sink, _ := cluster.NewSinkFromEntropy(rng.Fork())
	defer func() { _ = sink.Close() }()
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskModerate})
	g, _ := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink,
		Reconciler: cluster, Clock: clk, Entropy: rng.Fork(), SystemBus: bus,
	})
	trRoot, _ := pathalg.ParseLocalDir("/sandbox/cfg")
	scopedFS := sim.NewSimScopedRootFS(clk)
	_ = scopedFS.EnsureRoot(trRoot, 0o700)

	baseCfg := func() mcpruntime.ServerConfig {
		return mcpruntime.ServerConfig{
			Gate: g, ReconcileAudits: g.ReconcileCrashedAudits, ScopedFS: scopedFS,
			TransferRoot: algebraic.Some(trRoot), Clock: clk, Entropy: rng.Fork(), SystemBus: bus,
		}
	}
	badMutators := []struct {
		name string
		fn   func(*mcpruntime.ServerConfig)
	}{
		{"stdio_neg", func(c *mcpruntime.ServerConfig) { c.MaxConcurrentStdioRequests = -1 }},
		{"stdio_over", func(c *mcpruntime.ServerConfig) { c.MaxConcurrentStdioRequests = 257 }},
		{"queued_neg", func(c *mcpruntime.ServerConfig) { c.MaxQueuedApprovalsPerSession = -1 }},
		{"queued_over", func(c *mcpruntime.ServerConfig) { c.MaxQueuedApprovalsPerSession = 33 }},
		{"keepalive_zero", func(c *mcpruntime.ServerConfig) {
			c.SSEKeepaliveInterval = algebraic.Some(algebraic.FromStdDuration(0))
		}},
		{"keepalive_too_short", func(c *mcpruntime.ServerConfig) {
			c.SSEKeepaliveInterval = algebraic.Some(algebraic.FromStdDuration(500 * time.Millisecond))
		}},
		{"keepalive_too_long", func(c *mcpruntime.ServerConfig) {
			c.SSEKeepaliveInterval = algebraic.Some(algebraic.FromStdDuration(6 * time.Minute))
		}},
	}
	for _, tc := range badMutators {
		cfg := baseCfg()
		tc.fn(&cfg)
		if _, err := mcpruntime.NewServer(cfg); !errors.Is(err, mcpruntime.ErrInvalidConfig) {
			t.Fatalf("%s 期望 ErrInvalidConfig，实际=%v", tc.name, err)
		}
	}

	okCfg := baseCfg()
	okCfg.MaxConcurrentStdioRequests = 256
	okCfg.MaxQueuedApprovalsPerSession = 32
	okCfg.SSEKeepaliveInterval = algebraic.Some(algebraic.FromStdDuration(1 * time.Second))
	srv, err := mcpruntime.NewServer(okCfg)
	requireNoErr(t, err, "valid upper/lower boundary config")
	requireNoErr(t, srv.Close(context.Background()), "Close")
}

func TestMCPRuntime_HTTPLazyPostSSE_ElicitationIsolationAndCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	var srvRef *mcpruntime.Server
	rig := newMCPUnitRig(t, mcpUnitOpts{
		profile:      gate.PolicyProfileStrictAgent,
		threshold:    security.RiskModerate,
		sseKeepalive: algebraic.Some(algebraic.FromStdDuration(5 * time.Second)),
		onHalt: func(info gate.HaltInfo) {
			if srvRef != nil {
				srvRef.OnGateHalted(info.Cause())
			}
		},
	})
	srvRef = rig.srv
	defer rig.close(t)

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	requireNoErr(t, err, "Listen")
	baseURL := "http://" + ln.Addr().String()
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	srvCtx, stopSrv := context.WithCancel(context.Background())
	defer stopSrv()
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(_ context.Context) error { return rig.srv.ServeHTTPListener(srvCtx, ln) }); gErr != nil {
			return gErr
		}
		return n.Go(func(_ context.Context) error {
			defer func() { _ = rig.srv.Close(context.Background()) }()
			sidA := mustInitElicitHTTPSession(t, client, baseURL)
			sidB := mustInitElicitHTTPSession(t, client, baseURL)
			assertHTTPFastPathAcceptAndReinitGuards(t, client, baseURL, sidA)
			assertHTTPLazySSEApproveKeepaliveAndIsolation(t, rig, client, baseURL, sidA, sidB)
			assertHTTPClientCancelAndGateHaltedSSE(t, rig, client, baseURL, sidA)
			return nil
		})
	})
	requireNoErr(t, runErr, "HTTP lazy POST SSE test")
}

func mustInitElicitHTTPSession(t *testing.T, client *http.Client, baseURL string) string {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"form":{}}},"clientInfo":{"name":"http-elicit","version":"1.0"}}}`
	req, err := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(body))
	requireNoErr(t, err, "NewRequest init")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := client.Do(req)
	requireNoErr(t, err, "Do init")
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	sid := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != http.StatusOK || sid == "" {
		t.Fatalf("HTTP initialize 失败: status=%d sid=%q body=%s", resp.StatusCode, sid, raw)
	}
	return sid
}

func assertHTTPFastPathAcceptAndReinitGuards(t *testing.T, client *http.Client, baseURL, sid string) {
	t.Helper()
	roRaw, _ := protocol.MarshalCanonical(callToolFrameObj(10, protocol.ToolNameNodes, map[string]any{"action": "list_nodes"}))
	roReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(string(roRaw)))
	roReq.Header.Set("Content-Type", "application/json")
	roReq.Header.Set("Accept", "application/json, text/event-stream")
	roReq.Header.Set("Mcp-Session-Id", sid)
	roResp, err := client.Do(roReq)
	requireNoErr(t, err, "fast path POST")
	_, _ = io.Copy(io.Discard, roResp.Body)
	_ = roResp.Body.Close()
	if roResp.StatusCode != http.StatusOK || !strings.HasPrefix(roResp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("无审批快路径期望 200 application/json，实际 status=%d ct=%q", roResp.StatusCode, roResp.Header.Get("Content-Type"))
	}

	hiRaw, _ := protocol.MarshalCanonical(callToolFrameObj(11, protocol.ToolNameNodes, makeHostCreateArgs(t, "h-nosse", "10.2.0.1:22")))
	for _, accept := range []string{"*/*", "application/json", "text/event-stream;q=0, application/json"} {
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(string(hiRaw)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", accept)
		req.Header.Set("Mcp-Session-Id", sid)
		resp, err := client.Do(req)
		requireNoErr(t, err, "POST Accept="+accept)
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") || !strings.Contains(string(raw), `"elicitation_unsupported"`) {
			t.Fatalf("Accept=%q 不得升级 SSE 且须返回 elicitation_unsupported: status=%d ct=%q body=%s", accept, resp.StatusCode, resp.Header.Get("Content-Type"), raw)
		}
	}

	reinitReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":12,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`))
	reinitReq.Header.Set("Content-Type", "application/json")
	reinitReq.Header.Set("Mcp-Session-Id", sid)
	reinitResp, err := client.Do(reinitReq)
	requireNoErr(t, err, "reinit POST")
	reinitRaw, _ := io.ReadAll(reinitResp.Body)
	_ = reinitResp.Body.Close()
	if reinitResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(reinitRaw), `"code":-32600`) {
		t.Fatalf("重复 initialize 期望 400 -32600，实际 status=%d body=%s", reinitResp.StatusCode, reinitRaw)
	}
}

func assertHTTPLazySSEApproveKeepaliveAndIsolation(t *testing.T, rig *mcpUnitRig, client *http.Client, baseURL, sidA, sidB string) {
	t.Helper()
	hiRaw, _ := protocol.MarshalCanonical(callToolFrameObj(20, protocol.ToolNameNodes, makeHostCreateArgs(t, "h-http-ok", "10.2.0.2:22")))
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(string(hiRaw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Session-Id", sidA)
	resp, err := client.Do(req)
	requireNoErr(t, err, "POST lazy SSE")
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") || resp.Header.Get("Mcp-Session-Id") != sidA {
		t.Fatalf("审批路径期望惰性升级 200 text/event-stream: status=%d ct=%q sid=%q", resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Mcp-Session-Id"))
	}

	br := bufio.NewReader(resp.Body)
	elicitFrame := readNextSSEMessageFrame(t, br, false)
	if elicitFrame.Method != protocol.MethodElicitationCreate {
		t.Fatalf("首条 SSE 帧期望 elicitation/create，实际=%+v", elicitFrame)
	}

	dupReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":20,"method":"ping"}`))
	dupReq.Header.Set("Content-Type", "application/json")
	dupReq.Header.Set("Mcp-Session-Id", sidA)
	dupResp, err := client.Do(dupReq)
	requireNoErr(t, err, "duplicate inflight POST")
	dupRaw, _ := io.ReadAll(dupResp.Body)
	_ = dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(dupRaw), `"code":-32600`) {
		t.Fatalf("重复在途 ID 期望 400 -32600，实际 status=%d body=%s", dupResp.StatusCode, dupRaw)
	}

	replyBody, _ := protocol.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0", "id": elicitFrame.ID,
		"result": map[string]any{"action": "accept", "content": map[string]any{"confirm": true, "comment": "http-ok"}},
	})
	assertHTTPResponsePost(t, client, baseURL, sidB, replyBody, http.StatusBadRequest, "unknown_elicitation_response")

	waitCtx, cancelWait := context.WithTimeout(context.Background(), 5*time.Second)
	requireNoErr(t, rig.clk.WaitPending(waitCtx, 2), "WaitPending HTTP SSE keepalive timer")
	cancelWait()
	rig.clk.Advance(5 * time.Second)
	expectSSEKeepaliveLine(t, br)

	assertHTTPResponsePost(t, client, baseURL, sidA, replyBody, http.StatusAccepted, "")
	assertHTTPResponsePost(t, client, baseURL, sidA, replyBody, http.StatusBadRequest, "unknown_elicitation_response")

	finalFrame := readNextSSEMessageFrame(t, br, true)
	res, body := finalFrame.parseCallResult(t)
	if res.IsError || body["revision"] == "" {
		t.Fatalf("HTTP SSE 批准后 create_host 期望成功: isErr=%v body=%+v", res.IsError, body)
	}
	pingReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":21,"method":"ping"}`))
	pingReq.Header.Set("Content-Type", "application/json")
	pingReq.Header.Set("Mcp-Session-Id", sidA)
	pingResp, err := client.Do(pingReq)
	requireNoErr(t, err, "post-400 ping")
	_ = pingResp.Body.Close()
	if pingResp.StatusCode != http.StatusOK {
		t.Fatalf("400 unknown_elicitation_response 后会话必须保持存活，实际 status=%d", pingResp.StatusCode)
	}
}

func assertHTTPClientCancelAndGateHaltedSSE(t *testing.T, rig *mcpUnitRig, client *http.Client, baseURL, sid string) {
	t.Helper()
	cRaw, _ := protocol.MarshalCanonical(callToolFrameObj(30, protocol.ToolNameNodes, makeHostCreateArgs(t, "h-http-cancel", "10.2.0.3:22")))
	req1, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(string(cRaw)))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("Accept", "application/json, text/event-stream")
	req1.Header.Set("Mcp-Session-Id", sid)
	resp1, err := client.Do(req1)
	requireNoErr(t, err, "POST SSE cancel test")
	br1 := bufio.NewReader(resp1.Body)
	el1 := readNextSSEMessageFrame(t, br1, false)
	noteBody, _ := protocol.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0", "method": protocol.MethodCancelledNote,
		"params": map[string]any{"requestId": 30, "reason": "client aborted"},
	})
	assertHTTPResponsePost(t, client, baseURL, sid, noteBody, http.StatusAccepted, "")
	cancelFrame := readNextSSEMessageFrame(t, br1, true)
	if cancelFrame.Method != protocol.MethodCancelledNote {
		t.Fatalf("取消后期望 SSE 收到 notifications/cancelled，实际=%+v", cancelFrame)
	}
	cp, decErr := protocol.DecodeCancelledParams(cancelFrame.Params)
	if decErr != nil || cp.RequestID.String() != el1.idString() {
		t.Fatalf("SSE 取消通知 requestId 失配: got=%+v want=%q err=%v", cp, el1.idString(), decErr)
	}
	if rest, _ := io.ReadAll(br1); strings.Contains(string(rest), `"id":30`) {
		t.Fatalf("被客户端取消的请求不得输出最终业务结果帧: %s", rest)
	}
	_ = resp1.Body.Close()

	hRaw, _ := protocol.MarshalCanonical(callToolFrameObj(31, protocol.ToolNameNodes, makeHostCreateArgs(t, "h-http-halt", "10.2.0.4:22")))
	req2, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(string(hRaw)))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Accept", "application/json, text/event-stream")
	req2.Header.Set("Mcp-Session-Id", sid)
	resp2, err := client.Do(req2)
	requireNoErr(t, err, "POST SSE halt test")
	defer func() { _ = resp2.Body.Close() }()
	br2 := bufio.NewReader(resp2.Body)
	el2 := readNextSSEMessageFrame(t, br2, false)
	rig.gate.Halt("audit_post_write", ports.ErrAuditPostWrite)
	fCancel := readNextSSEMessageFrame(t, br2, true)
	fHalted := readNextSSEMessageFrame(t, br2, true)
	if fCancel.Method != protocol.MethodCancelledNote {
		t.Fatalf("Halted 期望先收到 notifications/cancelled，实际=%+v", fCancel)
	}
	if cp2, err := protocol.DecodeCancelledParams(fCancel.Params); err != nil || cp2.RequestID.String() != el2.idString() {
		t.Fatalf("Halted 取消通知 requestId 失配: got=%+v want=%q", cp2, el2.idString())
	}
	if fHalted.Error == nil || fHalted.Error.Code != protocol.CodeGateHalted {
		t.Fatalf("Halted 期望尾帧 -32001 gate_halted，实际=%+v", fHalted)
	}
}

func TestMCPRuntime_HTTPSafeEvictionPrefersIdleAndReturns503WhenAllBusy(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newMCPUnitRig(t, mcpUnitOpts{
		threshold:       security.RiskModerate,
		maxHTTPSessions: 2,
	})
	defer rig.close(t)

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	requireNoErr(t, err, "Listen")
	baseURL := "http://" + ln.Addr().String()
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	srvCtx, stopSrv := context.WithCancel(context.Background())
	defer stopSrv()
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(_ context.Context) error { return rig.srv.ServeHTTPListener(srvCtx, ln) }); gErr != nil {
			return gErr
		}
		return n.Go(func(_ context.Context) error {
			defer func() { _ = rig.srv.Close(context.Background()) }()
			sid1 := mustInitElicitHTTPSession(t, client, baseURL)
			sid2 := mustInitElicitHTTPSession(t, client, baseURL)

			resp1, br1, el1 := startPendingHTTPSSECall(t, client, baseURL, sid1, 100, "h-evict-1")
			defer func() { _ = resp1.Body.Close() }()

			sid3 := mustInitElicitHTTPSession(t, client, baseURL)
			assertHTTPPingStatus(t, client, baseURL, sid2, http.StatusNotFound)

			resp3, br3, el3 := startPendingHTTPSSECall(t, client, baseURL, sid3, 101, "h-evict-3")
			defer func() { _ = resp3.Body.Close() }()

			init4Req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`))
			init4Req.Header.Set("Content-Type", "application/json")
			init4Resp, err := client.Do(init4Req)
			requireNoErr(t, err, "POST init4")
			init4Raw, _ := io.ReadAll(init4Resp.Body)
			_ = init4Resp.Body.Close()
			if init4Resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(init4Raw), `"server_busy"`) {
				t.Fatalf("全员繁忙时新建会话期望 503 server_busy，实际 status=%d body=%s", init4Resp.StatusCode, init4Raw)
			}

			for _, pair := range []struct {
				sid string
				br  *bufio.Reader
				el  stdioTestFrame
			}{{sid1, br1, el1}, {sid3, br3, el3}} {
				decRaw, _ := protocol.MarshalCanonical(map[string]any{"jsonrpc": "2.0", "id": pair.el.ID, "result": map[string]any{"action": "decline"}})
				assertHTTPResponsePost(t, client, baseURL, pair.sid, decRaw, http.StatusAccepted, "")
				r, b := readNextSSEMessageFrame(t, pair.br, true).parseCallResult(t)
				if !r.IsError || b["code"] != "approval_rejected" {
					t.Fatalf("活跃会话 %s 应完好收尾，实际=%+v", pair.sid, b)
				}
			}
			return nil
		})
	})
	requireNoErr(t, runErr, "HTTP safe eviction test")
}

func TestMCPRuntime_HTTPPostSSEElicitationExactTTLExpiryOnKeepaliveBoundary(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newMCPUnitRig(t, mcpUnitOpts{
		profile:   gate.PolicyProfileStrictAgent,
		threshold: security.RiskModerate,
	})
	defer rig.close(t)

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	requireNoErr(t, err, "listen")
	baseURL := "http://" + ln.Addr().String()
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	srvCtx, stopSrv := context.WithCancel(context.Background())
	defer stopSrv()
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(_ context.Context) error { return rig.srv.ServeHTTPListener(srvCtx, ln) }); gErr != nil {
			return gErr
		}
		return n.Go(func(_ context.Context) error {
			defer func() { _ = rig.srv.Close(context.Background()) }()
			sid := mustInitElicitHTTPSession(t, client, baseURL)
			for i := range 4 {
				assertSingleHTTPExactTTLExpiry(t, rig.clk, client, baseURL, sid, int64(200+i), i)
			}
			return nil
		})
	})
	requireNoErr(t, runErr, "HTTP exact TTL expiry on keepalive boundary")
}

func assertSingleHTTPExactTTLExpiry(t *testing.T, clk *sim.SimClock, client *http.Client, baseURL, sid string, reqID int64, idx int) {
	t.Helper()
	resp, br, el := startPendingHTTPSSECall(t, client, baseURL, sid, reqID, "h-ttl-http-"+string(rune('a'+idx)))
	defer func() { _ = resp.Body.Close() }()

	waitCtx, cancelWait := context.WithTimeout(context.Background(), 5*time.Second)
	requireNoErr(t, clk.WaitPending(waitCtx, 2), "WaitPending TTL+keepalive timers")
	cancelWait()
	clk.Advance(5 * time.Minute)

	cancelFrame := readNextSSEMessageFrame(t, br, true)
	if cancelFrame.Method != protocol.MethodCancelledNote {
		t.Fatalf("HTTP SSE TTL 到期必发 notifications/cancelled，实际=%+v", cancelFrame)
	}
	cp, decErr := protocol.DecodeCancelledParams(cancelFrame.Params)
	if decErr != nil || cp.RequestID.String() != el.idString() {
		t.Fatalf("HTTP SSE TTL 取消通知 requestId 失配: got=%+v want=%q err=%v", cp, el.idString(), decErr)
	}
	finalFrame := readNextSSEMessageFrame(t, br, true)
	res, body := finalFrame.parseCallResult(t)
	if !res.IsError || body["code"] != "approval_expired" {
		t.Fatalf("HTTP SSE TTL 到期终态期望 approval_expired，实际 isErr=%v body=%+v", res.IsError, body)
	}
}

func startPendingHTTPSSECall(t *testing.T, client *http.Client, baseURL, sid string, reqID int64, hostID string) (*http.Response, *bufio.Reader, stdioTestFrame) {
	t.Helper()
	raw, _ := protocol.MarshalCanonical(callToolFrameObj(reqID, protocol.ToolNameNodes, makeHostCreateArgs(t, hostID, "10.3.0.1:22")))
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := client.Do(req)
	requireNoErr(t, err, "startPendingHTTPSSECall")
	br := bufio.NewReader(resp.Body)
	el := readNextSSEMessageFrame(t, br, false)
	if el.Method != protocol.MethodElicitationCreate {
		_ = resp.Body.Close()
		t.Fatalf("期望 elicitation/create，实际=%+v", el)
	}
	return resp, br, el
}

func assertHTTPPingStatus(t *testing.T, client *http.Client, baseURL, sid string, want int) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":999,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := client.Do(req)
	requireNoErr(t, err, "ping status")
	_ = resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("ping sid=%s 期望 %d，实际=%d", sid, want, resp.StatusCode)
	}
}

func assertHTTPResponsePost(t *testing.T, client *http.Client, baseURL, sid string, body []byte, wantStatus int, wantCodeSubstr string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := client.Do(req)
	requireNoErr(t, err, "POST response/note")
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != wantStatus {
		t.Fatalf("POST response 期望 %d，实际=%d body=%s", wantStatus, resp.StatusCode, raw)
	}
	if wantCodeSubstr != "" && !strings.Contains(string(raw), wantCodeSubstr) {
		t.Fatalf("POST response 期望含 %q，实际=%s", wantCodeSubstr, raw)
	}
}

func readNextSSEMessageFrame(t *testing.T, br *bufio.Reader, skipKeepalive bool) stdioTestFrame {
	t.Helper()
	for {
		line, err := br.ReadString('\n')
		requireNoErr(t, err, "ReadString SSE")
		if strings.HasPrefix(line, ":") && skipKeepalive {
			continue
		}
		if strings.HasPrefix(line, "data: ") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data: "))
			var f stdioTestFrame
			requireNoErr(t, jsonv2.Unmarshal([]byte(payload), &f), "Unmarshal SSE data")
			return f
		}
	}
}

func expectSSEKeepaliveLine(t *testing.T, br *bufio.Reader) {
	t.Helper()
	for {
		line, err := br.ReadString('\n')
		requireNoErr(t, err, "ReadString keepalive")
		if strings.HasPrefix(line, ": keepalive") {
			return
		}
		if strings.TrimSpace(line) != "" {
			t.Fatalf("期望 : keepalive 注释行，实际收到 %q", line)
		}
	}
}
