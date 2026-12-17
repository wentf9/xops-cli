package mcpruntime_test

import (
	"bufio"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type stdioTestFrame struct {
	JSONRPC string             `json:"jsonrpc"`
	ID      jsontext.Value     `json:"id,omitzero"`
	Method  string             `json:"method,omitzero"`
	Params  jsontext.Value     `json:"params,omitzero"`
	Result  jsontext.Value     `json:"result,omitzero"`
	Error   *protocol.RPCError `json:"error,omitzero"`
}

func (f stdioTestFrame) idString() string {
	return strings.Trim(strings.TrimSpace(string(f.ID)), `"`)
}

func (f stdioTestFrame) parseCallResult(t *testing.T) (protocol.CallToolResult, map[string]any) {
	t.Helper()
	if f.Error != nil {
		t.Fatalf("预期 CallToolResult 但收到 JSON-RPC 错误: %+v", f.Error)
	}
	var res protocol.CallToolResult
	requireNoErr(t, jsonv2.Unmarshal(f.Result, &res), "Unmarshal CallToolResult")
	var body map[string]any
	if len(res.StructuredContent) > 0 {
		requireNoErr(t, jsonv2.Unmarshal(res.StructuredContent, &body), "Unmarshal StructuredContent")
	}
	return res, body
}

func writeStdioJSON(t *testing.T, w io.Writer, obj any) {
	t.Helper()
	raw, err := protocol.MarshalCanonical(obj)
	requireNoErr(t, err, "MarshalCanonical stdio frame")
	_, err = w.Write(append(raw, '\n'))
	requireNoErr(t, err, "write stdio frame")
}

func readStdioFrame(t *testing.T, sc *bufio.Scanner) stdioTestFrame {
	t.Helper()
	if !sc.Scan() {
		t.Fatalf("stdio stdout 提前结束: err=%v", sc.Err())
	}
	var f stdioTestFrame
	requireNoErr(t, jsonv2.Unmarshal(sc.Bytes(), &f), "Unmarshal stdioTestFrame")
	return f
}

func makeHostCreateArgs(t *testing.T, idStr, endpoint string) map[string]any {
	t.Helper()
	hid, err := inventory.ParseHostID(idStr)
	requireNoErr(t, err, "ParseHostID")
	ep, err := netaddr.ParseEndpoint(endpoint)
	requireNoErr(t, err, "ParseEndpoint")
	hObj, err := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	requireNoErr(t, err, "NewHost")
	return map[string]any{"action": "create_host", "host": hObj}
}

func callToolFrameObj(id int64, toolName string, args map[string]any) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  protocol.MethodToolsCall,
		"params":  map[string]any{"name": toolName, "arguments": args},
	}
}

func runStdioPair(t *testing.T, srv *mcpruntime.Server, label string, clientFn func(inW *io.PipeWriter, sc *bufio.Scanner)) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			defer func() {
				_ = outW.Close()
				_ = inR.Close()
			}()
			return srv.ServeStdio(c, inR, outW)
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(_ context.Context) error {
			defer func() {
				_ = inW.Close()
				_ = outR.Close()
			}()
			sc := bufio.NewScanner(outR)
			sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
			clientFn(inW, sc)
			return nil
		})
	})
	requireNoErr(t, err, label)
}

func initStdioSession(t *testing.T, inW io.Writer, sc *bufio.Scanner, id int64, ver string, caps map[string]any, name string) {
	t.Helper()
	writeStdioJSON(t, inW, map[string]any{
		"jsonrpc": "2.0", "id": id, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": ver,
			"capabilities":    caps,
			"clientInfo":      map[string]any{"name": name, "version": "1.0"},
		},
	})
	if f := readStdioFrame(t, sc); f.Error != nil {
		t.Fatalf("initialize(%s) 失败: %+v", ver, f.Error)
	}
}

func TestMCPRuntime_StdioStrictLifecycleAndElicitationDecisions(t *testing.T) {
	defer goleak.VerifyNone(t)
	hostTTY := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	hostTTY.SetPolicy(ports.ApprovalDecisionApproved, "tty-must-never-fire", nil, false)

	rig := newMCPUnitRig(t, mcpUnitOpts{
		profile:   gate.PolicyProfileStrictAgent,
		threshold: security.RiskModerate,
		approver:  hostTTY,
	})
	defer rig.close(t)

	sub, err := rig.bus.SubscribeWithBuffer(64)
	requireNoErr(t, err, "SubscribeWithBuffer bus")
	defer sub.Close()

	runStdioPair(t, rig.srv, "ServeStdio lifecycle & elicitation", func(inW *io.PipeWriter, sc *bufio.Scanner) {
		assertStdioPreInitAndHandshake(t, inW, sc)
		assertStdioApproveAndDuplicateID(t, inW, sc)
		assertStdioDecisionTable(t, inW, sc)
	})

	if hostTTY.PromptCount() != 0 {
		t.Fatalf("MCP Stdio 严禁回落至宿主 TTY 审批通道: PromptCount=%d", hostTTY.PromptCount())
	}
	assertAuditContainsReasonAndCode(t, rig.auditCluster.Entries(), "approved_mcp_elicitation; comment=approved-stdio", "approval_mismatch")
	assertBusSawDiagCode(t, sub, "mcp_orphan_client_response")
	assertStdioProtoVersionMatrix(t)
}

func assertStdioPreInitAndHandshake(t *testing.T, inW io.Writer, sc *bufio.Scanner) {
	t.Helper()
	writeStdioJSON(t, inW, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if f := readStdioFrame(t, sc); f.Error != nil || f.idString() != "1" {
		t.Fatalf("握手前 ping 应成功，实际=%+v", f)
	}
	writeStdioJSON(t, inW, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	if f := readStdioFrame(t, sc); f.Error == nil || f.Error.Code != protocol.CodeInvalidRequest {
		t.Fatalf("握手前 tools/list 期望 -32600，实际=%+v", f)
	}
	initStdioSession(t, inW, sc, 3, protocol.LatestProtocolVersion, map[string]any{"elicitation": map[string]any{"form": map[string]any{}}}, "stdio-elicit")
	writeStdioJSON(t, inW, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	writeStdioJSON(t, inW, map[string]any{"jsonrpc": "2.0", "id": 4, "method": "initialize"})
	if f := readStdioFrame(t, sc); f.Error == nil || f.Error.Code != protocol.CodeInvalidRequest {
		t.Fatalf("重复 initialize 期望 -32600，实际=%+v", f)
	}
	_, _ = io.WriteString(inW, `[{"jsonrpc":"2.0","id":5,"method":"ping"}]`+"\n")
	if f := readStdioFrame(t, sc); f.Error == nil || f.Error.Code != protocol.CodeInvalidRequest {
		t.Fatalf("Batch 数组期望 -32600，实际=%+v", f)
	}
	writeStdioJSON(t, inW, map[string]any{"jsonrpc": "2.0", "id": "xops-elicit-orphan", "result": map[string]any{"action": "decline"}})
}

func assertStdioApproveAndDuplicateID(t *testing.T, inW io.Writer, sc *bufio.Scanner) {
	t.Helper()
	writeStdioJSON(t, inW, callToolFrameObj(10, protocol.ToolNameNodes, makeHostCreateArgs(t, "h-approve-1", "10.0.1.1:22")))
	elicit1 := readStdioFrame(t, sc)
	if elicit1.Method != protocol.MethodElicitationCreate {
		t.Fatalf("期望服务端反向请求 elicitation/create，实际=%+v", elicit1)
	}
	var ep1 protocol.ElicitRequestParams
	requireNoErr(t, protocol.UnmarshalStrict(elicit1.Params, &ep1), "Unmarshal elicit params")
	if ep1.Mode != protocol.ElicitModeForm || !strings.Contains(ep1.Message, "XOps Guardrail Approval Required") || !strings.Contains(ep1.Message, "Digest: sha256:") {
		t.Fatalf("2025-11-25 elicitation 载荷失配: %+v", ep1)
	}
	writeStdioJSON(t, inW, callToolFrameObj(10, protocol.ToolNameNodes, map[string]any{"action": "list_nodes"}))
	if dupResp := readStdioFrame(t, sc); dupResp.Error == nil || dupResp.Error.Code != protocol.CodeInvalidRequest {
		t.Fatalf("重复在途 ID=10 期望 -32600，实际=%+v", dupResp)
	}
	writeStdioJSON(t, inW, map[string]any{
		"jsonrpc": "2.0", "id": elicit1.ID,
		"result": map[string]any{"action": "accept", "content": map[string]any{"confirm": true, "comment": "approved-stdio"}},
	})
	res10, body10 := readStdioFrame(t, sc).parseCallResult(t)
	if res10.IsError || body10["revision"] == "" {
		t.Fatalf("批准后 create_host 应成功: isErr=%v body=%+v", res10.IsError, body10)
	}
}

func assertStdioDecisionTable(t *testing.T, inW io.Writer, sc *bufio.Scanner) {
	t.Helper()
	for _, tc := range []struct {
		reqID    int64
		hostID   string
		reply    func(id jsontext.Value) map[string]any
		wantCode string
	}{
		{11, "h-dec", func(id jsontext.Value) map[string]any {
			return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"action": "decline"}}
		}, "approval_rejected"},
		{12, "h-false", func(id jsontext.Value) map[string]any {
			return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"action": "accept", "content": map[string]any{"confirm": false}}}
		}, "approval_rejected"},
		{13, "h-cancel", func(id jsontext.Value) map[string]any {
			return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"action": "cancel"}}
		}, "approval_canceled"},
		{14, "h-malformed", func(id jsontext.Value) map[string]any {
			return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"action": "accept", "content": map[string]any{}}}
		}, "authorization_denied"},
		{15, "h-rpcerr", func(id jsontext.Value) map[string]any {
			return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32000, "message": "ui failed"}}
		}, "approval_rejected"},
	} {
		writeStdioJSON(t, inW, callToolFrameObj(tc.reqID, protocol.ToolNameNodes, makeHostCreateArgs(t, tc.hostID, "10.0.1.9:22")))
		el := readStdioFrame(t, sc)
		if el.Method != protocol.MethodElicitationCreate {
			t.Fatalf("reqID=%d 期望 elicitation/create，实际=%+v", tc.reqID, el)
		}
		writeStdioJSON(t, inW, tc.reply(el.ID))
		r, b := readStdioFrame(t, sc).parseCallResult(t)
		if !r.IsError || b["code"] != tc.wantCode {
			t.Fatalf("reqID=%d 期望 isError=true code=%q，实际 isErr=%v body=%+v", tc.reqID, tc.wantCode, r.IsError, b)
		}
	}
}

func assertStdioProtoVersionMatrix(t *testing.T) {
	t.Helper()
	assertStdioProtoVersionCase(t, protocol.ProtocolVersion20250618, true)
	assertStdioProtoVersionCase(t, protocol.ProtocolVersion20250326, false)
}

func assertStdioProtoVersionCase(t *testing.T, ver string, expectPush bool) {
	t.Helper()
	rig := newMCPUnitRig(t, mcpUnitOpts{threshold: security.RiskModerate})
	defer rig.close(t)
	runStdioPair(t, rig.srv, "version matrix "+ver, func(inW *io.PipeWriter, sc *bufio.Scanner) {
		initStdioSession(t, inW, sc, 1, ver, map[string]any{"elicitation": map[string]any{}}, "ver-test")
		writeStdioJSON(t, inW, callToolFrameObj(2, protocol.ToolNameNodes, makeHostCreateArgs(t, "h-ver", "10.0.2.1:22")))
		f := readStdioFrame(t, sc)
		if !expectPush {
			r, b := f.parseCallResult(t)
			if !r.IsError || b["code"] != "elicitation_unsupported" {
				t.Fatalf("2025-03-26 期望 elicitation_unsupported，实际=%+v", b)
			}
			return
		}
		if f.Method != protocol.MethodElicitationCreate || strings.Contains(string(f.Params), `"mode"`) {
			t.Fatalf("2025-06-18 期望无 mode 的 elicitation/create，实际=%+v params=%s", f, f.Params)
		}
		writeStdioJSON(t, inW, map[string]any{"jsonrpc": "2.0", "id": f.ID, "result": map[string]any{"action": "decline"}})
		_ = readStdioFrame(t, sc)
	})
}

func TestMCPRuntime_StdioTTLExpiryClientCancelAndGateHalted(t *testing.T) {
	defer goleak.VerifyNone(t)
	var srvRef *mcpruntime.Server
	rig := newMCPUnitRig(t, mcpUnitOpts{
		profile:   gate.PolicyProfileStrictAgent,
		threshold: security.RiskModerate,
		onHalt: func(info gate.HaltInfo) {
			if srvRef != nil {
				srvRef.OnGateHalted(info.Cause())
			}
		},
	})
	srvRef = rig.srv
	defer rig.close(t)

	runStdioPair(t, rig.srv, "Stdio TTL/Cancel/Halted", func(inW *io.PipeWriter, sc *bufio.Scanner) {
		initStdioSession(t, inW, sc, 1, protocol.LatestProtocolVersion, map[string]any{"elicitation": map[string]any{"form": map[string]any{}}}, "cancel-test")
		assertStdioTTLExpiryCase(t, rig.clk, inW, sc)
		assertStdioClientCancelCase(t, rig.auditSink, inW, sc)
		assertStdioGateHaltedCase(t, rig.gate, inW, sc)
	})
}

func assertStdioTTLExpiryCase(t *testing.T, clk *sim.SimClock, inW io.Writer, sc *bufio.Scanner) {
	t.Helper()
	writeStdioJSON(t, inW, callToolFrameObj(10, protocol.ToolNameNodes, makeHostCreateArgs(t, "h-ttl", "10.0.3.1:22")))
	elTTL := readStdioFrame(t, sc)
	if elTTL.Method != protocol.MethodElicitationCreate {
		t.Fatalf("期望 elicitation/create，实际=%+v", elTTL)
	}
	waitCtx, cancelWait := context.WithTimeout(context.Background(), 5*time.Second)
	requireNoErr(t, clk.WaitPending(waitCtx, 2), "WaitPending Stdio TTL+keepalive timers")
	cancelWait()
	clk.Advance(6 * time.Minute)
	assertCancelAndToolCode(t, sc, elTTL.idString(), "10", "approval_expired")
}

func assertStdioClientCancelCase(t *testing.T, auditSink *sim.SimAuditSink, inW io.Writer, sc *bufio.Scanner) {
	t.Helper()
	deniedDone := make(chan struct{}, 1)
	auditSink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterDenied {
			select {
			case deniedDone <- struct{}{}:
			default:
			}
		}
	})
	defer auditSink.SetBoundaryHook(nil)

	writeStdioJSON(t, inW, callToolFrameObj(20, protocol.ToolNameNodes, makeHostCreateArgs(t, "h-cli-cancel", "10.0.3.2:22")))
	elCli := readStdioFrame(t, sc)
	writeStdioJSON(t, inW, map[string]any{
		"jsonrpc": "2.0", "method": protocol.MethodCancelledNote,
		"params": map[string]any{"requestId": 20, "reason": "user closed tab"},
	})
	noteCli := readStdioFrame(t, sc)
	if noteCli.Method != protocol.MethodCancelledNote {
		t.Fatalf("客户端取消期望服务端补发 notifications/cancelled，实际=%+v", noteCli)
	}
	cp, decErr := protocol.DecodeCancelledParams(noteCli.Params)
	if decErr != nil || cp.RequestID.String() != elCli.idString() {
		t.Fatalf("取消通知 requestId 失配: got=%+v want=%q err=%v", cp, elCli.idString(), decErr)
	}
	select {
	case <-deniedDone:
	case <-time.After(5 * time.Second):
		t.Fatal("超时未观测到 id=20 取消请求的拒绝审计完成")
	}
	writeStdioJSON(t, inW, map[string]any{"jsonrpc": "2.0", "id": 21, "method": "ping"})
	if pingResp := readStdioFrame(t, sc); pingResp.idString() != "21" || pingResp.Error != nil {
		t.Fatalf("id=20 响应应被抑制且紧接着收到 ping(21)，实际=%+v", pingResp)
	}
}

func assertStdioGateHaltedCase(t *testing.T, g *gate.Gate, inW io.Writer, sc *bufio.Scanner) {
	t.Helper()
	writeStdioJSON(t, inW, callToolFrameObj(30, protocol.ToolNameNodes, makeHostCreateArgs(t, "h-halt", "10.0.3.3:22")))
	elHalt := readStdioFrame(t, sc)
	g.Halt("audit_post_write", ports.ErrAuditPostWrite)
	assertCancelAndHaltedRPC(t, sc, elHalt.idString(), "30")
}

func assertCancelAndToolCode(t *testing.T, sc *bufio.Scanner, wantCancelID, wantRespID, wantCode string) {
	t.Helper()
	var sawCancel, sawResp bool
	for range 2 {
		f := readStdioFrame(t, sc)
		if f.Method == protocol.MethodCancelledNote {
			cp, err := protocol.DecodeCancelledParams(f.Params)
			requireNoErr(t, err, "DecodeCancelledParams")
			if cp.RequestID.String() != wantCancelID {
				t.Fatalf("取消通知 requestId 失配: got=%q want=%q", cp.RequestID.String(), wantCancelID)
			}
			sawCancel = true
			continue
		}
		if f.idString() == wantRespID {
			r, b := f.parseCallResult(t)
			if !r.IsError || b["code"] != wantCode {
				t.Fatalf("resp(%s) 期望 code=%q，实际 isErr=%v body=%+v", wantRespID, wantCode, r.IsError, b)
			}
			sawResp = true
		}
	}
	if !sawCancel || !sawResp {
		t.Fatalf("期望同时收到取消通知与响应: sawCancel=%v sawResp=%v", sawCancel, sawResp)
	}
}

func assertCancelAndHaltedRPC(t *testing.T, sc *bufio.Scanner, wantCancelID, wantRespID string) {
	t.Helper()
	var sawCancel, sawHalted bool
	for range 2 {
		f := readStdioFrame(t, sc)
		if f.Method == protocol.MethodCancelledNote {
			cp, err := protocol.DecodeCancelledParams(f.Params)
			requireNoErr(t, err, "DecodeCancelledParams(halt)")
			if cp.RequestID.String() == wantCancelID {
				sawCancel = true
			}
			continue
		}
		if f.idString() == wantRespID && f.Error != nil && f.Error.Code == protocol.CodeGateHalted {
			sawHalted = true
		}
	}
	if !sawCancel || !sawHalted {
		t.Fatalf("Halted 期望收到取消通知与 -32001: sawCancel=%v sawHalted=%v", sawCancel, sawHalted)
	}
}

func TestMCPRuntime_Stdio32ConcurrentZeroDeadlockAndHalfCloseEOF(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertStdio32WayNoDeadlockAndBusy(t)
	assertStdioHalfCloseEOFDrainsNonApproval(t)
}

func assertStdio32WayNoDeadlockAndBusy(t *testing.T) {
	t.Helper()
	rig := newMCPUnitRig(t, mcpUnitOpts{
		threshold:          security.RiskModerate,
		maxStdioRequests:   32,
		maxQueuedApprovals: 32,
	})
	defer rig.close(t)

	runStdioPair(t, rig.srv, "32-way concurrent stdio mux", func(inW *io.PipeWriter, sc *bufio.Scanner) {
		initStdioSession(t, inW, sc, 1, protocol.LatestProtocolVersion, map[string]any{"elicitation": map[string]any{"form": map[string]any{}}}, "mux-32")
		driveStdio32ConcurrentClient(t, inW, sc)
	})
}

func driveStdio32ConcurrentClient(t *testing.T, inW io.Writer, sc *bufio.Scanner) {
	t.Helper()
	sendCh := make(chan any, 64)
	err := conc.RunWait(context.Background(), func(_ context.Context, cn *conc.Nursery) error {
		if cErr := cn.Go(func(context.Context) error {
			for msg := range sendCh {
				writeStdioJSON(t, inW, msg)
			}
			return nil
		}); cErr != nil {
			return cErr
		}
		defer close(sendCh)
		for i := 1; i <= 32; i++ {
			sendCh <- callToolFrameObj(int64(100+i), protocol.ToolNameNodes, makeHostCreateArgs(t, fmt.Sprintf("h-c-%02d", i), fmt.Sprintf("10.1.0.%d:22", i)))
		}
		sendCh <- callToolFrameObj(133, protocol.ToolNameNodes, map[string]any{"action": "list_nodes"})
		drainStdio32Responses(t, sc, sendCh)
		return nil
	})
	requireNoErr(t, err, "driveStdio32ConcurrentClient")
}

func drainStdio32Responses(t *testing.T, sc *bufio.Scanner, sendCh chan<- any) {
	t.Helper()
	var gotBusy bool
	completed := make(map[string]bool, 32)
	for len(completed) < 32 || !gotBusy {
		f := readStdioFrame(t, sc)
		if f.Method == protocol.MethodElicitationCreate {
			sendCh <- map[string]any{"jsonrpc": "2.0", "id": f.ID, "result": map[string]any{"action": "decline"}}
			continue
		}
		if f.idString() == "133" {
			assertStdioServerBusyFrame(t, f)
			gotBusy = true
			continue
		}
		assertStdioRejectedFrame(t, f)
		completed[f.idString()] = true
	}
}

func assertStdioServerBusyFrame(t *testing.T, f stdioTestFrame) {
	t.Helper()
	if f.Error == nil || f.Error.Code != protocol.CodeServerBusy {
		t.Fatalf("第 33 路请求期望 -32006 server_busy，实际=%+v", f)
	}
}

func assertStdioRejectedFrame(t *testing.T, f stdioTestFrame) {
	t.Helper()
	r, b := f.parseCallResult(t)
	if !r.IsError || b["code"] != "approval_rejected" {
		t.Fatalf("并发请求 %s 期望 approval_rejected，实际=%+v", f.idString(), b)
	}
}

func assertStdioHalfCloseEOFDrainsNonApproval(t *testing.T) {
	t.Helper()
	rig := newMCPUnitRig(t, mcpUnitOpts{threshold: security.RiskModerate})
	defer rig.close(t)

	runStdioPair(t, rig.srv, "stdio half-close EOF", func(inW *io.PipeWriter, sc *bufio.Scanner) {
		initStdioSession(t, inW, sc, 1, protocol.LatestProtocolVersion, map[string]any{"elicitation": map[string]any{"form": map[string]any{}}}, "eof-test")
		writeStdioJSON(t, inW, callToolFrameObj(201, protocol.ToolNameNodes, makeHostCreateArgs(t, "h-eof", "10.0.4.1:22")))
		if el := readStdioFrame(t, sc); el.Method != protocol.MethodElicitationCreate {
			t.Fatalf("期望 elicitation/create，实际=%+v", el)
		}
		writeStdioJSON(t, inW, callToolFrameObj(202, protocol.ToolNameNodes, map[string]any{"action": "list_nodes"}))
		_ = inW.Close()
		assertStdioHalfCloseOutputs(t, sc)
	})
}

func assertStdioHalfCloseOutputs(t *testing.T, sc *bufio.Scanner) {
	t.Helper()
	var saw201Denied, saw202OK bool
	for sc.Scan() {
		var f stdioTestFrame
		requireNoErr(t, jsonv2.Unmarshal(sc.Bytes(), &f), "unmarshal post-eof frame")
		if f.Method == protocol.MethodCancelledNote {
			continue
		}
		switch f.idString() {
		case "201":
			r, b := f.parseCallResult(t)
			saw201Denied = saw201Denied || (r.IsError && b["code"] == "elicitation_unsupported")
		case "202":
			r, _ := f.parseCallResult(t)
			saw202OK = saw202OK || !r.IsError
		}
	}
	if !saw201Denied || !saw202OK {
		t.Fatalf("半关闭 stdin EOF 期望审批任务立返失败且无审批只读任务写完: saw201=%v saw202=%v", saw201Denied, saw202OK)
	}
}

func assertAuditContainsReasonAndCode(t *testing.T, entries []ports.AuditEntry, wantReason, wantErrCode string) {
	t.Helper()
	var sawReason, sawCode bool
	for _, e := range entries {
		if strings.Contains(e.Reason(), wantReason) {
			sawReason = true
		}
		if e.ErrorCode() == wantErrCode {
			sawCode = true
		}
	}
	if !sawReason || !sawCode {
		t.Fatalf("审计记录缺少预期原因/错误码: sawReason(%q)=%v sawCode(%q)=%v", wantReason, sawReason, wantErrCode, sawCode)
	}
}

func assertBusSawDiagCode(t *testing.T, sub *events.SystemSubscription, wantCode string) {
	t.Helper()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		ev, ok, err := sub.Next(ctx)
		cancel()
		if err != nil || !ok {
			t.Fatalf("未在事件总线观测到诊断事件 %q (ok=%v err=%v)", wantCode, ok, err)
		}
		if d, isDiag := ev.(*events.DiagnosticEvent); isDiag && d.Code() == wantCode {
			return
		}
	}
}
