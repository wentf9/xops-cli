package engine_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type engineSSEFrame struct {
	JSONRPC string             `json:"jsonrpc"`
	ID      jsontext.Value     `json:"id,omitzero"`
	Method  string             `json:"method,omitzero"`
	Params  jsontext.Value     `json:"params,omitzero"`
	Result  jsontext.Value     `json:"result,omitzero"`
	Error   *protocol.RPCError `json:"error,omitzero"`
}

func (f engineSSEFrame) idString() string {
	return strings.Trim(strings.TrimSpace(string(f.ID)), `"`)
}

func (f engineSSEFrame) callResult(t *testing.T) (protocol.CallToolResult, map[string]any) {
	t.Helper()
	if f.Error != nil {
		t.Fatalf("预期 CallToolResult，实际 JSON-RPC 错误: %+v", f.Error)
	}
	var res protocol.CallToolResult
	if err := jsonv2.Unmarshal(f.Result, &res); err != nil {
		t.Fatalf("Unmarshal CallToolResult: %v", err)
	}
	var body map[string]any
	if len(res.StructuredContent) > 0 {
		if err := jsonv2.Unmarshal(res.StructuredContent, &body); err != nil {
			t.Fatalf("Unmarshal StructuredContent: %v", err)
		}
	}
	return res, body
}

func TestEngineMCP_Phase4ElicitationTOCTOUTransferIsolationAndHalted(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertEngineCrossSessionTransferIsolation(t)
	assertEngineRound2TOCTOUAndDeclineAntiOracle(t)
	assertEngineAuditPostWriteHaltedCascadesMCP(t)
}

func doEngineTransferReq(t *testing.T, client *http.Client, method, urlStr, sid string, body []byte) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, urlStr, r)
	if err != nil {
		t.Fatalf("%s %s NewRequest: %v", method, urlStr, err)
	}
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s Do: %v", method, urlStr, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, raw
}

func assertEngineCrossSessionTransferIsolation(t *testing.T) {
	t.Helper()
	rig, srv := newEngineMCPRig(t, security.RiskModerate, false, 4096)
	defer rig.close(t)

	withEngineHTTPServer(t, srv, func(client *http.Client, baseURL string) {
		sidA := mustInitEngineElicitSession(t, client, baseURL)
		sidB := mustInitEngineElicitSession(t, client, baseURL)

		payload := []byte("cross-session-isolated-transfer-payload-2026")
		wantDig := security.DigestBytes(payload).String()

		upBody := callEngineHTTPToolApprovedSSE(t, client, baseURL, sidA, 10, protocol.ToolNameTransfer, map[string]any{
			"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload",
			"remote_path": "/stream/iso.bin", "total_bytes": len(payload), "expected_digest": wantDig,
		})
		tidUp := upBody["transfer_id"].(string)
		tokUp, _ := upBody["handle_token"].(string)
		assertCrossSessionJSONRPCUploadBlocked(t, client, baseURL, sidB, tidUp, tokUp)
		upURL := baseURL + "/transfers/" + tidUp + "/stream?commit=true"
		if st, raw := doEngineTransferReq(t, client, http.MethodPut, upURL, sidB, payload); st != http.StatusForbidden || !strings.Contains(string(raw), `"session_mismatch"`) {
			t.Fatalf("跨会话 PUT 期望 403 session_mismatch，实际 status=%d body=%s", st, raw)
		}
		if st, raw := doEngineTransferReq(t, client, http.MethodPut, upURL, sidA, payload); st != http.StatusOK || !strings.Contains(string(raw), `"committed":true`) {
			t.Fatalf("归属会话 PUT 失败: status=%d body=%s", st, raw)
		}

		dlBody := postEngineHTTPMCPTool(t, client, baseURL, sidA, 11, protocol.ToolNameTransfer, map[string]any{
			"action": "start", "target": "ops@10.20.0.1:22", "direction": "download",
			"remote_path": "/stream/iso.bin", "local_dest": "iso-dl/iso.bin", "total_bytes": len(payload),
		})
		tidDl := dlBody["transfer_id"].(string)
		assertEngineJSONRPCTransferDenied(t, client, baseURL, sidB, 117, map[string]any{
			"action": "pull", "transfer_id": tidDl, "max_chunk_bytes": 1024,
		})
		dlURL := baseURL + "/transfers/" + tidDl + "/stream"
		if st, raw := doEngineTransferReq(t, client, http.MethodGet, dlURL, sidB, nil); st != http.StatusForbidden || !strings.Contains(string(raw), `"session_mismatch"`) {
			t.Fatalf("跨会话 GET 期望 403 session_mismatch，实际 status=%d body=%s", st, raw)
		}
		if st, gotBytes := doEngineTransferReq(t, client, http.MethodGet, dlURL, sidA, nil); st != http.StatusOK || !bytes.Equal(gotBytes, payload) {
			t.Fatalf("归属会话 GET 失配: status=%d got=%q", st, gotBytes)
		}
	})
}

func assertCrossSessionJSONRPCUploadBlocked(t *testing.T, client *http.Client, baseURL, sidB, tidUp, tokUp string) {
	t.Helper()
	cases := []map[string]any{
		{"action": "inspect", "transfer_id": tidUp},
		{"action": "inspect", "handle_token": tokUp},
		{"action": "chunk", "transfer_id": tidUp, "offset": 0, "data_b64": base64.StdEncoding.EncodeToString([]byte("evil"))},
		{"action": "commit", "transfer_id": tidUp},
		{"action": "abort", "transfer_id": tidUp, "reason": "cross-session-hijack"},
		{"action": "resume", "target": "ops@10.20.0.1:22", "transfer_id": tidUp},
	}
	for i, args := range cases {
		assertEngineJSONRPCTransferDenied(t, client, baseURL, sidB, int64(110+i), args)
	}
}

func assertEngineJSONRPCTransferDenied(t *testing.T, client *http.Client, baseURL, sid string, reqID int64, args map[string]any) {
	t.Helper()
	raw, _ := protocol.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0", "id": reqID, "method": protocol.MethodToolsCall,
		"params": map[string]any{"name": protocol.ToolNameTransfer, "arguments": args},
	})
	req, err := http.NewRequest(http.MethodPost, baseURL+"/mcp", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("NewRequest cross-session transfer: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do cross-session transfer(%v): %v", args["action"], err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cross-session JSON-RPC transfer(%v) 期望 HTTP 200 ToolError，实际 status=%d body=%s", args["action"], resp.StatusCode, bodyBytes)
	}
	var f engineSSEFrame
	if err := jsonv2.Unmarshal(bodyBytes, &f); err != nil {
		t.Fatalf("Unmarshal cross-session transfer(%v): %v", args["action"], err)
	}
	res, body := f.callResult(t)
	if !res.IsError || body["code"] != "authorization_denied" {
		t.Fatalf("跨会话 JSON-RPC transfer(%v) 期望 isError=true authorization_denied，实际 isErr=%v body=%+v", args["action"], res.IsError, body)
	}
}

func assertEngineRound2TOCTOUAndDeclineAntiOracle(t *testing.T) {
	t.Helper()
	rig, srv := newEngineMCPRig(t, security.RiskModerate, false, 4096)
	defer rig.close(t)

	ctx := context.Background()
	etcDir, _ := pathalg.ParseRemotePath("/etc")
	_ = rig.remoteFS.MkdirAll(ctx, etcDir, 0o755)
	appConf, _ := pathalg.ParseRemotePath("/etc/app.conf")
	shadowPath, _ := pathalg.ParseRemotePath("/etc/shadow")
	linkPath, _ := pathalg.ParseRemotePath("/work/link")
	seedRemoteFile(t, ctx, rig.remoteFS, appConf, "original-app")
	seedRemoteFile(t, ctx, rig.remoteFS, shadowPath, "original-shadow")

	withEngineHTTPServer(t, srv, func(client *http.Client, baseURL string) {
		sid := mustInitEngineElicitSession(t, client, baseURL)
		assertEngineRound2TOCTOUAccept(t, ctx, rig, client, baseURL, sid, linkPath, shadowPath)
		assertEngineRound2TOCTOUDecline(t, rig, client, baseURL, sid, linkPath)
	})
}

func assertEngineRound2TOCTOUAccept(t *testing.T, ctx context.Context, rig *fullSimRig, client *http.Client, baseURL, sid string, linkPath, shadowPath pathalg.RemotePath) {
	t.Helper()
	mustPutRemoteSymlink(t, rig.remoteFS, linkPath, "/etc/app.conf")
	resp, br, el := startEngineHTTPSSETool(t, client, baseURL, sid, 20, protocol.ToolNameFile, map[string]any{
		"action": "write", "target": "ops@10.20.0.1:22", "path": "/work/link", "content": "pwned",
	})
	defer func() { _ = resp.Body.Close() }()
	var ep protocol.ElicitRequestParams
	if err := protocol.UnmarshalStrict(el.Params, &ep); err != nil {
		t.Fatalf("Unmarshal elicit params: %v", err)
	}
	if !strings.Contains(ep.Message, "[SCOPE ESCALATED:") || !strings.Contains(ep.Message, "/etc/app.conf") {
		t.Fatalf("Round-1 升级提示应含 SCOPE ESCALATED 与 /etc/app.conf:\n%s", ep.Message)
	}
	mustPutRemoteSymlink(t, rig.remoteFS, linkPath, "/etc/shadow")
	postEngineElicitReply(t, client, baseURL, sid, el.ID, map[string]any{
		"action": "accept", "content": map[string]any{"confirm": true},
	})
	res, body := readEngineSSEFrame(t, br).callResult(t)
	if !res.IsError || body["code"] != "scope_escalated" {
		t.Fatalf("Round-2 TOCTOU 期望 scope_escalated，实际 isErr=%v body=%+v", res.IsError, body)
	}
	if gotShadow := readRemoteFileContent(t, ctx, rig.remoteFS, shadowPath); gotShadow != "original-shadow" {
		t.Fatalf("/etc/shadow 绝不得被篡改，实际=%q", gotShadow)
	}
}

func assertEngineRound2TOCTOUDecline(t *testing.T, rig *fullSimRig, client *http.Client, baseURL, sid string, linkPath pathalg.RemotePath) {
	t.Helper()
	mustPutRemoteSymlink(t, rig.remoteFS, linkPath, "/etc/app.conf")
	resp, br, el := startEngineHTTPSSETool(t, client, baseURL, sid, 21, protocol.ToolNameFile, map[string]any{
		"action": "write", "target": "ops@10.20.0.1:22", "path": "/work/link", "content": "pwned-2",
	})
	defer func() { _ = resp.Body.Close() }()
	mustPutRemoteSymlink(t, rig.remoteFS, linkPath, "/etc/shadow")
	postEngineElicitReply(t, client, baseURL, sid, el.ID, map[string]any{"action": "decline"})
	res, body := readEngineSSEFrame(t, br).callResult(t)
	if !res.IsError || body["code"] != "approval_rejected" {
		t.Fatalf("decline 反预言机期望 approval_rejected（而非 scope_escalated），实际 isErr=%v body=%+v", res.IsError, body)
	}
}

func mustPutRemoteSymlink(t *testing.T, rfs *sim.SimRemoteFS, linkPath pathalg.RemotePath, target string) {
	t.Helper()
	if err := rfs.PutSymlink(linkPath, target); err != nil {
		t.Fatalf("PutSymlink(%s -> %s): %v", linkPath, target, err)
	}
}

func assertEngineAuditPostWriteHaltedCascadesMCP(t *testing.T) {
	t.Helper()
	rig, srv := newEngineMCPRig(t, security.RiskModerate, false, 4096)
	defer rig.close(t)

	withEngineHTTPServer(t, srv, func(client *http.Client, baseURL string) {
		sid := mustInitEngineElicitSession(t, client, baseURL)
		resp, br, el := startEngineHTTPSSETool(t, client, baseURL, sid, 30, protocol.ToolNameFile, map[string]any{
			"action": "write", "target": "ops@10.20.0.1:22", "path": "/work/halt-target.txt", "content": "x",
		})
		defer func() { _ = resp.Body.Close() }()

		rig.auditSink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
			if b == sim.AuditBoundaryAfterAuthorized {
				rig.auditClust.SetENOSPC(true)
			}
		})
		roRaw, _ := protocol.MarshalCanonical(map[string]any{
			"jsonrpc": "2.0", "id": 31, "method": "tools/call",
			"params": map[string]any{"name": protocol.ToolNameNodes, "arguments": map[string]any{"action": "list_nodes"}},
		})
		roReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", bytes.NewReader(roRaw))
		roReq.Header.Set("Content-Type", "application/json")
		roReq.Header.Set("Mcp-Session-Id", sid)
		roResp, err := client.Do(roReq)
		if err != nil {
			t.Fatalf("trigger halt POST: %v", err)
		}
		_, _ = io.Copy(io.Discard, roResp.Body)
		_ = roResp.Body.Close()
		rig.auditSink.SetBoundaryHook(nil)
		rig.auditClust.SetENOSPC(false)

		if !rig.eng.IsHalted() {
			t.Fatal("AuditPostWriteError 后 Engine 必须进入不可逆 Halted 状态")
		}
		fCancel := readEngineSSEFrame(t, br)
		fHalt := readEngineSSEFrame(t, br)
		if fCancel.Method != protocol.MethodCancelledNote {
			t.Fatalf("Engine Halted 级联期望 notifications/cancelled，实际=%+v", fCancel)
		}
		if cp, err := protocol.DecodeCancelledParams(fCancel.Params); err != nil || cp.RequestID.String() != el.idString() {
			t.Fatalf("Engine Halted 取消通知 requestId 失配: got=%+v want=%q err=%v", cp, el.idString(), err)
		}
		if fHalt.Error == nil || fHalt.Error.Code != protocol.CodeGateHalted {
			t.Fatalf("Engine Halted 级联期望尾帧 -32001 gate_halted，实际=%+v", fHalt)
		}
	})
}

func withEngineHTTPServer(t *testing.T, srv interface {
	ServeHTTPListener(context.Context, net.Listener) error
	Close(context.Context) error
}, fn func(client *http.Client, baseURL string)) {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	baseURL := "http://" + ln.Addr().String()
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	srvCtx, stopSrv := context.WithCancel(context.Background())
	defer stopSrv()
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(_ context.Context) error { return srv.ServeHTTPListener(srvCtx, ln) }); gErr != nil {
			return gErr
		}
		return n.Go(func(_ context.Context) error {
			defer func() { _ = srv.Close(context.Background()) }()
			fn(client, baseURL)
			return nil
		})
	})
	if runErr != nil {
		t.Fatalf("withEngineHTTPServer: %v", runErr)
	}
}

func mustInitEngineElicitSession(t *testing.T, client *http.Client, baseURL string) string {
	t.Helper()
	req, _ := http.NewRequest(
		http.MethodPost,
		baseURL+"/mcp",
		strings.NewReader(
			`{"jsonrpc":"2.0","id":1,"method":"initialize",`+
				`"params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"form":{}}},"clientInfo":{"name":"engine-elicit","version":"1.0"}}}`,
		),
	)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	sid := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != http.StatusOK || sid == "" {
		t.Fatalf("init failed: status=%d sid=%q", resp.StatusCode, sid)
	}
	return sid
}

func startEngineHTTPSSETool(t *testing.T, client *http.Client, baseURL, sid string, reqID int64, tool string, args map[string]any) (*http.Response, *bufio.Reader, engineSSEFrame) {
	t.Helper()
	raw, _ := protocol.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0", "id": reqID, "method": protocol.MethodToolsCall,
		"params": map[string]any{"name": tool, "arguments": args},
	})
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("startEngineHTTPSSETool: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		rawBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("期望惰性升级 text/event-stream，实际 status=%d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), rawBody)
	}
	br := bufio.NewReader(resp.Body)
	el := readEngineSSEFrame(t, br)
	if el.Method != protocol.MethodElicitationCreate {
		_ = resp.Body.Close()
		t.Fatalf("期望 elicitation/create，实际=%+v", el)
	}
	return resp, br, el
}

func callEngineHTTPToolApprovedSSE(t *testing.T, client *http.Client, baseURL, sid string, reqID int64, tool string, args map[string]any) map[string]any {
	t.Helper()
	resp, br, el := startEngineHTTPSSETool(t, client, baseURL, sid, reqID, tool, args)
	defer func() { _ = resp.Body.Close() }()
	postEngineElicitReply(t, client, baseURL, sid, el.ID, map[string]any{
		"action": "accept", "content": map[string]any{"confirm": true, "comment": "engine-e2e-ok"},
	})
	res, body := readEngineSSEFrame(t, br).callResult(t)
	if res.IsError {
		t.Fatalf("审批通过后工具调用失败: %+v", body)
	}
	return body
}

func postEngineElicitReply(t *testing.T, client *http.Client, baseURL, sid string, rpcID jsontext.Value, result any) {
	t.Helper()
	raw, _ := protocol.MarshalCanonical(map[string]any{"jsonrpc": "2.0", "id": rpcID, "result": result})
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("postEngineElicitReply: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("elicit reply 期望 202 Accepted，实际=%d body=%s", resp.StatusCode, body)
	}
}

func readEngineSSEFrame(t *testing.T, br *bufio.Reader) engineSSEFrame {
	t.Helper()
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("ReadString SSE: %v", err)
		}
		if strings.HasPrefix(line, "data: ") {
			var f engineSSEFrame
			if err := jsonv2.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data: "))), &f); err != nil {
				t.Fatalf("Unmarshal SSE frame: %v", err)
			}
			return f
		}
	}
}

func seedRemoteFile(t *testing.T, ctx context.Context, rfs *sim.SimRemoteFS, p pathalg.RemotePath, content string) {
	t.Helper()
	spec, err := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644})
	if err != nil {
		t.Fatalf("NewRemoteWriteSpec: %v", err)
	}
	if _, err := rfs.WriteFileAtomic(ctx, p, spec, strings.NewReader(content)); err != nil {
		t.Fatalf("WriteFileAtomic(%s): %v", p, err)
	}
}

func readRemoteFileContent(t *testing.T, ctx context.Context, rfs *sim.SimRemoteFS, p pathalg.RemotePath) string {
	t.Helper()
	limits, _ := ports.NewReadLimits(1 << 20)
	var out []byte
	if err := rfs.WithReadFile(ctx, p, limits, func(r io.Reader, _ int64) error {
		var err error
		out, err = io.ReadAll(r)
		return err
	}); err != nil {
		t.Fatalf("WithReadFile(%s): %v", p, err)
	}
	return string(out)
}
