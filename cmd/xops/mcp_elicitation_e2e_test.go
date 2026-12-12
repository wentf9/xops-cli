package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
)

type cmdMCPWireFrame struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      jsontext.Value `json:"id,omitzero"`
	Method  string         `json:"method,omitzero"`
	Params  jsontext.Value `json:"params,omitzero"`
	Result  jsontext.Value `json:"result,omitzero"`
	Error   jsontext.Value `json:"error,omitzero"`
}

func TestMCPElicitationE2E_ConfigRejectsRemovedNoElicitFallback(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, val := range []string{"challenge", "deny"} {
		t.Run("fallback_"+val, func(t *testing.T) {
			_, xopsHome := setupIsolatedRootEnv(t)
			policyBlock := "policy:\n  guardrail:\n    no_elicit_fallback: " + val + "\n"
			writeConfigYAML(t, xopsHome, buildMCPPolicyDefaultNodeYAML(policyBlock))
			ctx := context.Background()

			if _, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard); !errors.Is(err, ports.ErrCorruptData) {
				t.Fatalf("wireRuntime(no_elicit_fallback=%s) 期望 ports.ErrCorruptData，实际=%v", val, err)
			}
			var outBuf, errBuf bytes.Buffer
			code := runProcessWithContext(ctx, []string{"mcp", "--transport", "stdio"}, strings.NewReader(""), &outBuf, &errBuf)
			if code == 0 || !strings.Contains(errBuf.String(), "no_elicit_fallback") {
				t.Fatalf("CLI mcp 启动加载 no_elicit_fallback=%s 必须非零退出并报错: code=%d stderr=%q", val, code, errBuf.String())
			}
			assertZeroRemainingLocks(t, xopsHome)
		})
	}
}

func TestMCPElicitationE2E_CompositionRootIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, xopsHome := setupIsolatedRootEnv(t)
	writeConfigYAML(t, xopsHome, buildMCPPolicyDefaultNodeYAML(""))
	ctx := context.Background()

	mcpRT, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	if mcpRT.engineCfg.Security.Approver != nil || mcpRT.engineCfg.Runtime.Interaction != nil ||
		mcpRT.engineCfg.Runtime.OperatorReadFS != nil || mcpRT.engineCfg.Runtime.Terminal != nil ||
		mcpRT.engineCfg.Storage.AllowAdHocRules || !mcpRT.engineCfg.Security.DisallowForwardAgent ||
		!mcpRT.engineCfg.Security.DisallowForwardX11 || mcpRT.engineCfg.Network.X11Forward != nil {
		_ = mcpRT.Close(ctx)
		t.Fatalf("runtimeModeMCP 沙箱装配违例: approver=%v interaction=%v opFS=%v term=%v adhoc=%v disallowFA=%v disallowX11=%v x11=%v",
			mcpRT.engineCfg.Security.Approver != nil, mcpRT.engineCfg.Runtime.Interaction != nil,
			mcpRT.engineCfg.Runtime.OperatorReadFS != nil, mcpRT.engineCfg.Runtime.Terminal != nil,
			mcpRT.engineCfg.Storage.AllowAdHocRules, mcpRT.engineCfg.Security.DisallowForwardAgent,
			mcpRT.engineCfg.Security.DisallowForwardX11, mcpRT.engineCfg.Network.X11Forward != nil)
	}
	if err := mcpRT.Close(ctx); err != nil {
		t.Fatalf("mcpRT.Close: %v", err)
	}

	cliRT, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI): %v", err)
	}
	if cliRT.engineCfg.Security.Approver == nil || cliRT.engineCfg.Runtime.Interaction == nil ||
		cliRT.engineCfg.Runtime.OperatorReadFS == nil || cliRT.engineCfg.Network.X11Forward == nil || !cliRT.engineCfg.Storage.AllowAdHocRules {
		_ = cliRT.Close(ctx)
		t.Fatalf("runtimeModeCLI 必须显式装配 Approver/Interaction/OperatorReadFS/X11Forward/AllowAdHocRules: approver=%v interaction=%v opFS=%v x11=%v adhoc=%v",
			cliRT.engineCfg.Security.Approver != nil, cliRT.engineCfg.Runtime.Interaction != nil,
			cliRT.engineCfg.Runtime.OperatorReadFS != nil, cliRT.engineCfg.Network.X11Forward != nil, cliRT.engineCfg.Storage.AllowAdHocRules)
	}
	if cliRT.engineCfg.Security.Profile != engine.PolicyProfileDirectOperator {
		_ = cliRT.Close(ctx)
		t.Fatalf("runtimeModeCLI 期望 DirectOperator，实际=%v", cliRT.engineCfg.Security.Profile)
	}
	if err := cliRT.Close(ctx); err != nil {
		t.Fatalf("cliRT.Close: %v", err)
	}
	assertZeroRemainingLocks(t, xopsHome)
}

func TestMCPElicitationE2E_StdioAndHTTPApproveDeclineCancelAudit(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("stdio_pipe_elicitation_and_audit", testMCPElicitationStdioPipeE2E)
	t.Run("loopback_http_sse_elicitation_and_audit", testMCPElicitationLoopbackHTTPE2E)
}

func testMCPElicitationStdioPipeE2E(t *testing.T) {
	_, xopsHome := setupIsolatedRootEnv(t)
	writeConfigYAML(t, xopsHome, "version: 2\npolicy:\n  guardrail:\n    approval_threshold: moderate\n")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer
	exitCode := -1

	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			defer func() {
				_ = outW.Close()
				_ = inR.Close()
			}()
			exitCode = runProcessWithContext(c, []string{"mcp", "--transport", "stdio"}, inR, outW, &errBuf)
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(_ context.Context) error {
			defer func() {
				_ = inW.Close()
				_ = outR.Close()
			}()
			sc := bufio.NewScanner(outR)
			sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
			driveCmdStdioElicitationSession(t, inW, sc)
			return nil
		})
	})
	if runErr != nil || exitCode != 0 {
		t.Fatalf("Stdio MCP E2E 异常退出: err=%v exitCode=%d stderr=%q", runErr, exitCode, errBuf.String())
	}
	assertDiskAuditElicitationRecords(t, xopsHome, `approved_mcp_elicitation; comment=ok\x1b[31m by alice`)
	assertZeroRemainingLocks(t, xopsHome)
}

func driveCmdStdioElicitationSession(t *testing.T, inW io.Writer, sc *bufio.Scanner) {
	t.Helper()
	writeCmdJSONLine(t, inW, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{"elicitation": map[string]any{"form": map[string]any{}}},
			"clientInfo":      map[string]any{"name": "cmd-stdio-e2e", "version": "1.0"},
		},
	})
	if initF := readCmdJSONLine(t, sc); len(initF.Error) != 0 {
		t.Fatalf("Stdio initialize 失败: %s", initF.Error)
	}
	writeCmdJSONLine(t, inW, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})

	assertCmdStdioHostElicit(t, inW, sc, 10, "h-stdio-ok", "10.30.0.1:22",
		map[string]any{"action": "accept", "content": map[string]any{"confirm": true, "comment": "ok\x1b[31m by alice"}},
		false, "")
	assertCmdStdioHostElicit(t, inW, sc, 11, "h-stdio-dec", "10.30.0.2:22",
		map[string]any{"action": "decline"}, true, "approval_rejected")
	assertCmdStdioHostElicit(t, inW, sc, 12, "h-stdio-can", "10.30.0.3:22",
		map[string]any{"action": "cancel"}, true, "approval_canceled")

	writeCmdJSONLine(t, inW, map[string]any{
		"jsonrpc": "2.0", "id": 13, "method": "tools/call",
		"params": map[string]any{"name": "nodes", "arguments": map[string]any{"action": "list_hosts"}},
	})
	listF := readCmdJSONLine(t, sc)
	assertHostListContainsOnly(t, string(listF.Result), "h-stdio-ok", []string{"h-stdio-dec", "h-stdio-can"})
}

func assertCmdStdioHostElicit(t *testing.T, inW io.Writer, sc *bufio.Scanner, reqID int64, hostID, endpoint string, elicitResult map[string]any, wantErr bool, wantCode string) {
	t.Helper()
	writeCmdJSONLine(t, inW, cmdCreateHostToolCall(reqID, hostID, endpoint))
	el := readCmdJSONLine(t, sc)
	if el.Method != "elicitation/create" {
		t.Fatalf("req=%d 期望反向 elicitation/create，实际=%+v", reqID, el)
	}
	writeCmdJSONLine(t, inW, map[string]any{"jsonrpc": "2.0", "id": el.ID, "result": elicitResult})
	fin := readCmdJSONLine(t, sc)
	assertCmdToolCallOutcome(t, fin, wantErr, wantCode)
}

func testMCPElicitationLoopbackHTTPE2E(t *testing.T) {
	_, xopsHome := setupIsolatedRootEnv(t)
	writeConfigYAML(t, xopsHome, "version: 2\npolicy:\n  guardrail:\n    approval_threshold: moderate\n")
	listenAddr := reserveEphemeralLoopbackAddr(t)
	baseURL := "http://" + listenAddr

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stdout := newSignalLineWriter("")
	stderr := newSignalLineWriter("xops-mcp: ready transport=http")
	exitCode := -1

	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			exitCode = runProcessWithContext(runCtx, []string{"mcp", "--transport", "http", "--listen", listenAddr}, strings.NewReader(""), stdout, stderr)
			return nil
		}); gErr != nil {
			return gErr
		}
		if wErr := waitSignalWithTimeout(stderr.readyCh, 10*time.Second); wErr != nil {
			cancel()
			return wErr
		}
		defer cancel()
		driveCmdHTTPElicitationSession(t, baseURL)
		return nil
	})
	if runErr != nil || exitCode != 0 {
		t.Fatalf("HTTP MCP E2E 异常退出: err=%v exitCode=%d stdout=%q stderr=%q", runErr, exitCode, stdout.String(), stderr.String())
	}
	assertDiskAuditElicitationRecords(t, xopsHome, `approved_mcp_elicitation; comment=http\x1b[32m approved`)
	assertZeroRemainingLocks(t, xopsHome)
}

func driveCmdHTTPElicitationSession(t *testing.T, baseURL string) {
	t.Helper()
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	if err := waitHealthzOK(client, baseURL+"/healthz"); err != nil {
		t.Fatalf("waitHealthzOK: %v", err)
	}
	sid := initCmdHTTPElicitSession(t, client, baseURL)

	assertCmdHTTPHostElicit(t, client, baseURL, sid, 20, "h-http-ok", "10.31.0.1:22",
		map[string]any{"action": "accept", "content": map[string]any{"confirm": true, "comment": "http\x1b[32m approved"}},
		false, "")
	assertCmdHTTPHostElicit(t, client, baseURL, sid, 21, "h-http-dec", "10.31.0.2:22",
		map[string]any{"action": "decline"}, true, "approval_rejected")
	assertCmdHTTPHostElicit(t, client, baseURL, sid, 22, "h-http-can", "10.31.0.3:22",
		map[string]any{"action": "cancel"}, true, "approval_canceled")

	listRaw := mustMarshalCmdJSON(t, map[string]any{
		"jsonrpc": "2.0", "id": 23, "method": "tools/call",
		"params": map[string]any{"name": "nodes", "arguments": map[string]any{"action": "list_hosts"}},
	})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/mcp", bytes.NewReader(listRaw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP list_hosts: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP list_hosts status=%d body=%s", resp.StatusCode, bodyBytes)
	}
	assertHostListContainsOnly(t, string(bodyBytes), "h-http-ok", []string{"h-http-dec", "h-http-can"})
}

func initCmdHTTPElicitSession(t *testing.T, client *http.Client, baseURL string) string {
	t.Helper()
	raw := mustMarshalCmdJSON(t, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{"elicitation": map[string]any{"form": map[string]any{}}},
			"clientInfo":      map[string]any{"name": "cmd-http-e2e", "version": "1.0"},
		},
	})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP init: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	sid := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != http.StatusOK || sid == "" {
		t.Fatalf("HTTP init failed: status=%d sid=%q body=%s", resp.StatusCode, sid, body)
	}
	return sid
}

func assertCmdHTTPHostElicit(t *testing.T, client *http.Client, baseURL, sid string, reqID int64, hostID, endpoint string, elicitResult map[string]any, wantErr bool, wantCode string) {
	t.Helper()
	raw := mustMarshalCmdJSON(t, cmdCreateHostToolCall(reqID, hostID, endpoint))
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP tools/call(%s): %v", hostID, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		rawBody, _ := io.ReadAll(resp.Body)
		t.Fatalf("HTTP 审批路径期望 200 text/event-stream: status=%d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), rawBody)
	}
	br := bufio.NewReader(resp.Body)
	el := readCmdSSEFrame(t, br)
	if el.Method != "elicitation/create" {
		t.Fatalf("HTTP 首帧期望 elicitation/create，实际=%+v", el)
	}
	replyRaw := mustMarshalCmdJSON(t, map[string]any{"jsonrpc": "2.0", "id": el.ID, "result": elicitResult})
	repReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/mcp", bytes.NewReader(replyRaw))
	repReq.Header.Set("Content-Type", "application/json")
	repReq.Header.Set("Mcp-Session-Id", sid)
	repResp, err := client.Do(repReq)
	if err != nil {
		t.Fatalf("HTTP elicitation reply: %v", err)
	}
	repBody, _ := io.ReadAll(repResp.Body)
	_ = repResp.Body.Close()
	if repResp.StatusCode != http.StatusAccepted {
		t.Fatalf("HTTP elicitation reply 期望 202 Accepted，实际=%d body=%s", repResp.StatusCode, repBody)
	}
	fin := readCmdSSEFrame(t, br)
	assertCmdToolCallOutcome(t, fin, wantErr, wantCode)
}

func cmdCreateHostToolCall(reqID int64, hostID, endpoint string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0", "id": reqID, "method": "tools/call",
		"params": map[string]any{
			"name": "nodes",
			"arguments": map[string]any{
				"action": "create_host",
				"host":   map[string]any{"id": hostID, "endpoint": endpoint},
			},
		},
	}
}

func mustMarshalCmdJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := jsonv2.Marshal(v)
	if err != nil {
		t.Fatalf("Marshal JSON: %v", err)
	}
	return b
}

func writeCmdJSONLine(t *testing.T, w io.Writer, v any) {
	t.Helper()
	b := mustMarshalCmdJSON(t, v)
	if _, err := w.Write(append(b, '\n')); err != nil {
		t.Fatalf("write JSON line: %v", err)
	}
}

func readCmdJSONLine(t *testing.T, sc *bufio.Scanner) cmdMCPWireFrame {
	t.Helper()
	if !sc.Scan() {
		t.Fatalf("Stdio stdout 提前结束: err=%v", sc.Err())
	}
	var f cmdMCPWireFrame
	if err := jsonv2.Unmarshal(sc.Bytes(), &f); err != nil {
		t.Fatalf("Unmarshal wire frame: %v raw=%s", err, sc.Text())
	}
	return f
}

func readCmdSSEFrame(t *testing.T, br *bufio.Reader) cmdMCPWireFrame {
	t.Helper()
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("ReadString SSE: %v", err)
		}
		if strings.HasPrefix(line, "data: ") {
			var f cmdMCPWireFrame
			if uErr := jsonv2.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data: "))), &f); uErr != nil {
				t.Fatalf("Unmarshal SSE data: %v raw=%q", uErr, line)
			}
			return f
		}
	}
}

func assertCmdToolCallOutcome(t *testing.T, f cmdMCPWireFrame, wantErr bool, wantCode string) {
	t.Helper()
	if len(f.Error) != 0 {
		t.Fatalf("期望 CallToolResult，实际收到 JSON-RPC error=%s", f.Error)
	}
	var res struct {
		IsError           bool           `json:"isError"`
		StructuredContent jsontext.Value `json:"structuredContent"`
	}
	if err := jsonv2.Unmarshal(f.Result, &res); err != nil {
		t.Fatalf("Unmarshal CallToolResult: %v raw=%s", err, f.Result)
	}
	if res.IsError != wantErr {
		t.Fatalf("CallToolResult.isError=%v，期望 %v (structured=%s)", res.IsError, wantErr, res.StructuredContent)
	}
	if wantErr {
		var payload map[string]any
		if err := jsonv2.Unmarshal(res.StructuredContent, &payload); err != nil {
			t.Fatalf("Unmarshal error structuredContent: %v", err)
		}
		if payload["code"] != wantCode {
			t.Fatalf("工具错误码期望 %q，实际=%+v", wantCode, payload)
		}
	}
}

func assertHostListContainsOnly(t *testing.T, raw, wantPresent string, wantAbsent []string) {
	t.Helper()
	if !strings.Contains(raw, wantPresent) {
		t.Fatalf("获准主机 %q 应已持久写入配置，实际 list_hosts=%s", wantPresent, raw)
	}
	for _, absent := range wantAbsent {
		if strings.Contains(raw, absent) {
			t.Fatalf("未批准主机 %q 严禁执行或落盘，实际 list_hosts=%s", absent, raw)
		}
	}
}

func assertDiskAuditElicitationRecords(t *testing.T, xopsHome pathalg.LocalDir, wantApprovedReason string) {
	t.Helper()
	auditPath := filepath.Join(filepath.FromSlash(xopsHome.String()), "audit.jsonl")
	rawBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("读取 audit.jsonl 失败: %v", err)
	}
	if bytes.ContainsRune(rawBytes, '\x1b') {
		t.Fatalf("audit.jsonl 严禁包含未净化原始 ANSI 转义字节: %q", string(rawBytes))
	}
	entries := parseCmdAuditJSONL(t, rawBytes)
	sawApproved, sawRejected, sawCanceled, authOps, finOps := classifyAuditElicitation(entries, wantApprovedReason)
	if !sawApproved || !sawRejected || !sawCanceled {
		t.Fatalf("audit.jsonl 缺少期望审批审计归因: approved(%q)=%v rejected=%v canceled=%v raw=%s",
			wantApprovedReason, sawApproved, sawRejected, sawCanceled, string(rawBytes))
	}
	for opID, n := range authOps {
		if finOps[opID] != n {
			t.Fatalf("audit.jsonl 存在孤儿 Authorized 操作 %s: auth=%d fin=%d", opID, n, finOps[opID])
		}
	}
}

func classifyAuditElicitation(entries []ports.AuditEntry, wantApprovedReason string) (sawApproved, sawRejected, sawCanceled bool, authOps, finOps map[security.OperationID]int) {
	authOps, finOps = make(map[security.OperationID]int), make(map[security.OperationID]int)
	for _, e := range entries {
		switch e.Phase() {
		case ports.AuditPhaseAuthorized:
			authOps[e.OperationID()]++
			sawApproved = sawApproved || strings.Contains(e.Reason(), wantApprovedReason)
		case ports.AuditPhaseFinalized:
			finOps[e.OperationID()]++
		case ports.AuditPhaseDenied:
			sawRejected = sawRejected || e.ErrorCode() == "approval_rejected"
			sawCanceled = sawCanceled || e.ErrorCode() == "approval_canceled"
		}
	}
	return sawApproved, sawRejected, sawCanceled, authOps, finOps
}

func parseCmdAuditJSONL(t *testing.T, raw []byte) []ports.AuditEntry {
	t.Helper()
	var out []ports.AuditEntry
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var e ports.AuditEntry
		if err := jsonv2.Unmarshal(trimmed, &e); err != nil || !e.IsValid() {
			t.Fatalf("解析 audit.jsonl 记录失败: valid=%v err=%v raw=%q", e.IsValid(), err, string(trimmed))
		}
		out = append(out, e)
	}
	return out
}
