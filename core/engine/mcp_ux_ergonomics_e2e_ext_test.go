package engine_test

import (
	"bytes"
	"context"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"fmt"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
)

func TestEngineMCP_FileErgonomics(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig, srv := newEngineMCPRig(t, security.RiskDangerous, true, 4096)
	defer rig.close(t)
	ctx := context.Background()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	assertPhase32FilePermOctal(t, srv)
	assertPhase32FileReadSingleRep(t, srv)
	assertPhase32FileStatAndListModes(t, srv)
}

func assertPhase32FilePermOctal(t *testing.T, srv *engine.MCPServer) {
	t.Helper()
	if res, body := callEngineMCPTool(t, srv, 1, protocol.ToolNameFile, map[string]any{
		"action": "mkdir", "target": "ops@10.20.0.1:22", "path": "/work/p32", "perm_octal": "0750",
	}); res.IsError {
		t.Fatalf("file mkdir perm_octal 失败: %+v", body)
	}
	if res, body := callEngineMCPTool(t, srv, 2, protocol.ToolNameFile, map[string]any{
		"action": "write", "target": "ops@10.20.0.1:22", "path": "/work/p32/hello.txt",
		"content": "l1\nl2\nl3\n", "perm_octal": "640",
	}); res.IsError {
		t.Fatalf("file write perm_octal 失败: %+v", body)
	}
	if res, body := callEngineMCPTool(t, srv, 3, protocol.ToolNameFile, map[string]any{
		"action": "write", "target": "ops@10.20.0.1:22", "path": "/work/p32/conflict.txt",
		"content": "x", "perm": 0o644, "perm_octal": "0644",
	}); !res.IsError || body["code"] != "invalid_params" {
		t.Fatalf("perm 与 perm_octal 互斥期望 invalid_params，实际 isErr=%v body=%+v", res.IsError, body)
	}
	for idx, args := range []map[string]any{
		{"action": "write", "target": "ops@10.20.0.1:22", "path": "/work/p32/empty-oct.txt", "content": "x", "perm_octal": ""},
		{"action": "write", "target": "ops@10.20.0.1:22", "path": "/work/p32/empty-oct2.txt", "content": "x", "perm": 0o644, "perm_octal": ""},
		{"action": "mkdir", "target": "ops@10.20.0.1:22", "path": "/work/p32/empty-dir", "perm_octal": ""},
	} {
		if res, body := callEngineMCPTool(t, srv, int64(4+idx), protocol.ToolNameFile, args); !res.IsError || body["code"] != "invalid_params" {
			t.Fatalf("显式空 perm_octal 期望 invalid_params: idx=%d isErr=%v body=%+v", idx, res.IsError, body)
		}
	}
}

func assertPhase32FileReadSingleRep(t *testing.T, srv *engine.MCPServer) {
	t.Helper()
	res1, body1 := callEngineMCPTool(t, srv, 10, protocol.ToolNameFile, map[string]any{
		"action": "read", "target": "ops@10.20.0.1:22", "path": "/work/p32/hello.txt",
		"start_line": 2, "end_line": 3, "line_numbers": true,
	})
	if res1.IsError || body1["is_utf8"] != true || body1["content"] != "2: l2\n3: l3" {
		t.Fatalf("UTF-8 file read 失配: isErr=%v body=%+v", res1.IsError, body1)
	}
	if _, hasB64 := body1["content_b64"]; hasB64 {
		t.Fatalf("UTF-8 file read 默认必须省略 content_b64: %+v", body1)
	}

	res2, body2 := callEngineMCPTool(t, srv, 11, protocol.ToolNameFile, map[string]any{
		"action": "read", "target": "ops@10.20.0.1:22", "path": "/work/p32/hello.txt",
		"start_line": 2, "end_line": 2, "line_numbers": true, "include_b64": true,
	})
	wantRawB64 := base64.StdEncoding.EncodeToString([]byte("l1\nl2\nl3\n"))
	if res2.IsError || body2["content_b64"] != wantRawB64 {
		t.Fatalf("include_b64 必须编码原始字节: isErr=%v got=%v want=%q", res2.IsError, body2["content_b64"], wantRawB64)
	}

	rawBin := []byte{0x00, 0xff, 0xfe, 0x01}
	if res, body := callEngineMCPTool(t, srv, 12, protocol.ToolNameFile, map[string]any{
		"action": "write", "target": "ops@10.20.0.1:22", "path": "/work/p32/raw.bin",
		"content_b64": base64.StdEncoding.EncodeToString(rawBin), "perm_octal": "0600",
	}); res.IsError {
		t.Fatalf("file write binary 失败: %+v", body)
	}
	res3, body3 := callEngineMCPTool(t, srv, 13, protocol.ToolNameFile, map[string]any{
		"action": "read", "target": "ops@10.20.0.1:22", "path": "/work/p32/raw.bin",
	})
	if res3.IsError || body3["is_utf8"] != false || body3["content_b64"] != base64.StdEncoding.EncodeToString(rawBin) {
		t.Fatalf("二进制 file read 失配: isErr=%v body=%+v", res3.IsError, body3)
	}
}

func assertPhase32FileStatAndListModes(t *testing.T, srv *engine.MCPServer) {
	t.Helper()
	stRes, stBody := callEngineMCPTool(t, srv, 20, protocol.ToolNameFile, map[string]any{
		"action": "stat", "target": "ops@10.20.0.1:22", "path": "/work/p32/hello.txt",
	})
	stObj, _ := stBody["stat"].(map[string]any)
	if stRes.IsError || stObj["mode_octal"] != "0640" || stObj["mode_str"] != "-rw-r-----" || stObj["mode"] == nil {
		t.Fatalf("file stat(depth=0) 可读权限字段失配: isErr=%v body=%+v", stRes.IsError, stBody)
	}

	treeRes, treeBody := callEngineMCPTool(t, srv, 21, protocol.ToolNameFile, map[string]any{
		"action": "stat", "target": "ops@10.20.0.1:22", "path": "/work/p32", "tree_depth": 2,
	})
	rootStat, _ := treeBody["stat"].(map[string]any)
	treeEntries, _ := treeBody["entries"].([]any)
	if treeRes.IsError || rootStat["mode_octal"] != "0750" || len(treeEntries) < 2 {
		t.Fatalf("file stat(tree_depth=2) 失配: isErr=%v body=%+v", treeRes.IsError, treeBody)
	}
	for _, raw := range treeEntries {
		e, _ := raw.(map[string]any)
		if e["mode_octal"] == "" || e["mode_str"] == "" || e["mode"] == nil {
			t.Fatalf("stat tree 条目缺少 mode_octal/mode_str: %+v", e)
		}
	}

	listRes, listBody := callEngineMCPTool(t, srv, 22, protocol.ToolNameFile, map[string]any{
		"action": "list", "target": "ops@10.20.0.1:22", "path": "/work/p32",
	})
	listEntries, _ := listBody["entries"].([]any)
	if listRes.IsError || len(listEntries) < 2 {
		t.Fatalf("file list 失败: isErr=%v body=%+v", listRes.IsError, listBody)
	}
	for _, raw := range listEntries {
		e, _ := raw.(map[string]any)
		if e["mode_octal"] == "" || e["mode_str"] == "" || e["mode"] == nil {
			t.Fatalf("file list 条目缺少 mode_octal/mode_str: %+v", e)
		}
	}
}

func TestEngineMCP_PTYWaitMSStripANSIAndSingleRep(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig, srv := newEngineMCPRig(t, security.RiskDangerous, true, 4096)
	defer rig.close(t)
	ctx := context.Background()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	openRes, openBody := callEngineMCPTool(t, srv, 1, protocol.ToolNameTerminalSession, map[string]any{
		"action": "open", "target": "ops@10.20.0.1:22", "term": "xterm-256color", "cols": 100, "rows": 30,
	})
	if openRes.IsError {
		t.Fatalf("terminal_session open 失败: %+v", openBody)
	}
	tok, _ := openBody["handle_token"].(string)
	assertPhase32PTYWaitMSAndTimeout(t, srv, tok)
	assertPhase32PTYStripANSIAndB64(t, srv, tok)
	_, _ = callEngineMCPTool(t, srv, 10, protocol.ToolNameTerminalSession, map[string]any{
		"action": "close", "handle_token": tok,
	})
}

func assertPhase32PTYWaitMSAndTimeout(t *testing.T, srv *engine.MCPServer, tok string) {
	t.Helper()
	for idx, badMS := range []int{0, 30001} {
		if r, b := callEngineMCPTool(t, srv, int64(2+idx), protocol.ToolNameTerminalSession, map[string]any{
			"action": "read", "handle_token": tok, "wait_ms": badMS,
		}); !r.IsError || b["code"] != "invalid_params" {
			t.Fatalf("wait_ms=%d 期望 invalid_params，实际 isErr=%v body=%+v", badMS, r.IsError, b)
		}
	}
	toRes, toBody := callEngineMCPTool(t, srv, 4, protocol.ToolNameTerminalSession, map[string]any{
		"action": "read", "handle_token": tok, "wait_ms": 25,
	})
	if toRes.IsError || toBody["timed_out"] != true || toBody["eof"] != false || toBody["data"] != "" || toBody["dropped_bytes"] != float64(0) {
		t.Fatalf("wait_ms 超时响应失配: isErr=%v body=%+v", toRes.IsError, toBody)
	}
}

func assertPhase32PTYStripANSIAndB64(t *testing.T, srv *engine.MCPServer, tok string) {
	t.Helper()
	ansiPayload := "\x1b]3008;start=1\x1b\\\x1b[32mhello-after-timeout\x1b[0m\n"
	if r, b := callEngineMCPTool(t, srv, 5, protocol.ToolNameTerminalSession, map[string]any{
		"action": "write", "handle_token": tok, "data": ansiPayload,
	}); r.IsError {
		t.Fatalf("超时后 write 同一会话失败: %+v", b)
	}
	rdRes, rdBody := callEngineMCPTool(t, srv, 6, protocol.ToolNameTerminalSession, map[string]any{
		"action": "read", "handle_token": tok, "wait_ms": 1000, "strip_ansi": true,
	})
	if rdRes.IsError || !strings.Contains(rdBody["data"].(string), "hello-after-timeout") || strings.Contains(rdBody["data"].(string), "\x1b") {
		t.Fatalf("strip_ansi 读回失配: isErr=%v body=%+v", rdRes.IsError, rdBody)
	}
	if _, hasB64 := rdBody["data_b64"]; hasB64 {
		t.Fatalf("UTF-8 PTY read 默认必须省略 data_b64: %+v", rdBody)
	}
	if r, b := callEngineMCPTool(t, srv, 7, protocol.ToolNameTerminalSession, map[string]any{
		"action": "write", "handle_token": tok, "data": "\x1b[31mraw-ansi\x1b[0m\n",
	}); r.IsError {
		t.Fatalf("write raw-ansi 失败: %+v", b)
	}
	rd2Res, rd2Body := callEngineMCPTool(t, srv, 8, protocol.ToolNameTerminalSession, map[string]any{
		"action": "read", "handle_token": tok, "wait_ms": 1000, "strip_ansi": true, "include_b64": true,
	})
	rawDec, decErr := base64.StdEncoding.DecodeString(rd2Body["data_b64"].(string))
	if rd2Res.IsError || decErr != nil || !bytes.Contains(rawDec, []byte("\x1b[31mraw-ansi\x1b[0m")) || strings.Contains(rd2Body["data"].(string), "\x1b") {
		t.Fatalf("strip_ansi + include_b64 契约失配: isErr=%v decErr=%v raw=%q body=%+v", rd2Res.IsError, decErr, rawDec, rd2Body)
	}
	if r, b := callEngineMCPTool(t, srv, 9, protocol.ToolNameTerminalSession, map[string]any{
		"action": "inspect", "handle_token": "missing-pty-token",
	}); !r.IsError || b["code"] != "handle_not_found" {
		t.Fatalf("未知 PTY 句柄期望 handle_not_found，实际 isErr=%v body=%+v", r.IsError, b)
	}
}

func TestEngineMCP_TransferErgonomicsAndTransportAwarePath(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig, srv := newEngineMCPRig(t, security.RiskDangerous, true, 4096)
	defer rig.close(t)
	ctx := context.Background()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	assertPhase32TransferHandleInferenceAndStdio(t, srv)
	assertPhase32TransferHTTPStreamPathAndUnconfigured(t, ctx, rig, srv)
}

func assertPhase32TransferHandleInferenceAndStdio(t *testing.T, srv *engine.MCPServer) {
	t.Helper()
	payload := []byte("phase32-inferred-target-payload")
	dig := security.DigestBytes(payload)

	stRes, stBody := callEngineMCPTool(t, srv, 1, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload",
		"remote_path": "/work/p32-up.bin", "total_bytes": len(payload),
		"expected_digest": dig.String(), "perm_octal": "0640",
	})
	if stRes.IsError {
		t.Fatalf("transfer start upload 失败: %+v", stBody)
	}
	if _, hasPath := stBody["http_stream_path"]; hasPath {
		t.Fatalf("非 HTTP 模式下必须省略 http_stream_path: %+v", stBody)
	}
	upTok, _ := stBody["handle_token"].(string)
	upTID, _ := stBody["transfer_id"].(string)

	if r, b := callEngineMCPTool(t, srv, 2, protocol.ToolNameTransfer, map[string]any{
		"action": "chunk", "handle_token": upTok, "offset": 0, "data_b64": base64.StdEncoding.EncodeToString(payload),
	}); r.IsError {
		t.Fatalf("省略 target 的 transfer chunk 失败: %+v", b)
	}
	if r, b := callEngineMCPTool(t, srv, 3, protocol.ToolNameTransfer, map[string]any{
		"action": "inspect", "handle_token": upTok,
	}); r.IsError || b["transfer_id"] != upTID {
		t.Fatalf("省略 target 的 transfer inspect(handle_token) 失败: isErr=%v body=%+v", r.IsError, b)
	}
	if r, b := callEngineMCPTool(t, srv, 4, protocol.ToolNameTransfer, map[string]any{
		"action": "inspect", "transfer_id": upTID,
	}); r.IsError || b["transfer_id"] != upTID {
		t.Fatalf("省略 target 的 transfer inspect(transfer_id) 失败: isErr=%v body=%+v", r.IsError, b)
	}
	if r, b := callEngineMCPTool(t, srv, 5, protocol.ToolNameTransfer, map[string]any{
		"action": "commit", "handle_token": upTok,
	}); r.IsError {
		t.Fatalf("省略 target 的 transfer commit 失败: %+v", b)
	}

	if r, b := callEngineMCPTool(t, srv, 6, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "download",
		"remote_path": "/work/p32-up.bin", "local_dest": "dl/a.bin", "local_path": "dl/b.bin",
		"total_bytes": len(payload),
	}); !r.IsError || b["code"] != "invalid_params" {
		t.Fatalf("local_dest/local_path 冲突期望 invalid_params，实际 isErr=%v body=%+v", r.IsError, b)
	}
	dlRes, dlBody := callEngineMCPTool(t, srv, 7, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "download",
		"remote_path": "/work/p32-up.bin", "local_path": "dl/alias.bin", "total_bytes": len(payload),
	})
	if dlRes.IsError {
		t.Fatalf("start(download) local_path 别名失败: %+v", dlBody)
	}
	dlTok, _ := dlBody["handle_token"].(string)
	if r, b := callEngineMCPTool(t, srv, 8, protocol.ToolNameTransfer, map[string]any{
		"action": "pull", "handle_token": dlTok, "max_chunk_bytes": 1024,
	}); r.IsError {
		t.Fatalf("省略 target 的 transfer pull 失败: %+v", b)
	}
	if r, b := callEngineMCPTool(t, srv, 9, protocol.ToolNameTransfer, map[string]any{
		"action": "abort", "handle_token": dlTok, "reason": "test-abort",
	}); r.IsError {
		t.Fatalf("省略 target 的 transfer abort 失败: %+v", b)
	}
	if r, b := callEngineMCPTool(t, srv, 10, protocol.ToolNameTransfer, map[string]any{
		"action": "chunk", "handle_token": dlTok, "offset": 0, "data_b64": "",
	}); !r.IsError || b["code"] != "handle_not_found" {
		t.Fatalf("已中止句柄省略 target 期望 handle_not_found，实际 isErr=%v body=%+v", r.IsError, b)
	}
}

func assertPhase32TransferHTTPStreamPathAndUnconfigured(t *testing.T, ctx context.Context, rig *fullSimRig, srv *engine.MCPServer) {
	t.Helper()
	initLine, _ := protocol.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0", "id": 49, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": protocol.LatestProtocolVersion,
			"clientInfo":      map[string]any{"name": "stdio-transfer-check", "version": "1.0"},
		},
	})
	reqLine, _ := protocol.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0", "id": 50, "method": "tools/call",
		"params": map[string]any{
			"name": protocol.ToolNameTransfer,
			"arguments": map[string]any{
				"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload",
				"remote_path": "/work/stdio-check.bin", "total_bytes": 4,
			},
		},
	})
	var inBuf bytes.Buffer
	inBuf.Write(initLine)
	inBuf.WriteByte('\n')
	inBuf.Write(reqLine)
	inBuf.WriteByte('\n')
	var outBuf bytes.Buffer
	if err := srv.ServeStdio(ctx, &inBuf, &outBuf); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	outLines := bytes.Split(bytes.TrimSpace(outBuf.Bytes()), []byte("\n"))
	if len(outLines) != 2 {
		t.Fatalf("ServeStdio 期望 2 行响应（initialize + transfer start），实际=%d body=%s", len(outLines), outBuf.String())
	}
	var rpcResp protocol.Response
	if err := jsonv2.Unmarshal(outLines[1], &rpcResp); err != nil {
		t.Fatalf("Unmarshal stdio resp: %v", err)
	}
	var stdioRes protocol.CallToolResult
	if err := jsonv2.Unmarshal(rpcResp.Result, &stdioRes); err != nil {
		t.Fatalf("Unmarshal stdio CallToolResult: %v", err)
	}
	var stdioBody map[string]any
	if err := jsonv2.Unmarshal(stdioRes.StructuredContent, &stdioBody); err != nil {
		t.Fatalf("Unmarshal stdio body: %v", err)
	}
	if _, hasPath := stdioBody["http_stream_path"]; hasPath {
		t.Fatalf("ServeStdio 下 transfer start 必须省略 http_stream_path: %+v", stdioBody)
	}
	_, _ = callEngineMCPTool(t, srv, 51, protocol.ToolNameTransfer, map[string]any{
		"action": "abort", "handle_token": stdioBody["handle_token"],
	})

	_ = srv.Handler()
	httpRes, httpBody := callEngineMCPTool(t, srv, 52, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload",
		"remote_path": "/work/http-check.bin", "total_bytes": 4,
	})
	wantPath := "/transfers/" + httpBody["transfer_id"].(string) + "/stream"
	if httpRes.IsError || httpBody["http_stream_path"] != wantPath {
		t.Fatalf("HTTP 启用后 http_stream_path 失配: isErr=%v got=%v want=%q", httpRes.IsError, httpBody["http_stream_path"], wantPath)
	}
	_, _ = callEngineMCPTool(t, srv, 53, protocol.ToolNameTransfer, map[string]any{
		"action": "abort", "handle_token": httpBody["handle_token"],
	})

	srvNoRoot, err := rig.eng.NewMCPServer(engine.MCPConfig{AllowOptionalReconciler: true})
	if err != nil {
		t.Fatalf("NewMCPServer(no root): %v", err)
	}
	defer func() { _ = srvNoRoot.Close(ctx) }()
	_, _ = srvNoRoot.Prepare(ctx)
	noRootRes, noRootBody := callEngineMCPTool(t, srvNoRoot, 54, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "download",
		"remote_path": "/work/p32-up.bin", "local_path": "dl/x.bin", "total_bytes": 4,
	})
	msg, _ := noRootBody["message"].(string)
	if !noRootRes.IsError || noRootBody["code"] != "sandbox_unconfigured" || !strings.Contains(msg, "TransferRoot") {
		t.Fatalf("缺失 TransferRoot 期望 sandbox_unconfigured + TransferRoot 提示，实际 isErr=%v body=%+v", noRootRes.IsError, noRootBody)
	}
}

func TestEngineMCP_TunnelStartMuxAndGUIListSessions(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig, srv := newEngineMCPRig(t, security.RiskDangerous, true, 4096)
	defer rig.close(t)
	ctx := context.Background()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	assertPhase32OrthogonalStartMux(t, srv)

	assertPhase32GUIListSessions(t, srv)
}

func assertPhase32OrthogonalStartMux(t *testing.T, srv *engine.MCPServer) {
	t.Helper()
	muxRes, muxBody := callEngineMCPTool(t, srv, 1, protocol.ToolNameTunnel, map[string]any{
		"action": "start_mux", "target": "ops@10.20.0.1:22",
	})
	if !muxRes.IsError || muxBody["code"] != "invalid_params" || !strings.Contains(muxBody["message"].(string), "socket_path") {
		t.Fatalf("start_mux 缺省 socket_path 期望 invalid_params 提示 socket_path，实际 isErr=%v body=%+v", muxRes.IsError, muxBody)
	}
	muxRes2, muxBody2 := callEngineMCPTool(t, srv, 11, protocol.ToolNameTunnel, map[string]any{
		"action": "start_mux", "target": "ops@10.20.0.1:22", "socket_path": "/tmp/p32-only-path.sock",
	})
	if !muxRes2.IsError || muxBody2["code"] != "invalid_params" || !strings.Contains(muxBody2["message"].(string), "control_master") {
		t.Fatalf("start_mux 有 socket_path 缺 control_master 期望 invalid_params 提示 control_master，实际 isErr=%v body=%+v", muxRes2.IsError, muxBody2)
	}
	seedNodeWithControlPathOnly(t, srv, "mux-path-only")
	muxRes3, muxBody3 := callEngineMCPTool(t, srv, 12, protocol.ToolNameTunnel, map[string]any{
		"action": "start_mux", "target": "mux-path-only",
	})
	msg3, _ := muxBody3["message"].(string)
	if !muxRes3.IsError || muxBody3["code"] != "invalid_params" || !strings.Contains(msg3, "control_master") || strings.Contains(msg3, "socket_path") {
		t.Fatalf("已配 ControlPath 节点缺 ControlMaster 必须报 control_master 而非 socket_path: isErr=%v body=%+v", muxRes3.IsError, muxBody3)
	}
}

func seedNodeWithControlPathOnly(t *testing.T, srv *engine.MCPServer, nodeName string) {
	t.Helper()
	hID, _ := inventory.ParseHostID("h-" + nodeName)
	ep, _ := netaddr.ParseEndpoint("10.20.0.99:22")
	hostObj, err := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	if r, b := callEngineMCPTool(t, srv, 13, protocol.ToolNameNodes, map[string]any{"action": "create_host", "host": hostObj}); r.IsError {
		t.Fatalf("create_host: %+v", b)
	}
	idID, _ := inventory.ParseIdentityID("id-" + nodeName)
	usr, _ := option.ParseUsername("ops")
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	idObj, err := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: usr, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	if r, b := callEngineMCPTool(t, srv, 14, protocol.ToolNameNodes, map[string]any{"action": "create_identity", "identity": idObj}); r.IsError {
		t.Fatalf("create_identity: %+v", b)
	}
	cpSpec, _ := option.ParseControlPath("/tmp/configured-mux.sock")
	nOpts := option.UnsetOptionLayer().WithControlPolicy(option.UnsetControlPolicy().WithPath(cpSpec).WithMaster(option.ControlMasterNo))
	nID, _ := inventory.ParseNodeID(nodeName)
	nodeObj, err := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idID), Origin: inventory.NewOriginManaged(), Options: nOpts,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if r, b := callEngineMCPTool(t, srv, 15, protocol.ToolNameNodes, map[string]any{"action": "create_node", "node": nodeObj}); r.IsError {
		t.Fatalf("create_node: %+v", b)
	}
}

func TestEngineMCP_CrossNodeInspectBypassAndStaleHandles(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	assertPhase32RevCrossNodeInspectSecurity(t, ctx)
	assertPhase32RevStaleExplicitHandlesAndEmptyPermOctal(t, ctx)
}

func assertPhase32RevCrossNodeInspectSecurity(t *testing.T, ctx context.Context) {
	t.Helper()
	rig, srv := newCrossNodeInspectRig(t)
	defer rig.close(t)
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	allowSt, allowBody := callEngineMCPTool(t, srv, 1, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload",
		"remote_path": "/work/allow-live.bin", "total_bytes": 4,
	})
	otherSt, otherBody := callEngineMCPTool(t, srv, 2, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.2:22", "direction": "upload",
		"remote_path": "/work/other-live.bin", "total_bytes": 4,
	})
	if allowSt.IsError || otherSt.IsError {
		t.Fatalf("启动基线传输失败: allow=%+v other=%+v", allowBody, otherBody)
	}
	allowTok := allowBody["handle_token"].(string)
	allowHandle := allowBody["handle"]
	otherTok := otherBody["handle_token"].(string)
	otherTID := otherBody["transfer_id"].(string)
	otherHandle := otherBody["handle"]

	jSt, jBody := callEngineMCPTool(t, srv, 3, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.2:22", "direction": "upload",
		"remote_path": "/work/other-journal.bin", "total_bytes": 0,
	})
	if jSt.IsError {
		t.Fatalf("启动持久化测试传输失败: %+v", jBody)
	}
	otherJournalTID := jBody["transfer_id"].(string)
	if cRes, cBody := callEngineMCPTool(t, srv, 4, protocol.ToolNameTransfer, map[string]any{
		"action": "commit", "handle_token": jBody["handle_token"],
	}); cRes.IsError {
		t.Fatalf("提交持久化测试传输失败: %+v", cBody)
	}

	assertTransferCrossNodeNoLeakAndNoOracle(t, rig, srv, allowTok, allowHandle, otherTok, otherTID, otherJournalTID, otherHandle)

	_, _ = callEngineMCPTool(t, srv, 41, protocol.ToolNameTransfer, map[string]any{"action": "abort", "handle_token": allowTok})
	_, _ = callEngineMCPTool(t, srv, 42, protocol.ToolNameTransfer, map[string]any{"action": "abort", "handle_token": otherTok})
}

func assertTransferCrossNodeNoLeakAndNoOracle(
	t *testing.T, rig *fullSimRig, srv *engine.MCPServer,
	allowTok string, allowHandle any, otherTok, otherTID, otherJournalTID string, otherHandle any,
) {
	t.Helper()
	otherHMap := otherHandle.(map[string]any)
	otherHandleID := otherHMap["id"].(string)
	otherPlanDigest := otherHMap["plan_digest"].(string)
	otherNodeID := otherHMap["binding"].(map[string]any)["node_id"].(string)
	forbidden := []string{otherTok, otherHandleID, otherPlanDigest, otherNodeID, "10.20.0.2"}

	beforeAudit := len(rig.auditClust.Entries())
	mismatchCalls := []map[string]any{
		{"action": "inspect", "target": "ops@10.20.0.1:22", "handle_token": otherTok},
		{"action": "inspect", "target": "ops@10.20.0.1:22", "handle": otherHandle},
		{"action": "inspect", "target": "ops@10.20.0.1:22", "transfer_id": otherTID},
		{"action": "inspect", "handle_token": allowTok, "transfer_id": otherJournalTID},
		{"action": "inspect", "handle_token": allowTok, "transfer_id": otherTID},
		{"action": "inspect", "handle": allowHandle, "transfer_id": otherTID},
		{"action": "chunk", "handle_token": allowTok, "transfer_id": otherTID, "offset": 0, "data_b64": ""},
		{"action": "inspect", "handle_token": allowTok, "handle": otherHandle},
	}
	for idx, args := range mismatchCalls {
		r, b := callEngineMCPTool(t, srv, int64(20+idx), protocol.ToolNameTransfer, args)
		if !r.IsError || b["code"] != "invalid_params" {
			t.Fatalf("跨节点/冲突调用 #%d 期望 invalid_params，实际 isErr=%v body=%+v", idx, r.IsError, b)
		}
		assertNoSecretLeakInErrorBody(t, fmt.Sprintf("mismatch#%d", idx), b, forbidden)
	}
	if len(rig.auditClust.Entries()) != beforeAudit {
		t.Fatalf("跨节点/冲突调用绝不得触发 allowed-node 审计放行: before=%d after=%d", beforeAudit, len(rig.auditClust.Entries()))
	}

	rActive, bActive := callEngineMCPTool(t, srv, 30, protocol.ToolNameTransfer, map[string]any{
		"action": "inspect", "transfer_id": otherTID, "handle_token": "unknown-tok",
	})
	rJournal, bJournal := callEngineMCPTool(t, srv, 31, protocol.ToolNameTransfer, map[string]any{
		"action": "inspect", "transfer_id": otherJournalTID, "handle_token": "unknown-tok",
	})
	rActiveWithTarget, bActiveWithTarget := callEngineMCPTool(t, srv, 32, protocol.ToolNameTransfer, map[string]any{
		"action": "inspect", "target": "ops@10.20.0.1:22", "transfer_id": otherTID, "handle_token": "unknown-tok",
	})
	rJournalWithTarget, bJournalWithTarget := callEngineMCPTool(t, srv, 33, protocol.ToolNameTransfer, map[string]any{
		"action": "inspect", "target": "ops@10.20.0.1:22", "transfer_id": otherJournalTID, "handle_token": "unknown-tok",
	})
	for label, pair := range map[string]struct {
		res  protocol.CallToolResult
		body map[string]any
	}{
		"active":         {rActive, bActive},
		"journal":        {rJournal, bJournal},
		"active+target":  {rActiveWithTarget, bActiveWithTarget},
		"journal+target": {rJournalWithTarget, bJournalWithTarget},
	} {
		if !pair.res.IsError || pair.body["code"] != "handle_not_found" {
			t.Fatalf("未知 handle_token (%s) 期望 handle_not_found，实际 isErr=%v body=%+v", label, pair.res.IsError, pair.body)
		}
		assertNoSecretLeakInErrorBody(t, label, pair.body, forbidden)
	}
	if bActive["message"] != bJournal["message"] || bActiveWithTarget["message"] != bJournalWithTarget["message"] {
		t.Fatalf("活跃与非活跃 transfer_id 搭配未知 handle_token 必须返回完全一致的错误消息以杜绝存在性预言机: active=%v journal=%v", bActive, bJournal)
	}
	if len(rig.auditClust.Entries()) != beforeAudit {
		t.Fatalf("未知 handle_token 探测绝不得产生审计记录: before=%d after=%d", beforeAudit, len(rig.auditClust.Entries()))
	}
}

func assertNoSecretLeakInErrorBody(t *testing.T, label string, body map[string]any, forbidden []string) {
	t.Helper()
	raw := fmt.Sprint(body)
	for _, secret := range forbidden {
		if secret != "" && strings.Contains(raw, secret) {
			t.Fatalf("%s 错误响应泄露敏感服务端状态 %q: body=%+v", label, secret, body)
		}
	}
}

func newCrossNodeInspectRig(t *testing.T) (*fullSimRig, *engine.MCPServer) {
	t.Helper()
	return newEngineMCPRig(t, security.RiskDangerous, true, 4096)
}

func assertPhase32RevStaleExplicitHandlesAndEmptyPermOctal(t *testing.T, ctx context.Context) {
	t.Helper()
	rig, srv := newEngineMCPRig(t, security.RiskDangerous, true, 4096)
	defer rig.close(t)
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if r, b := callEngineMCPTool(t, srv, 1, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload",
		"remote_path": "/work/empty-oct.bin", "total_bytes": 4, "perm_octal": "",
	}); !r.IsError || b["code"] != "invalid_params" {
		t.Fatalf("transfer start 空 perm_octal 期望 invalid_params，实际 isErr=%v body=%+v", r.IsError, b)
	}
	assertClosedExplicitHandleNotFound(t, srv)
	assertResumedOldGenHandleNotFound(t, srv)
}

func assertClosedExplicitHandleNotFound(t *testing.T, srv *engine.MCPServer) {
	t.Helper()
	_, ptyB := callEngineMCPTool(t, srv, 10, protocol.ToolNameTerminalSession, map[string]any{
		"action": "open", "target": "ops@10.20.0.1:22",
	})
	_, _ = callEngineMCPTool(t, srv, 11, protocol.ToolNameTerminalSession, map[string]any{
		"action": "close", "handle": ptyB["handle"],
	})
	if r, b := callEngineMCPTool(t, srv, 12, protocol.ToolNameTerminalSession, map[string]any{
		"action": "inspect", "handle": ptyB["handle"],
	}); !r.IsError || b["code"] != "handle_not_found" {
		t.Fatalf("已关闭显式 PTY handle 期望 handle_not_found，实际 isErr=%v body=%+v", r.IsError, b)
	}

	_, fwdB := callEngineMCPTool(t, srv, 13, protocol.ToolNameTunnel, map[string]any{
		"action": "start_forward", "target": "ops@10.20.0.1:22",
		"direction": "local", "bind_addr": "127.0.0.1:0", "target_addr": "10.0.0.2:80",
	})
	_, _ = callEngineMCPTool(t, srv, 14, protocol.ToolNameTunnel, map[string]any{
		"action": "stop_forward", "handle": fwdB["handle"],
	})
	if r, b := callEngineMCPTool(t, srv, 15, protocol.ToolNameTunnel, map[string]any{
		"action": "inspect_forward", "handle": fwdB["handle"],
	}); !r.IsError || b["code"] != "handle_not_found" {
		t.Fatalf("已关闭显式 tunnel handle 期望 handle_not_found，实际 isErr=%v body=%+v", r.IsError, b)
	}

	_, guiB := callEngineMCPTool(t, srv, 16, protocol.ToolNameGUI, map[string]any{
		"action": "open_session", "target": "ops@10.20.0.1:22", "session_kind": "x11", "display_num": 5,
	})
	_, _ = callEngineMCPTool(t, srv, 17, protocol.ToolNameGUI, map[string]any{
		"action": "close_session", "handle": guiB["handle"],
	})
	if r, b := callEngineMCPTool(t, srv, 18, protocol.ToolNameGUI, map[string]any{
		"action": "inspect_session", "handle": guiB["handle"],
	}); !r.IsError || b["code"] != "handle_not_found" {
		t.Fatalf("已关闭显式 GUI handle 期望 handle_not_found，实际 isErr=%v body=%+v", r.IsError, b)
	}

	_, trB := callEngineMCPTool(t, srv, 19, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload",
		"remote_path": "/work/stale-h.bin", "total_bytes": 4,
	})
	_, _ = callEngineMCPTool(t, srv, 20, protocol.ToolNameTransfer, map[string]any{
		"action": "abort", "handle": trB["handle"],
	})
	if r, b := callEngineMCPTool(t, srv, 21, protocol.ToolNameTransfer, map[string]any{
		"action": "chunk", "target": "ops@10.20.0.1:22", "handle": trB["handle"], "offset": 0, "data_b64": base64.StdEncoding.EncodeToString([]byte("abcd")),
	}); !r.IsError || b["code"] != "handle_not_found" {
		t.Fatalf("已中止显式 transfer handle 期望 handle_not_found，实际 isErr=%v body=%+v", r.IsError, b)
	}
}

func assertResumedOldGenHandleNotFound(t *testing.T, srv *engine.MCPServer) {
	t.Helper()
	_, g1 := callEngineMCPTool(t, srv, 30, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload",
		"remote_path": "/work/gen-bump.bin", "total_bytes": 8,
	})
	tid := g1["transfer_id"].(string)
	oldHandle := g1["handle"]
	res2, g2 := callEngineMCPTool(t, srv, 31, protocol.ToolNameTransfer, map[string]any{
		"action": "resume", "target": "ops@10.20.0.1:22", "transfer_id": tid, "start_next_gen": true,
	})
	if res2.IsError {
		t.Fatalf("resume(start_next_gen:true) 失败: %+v", g2)
	}
	if r, b := callEngineMCPTool(t, srv, 32, protocol.ToolNameTransfer, map[string]any{
		"action": "chunk", "target": "ops@10.20.0.1:22", "handle": oldHandle, "offset": 0, "data_b64": base64.StdEncoding.EncodeToString([]byte("abcd")),
	}); !r.IsError || b["code"] != "handle_not_found" {
		t.Fatalf("resume(start_next_gen:true) 后旧 gen-1 句柄期望 handle_not_found，实际 isErr=%v body=%+v", r.IsError, b)
	}
	_, _ = callEngineMCPTool(t, srv, 33, protocol.ToolNameTransfer, map[string]any{
		"action": "abort", "handle_token": g2["handle_token"],
	})
}

func assertPhase32GUIListSessions(t *testing.T, srv *engine.MCPServer) {
	t.Helper()
	emptyRes, emptyBody := callEngineMCPTool(t, srv, 2, protocol.ToolNameGUI, map[string]any{"action": "list_sessions"})
	if emptyRes.IsError || len(emptyBody["sessions"].([]any)) != 0 {
		t.Fatalf("初始 gui list_sessions 期望空列表: isErr=%v body=%+v", emptyRes.IsError, emptyBody)
	}
	res1, b1 := callEngineMCPTool(t, srv, 3, protocol.ToolNameGUI, map[string]any{
		"action": "open_session", "target": "ops@10.20.0.1:22", "session_kind": "x11", "display_num": 1,
	})
	res2, b2 := callEngineMCPTool(t, srv, 4, protocol.ToolNameGUI, map[string]any{
		"action": "open_session", "target": "ops@10.20.0.1:22", "session_kind": "vnc", "display_num": 2,
	})
	if res1.IsError || res2.IsError {
		t.Fatalf("gui open_session 失败: b1=%+v b2=%+v", b1, b2)
	}
	tok1, _ := b1["handle_token"].(string)
	tok2, _ := b2["handle_token"].(string)

	listRes, listBody := callEngineMCPTool(t, srv, 5, protocol.ToolNameGUI, map[string]any{"action": "list_sessions"})
	sessions, _ := listBody["sessions"].([]any)
	if listRes.IsError || len(sessions) != 2 {
		t.Fatalf("gui list_sessions 期望 2 条活跃会话: isErr=%v body=%+v", listRes.IsError, listBody)
	}
	for _, raw := range sessions {
		s, _ := raw.(map[string]any)
		if s["handle_token"] == "" || s["target"] != "ops@10.20.0.1:22" || s["bound_addr"] == "" || s["remote_target"] == "" {
			t.Fatalf("gui list_sessions 元数据字段不完整: %+v", s)
		}
	}
	if r, b := callEngineMCPTool(t, srv, 6, protocol.ToolNameGUI, map[string]any{
		"action": "close_session", "handle_token": tok1,
	}); r.IsError {
		t.Fatalf("gui close_session 失败: %+v", b)
	}
	afterRes, afterBody := callEngineMCPTool(t, srv, 7, protocol.ToolNameGUI, map[string]any{"action": "list_sessions"})
	afterSessions, _ := afterBody["sessions"].([]any)
	if afterRes.IsError || len(afterSessions) != 1 || afterSessions[0].(map[string]any)["handle_token"] != tok2 {
		t.Fatalf("close_session 后 list_sessions 期望仅余 tok2: isErr=%v body=%+v", afterRes.IsError, afterBody)
	}
	_, _ = callEngineMCPTool(t, srv, 8, protocol.ToolNameGUI, map[string]any{
		"action": "close_session", "handle_token": tok2,
	})
}
