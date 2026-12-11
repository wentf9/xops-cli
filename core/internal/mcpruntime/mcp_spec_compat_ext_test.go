package mcpruntime_test

import (
	jsonv2 "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
)

func TestMCPRuntime_SpecMetaAndClientInfoCompat(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newMCPUnitRig(t, mcpUnitOpts{})
	defer rig.close(t)

	assertInitializeVersionAndClientInfoCompat(t, rig.srv)
	assertNotificationAndPingMetaCompat(t, rig.srv)
	assertListToolsMetaCompat(t, rig.srv)
	assertToolsCallMetaAndStrictGuards(t, rig.srv)
}

func assertInitializeVersionAndClientInfoCompat(t *testing.T, srv *mcpruntime.Server) {
	t.Helper()
	initCases := []struct {
		name    string
		params  map[string]any
		wantVer string
	}{
		{
			name: "2025-11-25_full_clientInfo_and_meta",
			params: map[string]any{
				"protocolVersion": protocol.LatestProtocolVersion,
				"capabilities":    map[string]any{"roots": map[string]any{"listChanged": true}},
				"clientInfo": map[string]any{
					"name":        "antigravity-cli",
					"title":       "Antigravity CLI",
					"version":     "2.0.0",
					"description": "AI agent client",
					"websiteUrl":  "https://example.invalid",
					"icons":       []map[string]any{{"src": "https://example.invalid/icon.png", "mimeType": "image/png"}},
				},
				"_meta": map[string]any{"progressToken": "init-1", "antigravity/session": "s-1"},
			},
			wantVer: protocol.LatestProtocolVersion,
		},
		{
			name: "2025-06-18_with_title_and_meta",
			params: map[string]any{
				"protocolVersion": protocol.ProtocolVersion20250618,
				"capabilities":    map[string]any{},
				"clientInfo":      map[string]any{"name": "sdk", "title": "SDK", "version": "1.2"},
				"_meta":           map[string]any{"progressToken": 1},
			},
			wantVer: protocol.ProtocolVersion20250618,
		},
		{
			name: "2025-03-26_and_2024-11-05_compat",
			params: map[string]any{
				"protocolVersion": protocol.LegacyProtocolVersion,
				"clientInfo":      map[string]any{"name": "legacy", "version": "1.0"},
			},
			wantVer: protocol.LegacyProtocolVersion,
		},
		{
			name: "future_version_falls_back_to_latest",
			params: map[string]any{
				"protocolVersion": "2099-01-01",
				"clientInfo":      map[string]any{"name": "future", "version": "9.0"},
			},
			wantVer: protocol.LatestProtocolVersion,
		},
	}
	for i, tc := range initCases {
		resp := callRPC(t, srv, int64(10+i), protocol.MethodInitialize, tc.params)
		if resp.Error != nil {
			t.Fatalf("%s initialize 失败: %+v", tc.name, resp.Error)
		}
		var res protocol.InitializeResult
		requireNoErr(t, jsonv2.Unmarshal(resp.Result, &res), "Unmarshal InitializeResult")
		if res.ProtocolVersion != tc.wantVer {
			t.Fatalf("%s 协商版本失配: got=%q want=%q", tc.name, res.ProtocolVersion, tc.wantVer)
		}
	}

	badInits := []map[string]any{
		{"protocolVersion": protocol.LatestProtocolVersion, "_meta": "bad"},
		{"protocolVersion": protocol.LatestProtocolVersion, "capabilities": "bad"},
		{"protocolVersion": protocol.LatestProtocolVersion, "clientInfo": map[string]any{"name": "c", "version": "1", "icons": "bad"}},
		{"protocolVersion": protocol.LatestProtocolVersion, "clientInfo": map[string]any{"name": "c", "version": "1", "extra": 1}},
	}
	for i, bad := range badInits {
		resp := callRPC(t, srv, int64(30+i), protocol.MethodInitialize, bad)
		if resp.Error == nil || resp.Error.Code != protocol.CodeInvalidParams {
			t.Fatalf("非法 initialize[%d] 期望 CodeInvalidParams(-32602)，实际=%+v", i, resp.Error)
		}
	}
}

func assertNotificationAndPingMetaCompat(t *testing.T, srv *mcpruntime.Server) {
	t.Helper()
	_, hasResp, err := srv.HandleMessage(t.Context(), []byte(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{"_meta":{"client":"antigravity"}}}`))
	requireNoErr(t, err, "notifications/initialized with _meta")
	if hasResp {
		t.Fatalf("带 _meta 的通知报文不得返回响应")
	}

	for i, params := range []any{nil, map[string]any{}, map[string]any{"_meta": map[string]any{"progressToken": 7}}} {
		if resp := callRPC(t, srv, int64(50+i), protocol.MethodPing, params); resp.Error != nil {
			t.Fatalf("ping[%d] 失败: %+v", i, resp.Error)
		}
	}
	for i, bad := range []any{map[string]any{"_meta": "bad"}, map[string]any{"extra": 1}} {
		if resp := callRPC(t, srv, int64(60+i), protocol.MethodPing, bad); resp.Error == nil || resp.Error.Code != protocol.CodeInvalidParams {
			t.Fatalf("非法 ping[%d] 期望 -32602，实际=%+v", i, resp.Error)
		}
	}
}

func assertListToolsMetaCompat(t *testing.T, srv *mcpruntime.Server) {
	t.Helper()
	for i, params := range []any{nil, map[string]any{}, map[string]any{"cursor": nil}, map[string]any{"_meta": map[string]any{"progressToken": "ls-1"}}} {
		resp := callRPC(t, srv, int64(70+i), protocol.MethodToolsList, params)
		if resp.Error != nil {
			t.Fatalf("tools/list[%d] 失败: %+v", i, resp.Error)
		}
		var listRes protocol.ListToolsResult
		requireNoErr(t, jsonv2.Unmarshal(resp.Result, &listRes), "Unmarshal ListToolsResult")
		if len(listRes.Tools) != 7 {
			t.Fatalf("tools/list[%d] 期望 7 个工具，实际=%d", i, len(listRes.Tools))
		}
	}
	for i, bad := range []any{map[string]any{"cursor": "unknown-page"}, map[string]any{"_meta": 123}, map[string]any{"extra": 1}} {
		if resp := callRPC(t, srv, int64(80+i), protocol.MethodToolsList, bad); resp.Error == nil || resp.Error.Code != protocol.CodeInvalidParams {
			t.Fatalf("非法 tools/list[%d] 期望 -32602，实际=%+v", i, resp.Error)
		}
	}
}

func assertToolsCallMetaAndStrictGuards(t *testing.T, srv *mcpruntime.Server) {
	t.Helper()
	validMetas := []any{
		map[string]any{"progressToken": 42, "antigravity/call_id": "call-1"},
		map[string]any{"progressToken": "tok-str"},
		map[string]any{},
		nil,
	}
	for i, metaVal := range validMetas {
		resp := callRPC(t, srv, int64(100+i), protocol.MethodToolsCall, map[string]any{
			"name":      protocol.ToolNameNodes,
			"arguments": map[string]any{"action": "list_nodes"},
			"_meta":     metaVal,
		})
		if resp.Error != nil {
			t.Fatalf("带 _meta[%d] 的 tools/call 失败: %+v", i, resp.Error)
		}
		var res protocol.CallToolResult
		requireNoErr(t, jsonv2.Unmarshal(resp.Result, &res), "Unmarshal CallToolResult")
		if res.IsError {
			t.Fatalf("带 _meta[%d] 的 nodes list_nodes 不应返回工具错误: %s", i, res.StructuredContent)
		}
	}

	badCalls := []map[string]any{
		{"name": protocol.ToolNameNodes, "arguments": map[string]any{"action": "list_nodes"}, "_meta": "bad"},
		{"name": protocol.ToolNameNodes, "arguments": map[string]any{"action": "list_nodes"}, "extra": 1},
		{"name": protocol.ToolNameNodes, "arguments": []int{1, 2}},
		{"name": protocol.ToolNameNodes, "arguments": "not-an-object"},
	}
	for i, bad := range badCalls {
		resp := callRPC(t, srv, int64(120+i), protocol.MethodToolsCall, bad)
		if resp.Error == nil || resp.Error.Code != protocol.CodeInvalidParams {
			t.Fatalf("非法 tools/call[%d] 期望 -32602，实际=%+v", i, resp.Error)
		}
	}
}

func TestMCPRuntime_StreamableHTTPProtocolVersionHeaderAndMeta(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newMCPUnitRig(t, mcpUnitOpts{})
	defer rig.close(t)

	_, err := rig.srv.Prepare(t.Context())
	requireNoErr(t, err, "Prepare")
	h := rig.srv.Handler()

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize",` +
		`"params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"http-cli","title":"HTTP CLI","version":"1.0"},"_meta":{"progressToken":"h1"}}}`
	initRec := doLocalHTTPWithProto(h, http.MethodPost, "/mcp", "application/json", "", "", initBody)
	sid := initRec.Header().Get("Mcp-Session-Id")
	if initRec.Code != http.StatusOK || sid == "" || !strings.Contains(initRec.Body.String(), `"protocolVersion":"2025-06-18"`) {
		t.Fatalf("HTTP initialize 失配: code=%d sid=%q body=%s", initRec.Code, sid, initRec.Body.String())
	}

	callBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nodes","arguments":{"action":"list_nodes"},"_meta":{"progressToken":2}}}`
	for _, protoHdr := range []string{"", protocol.ProtocolVersion20250618, protocol.LatestProtocolVersion} {
		rec := doLocalHTTPWithProto(h, http.MethodPost, "/mcp", "application/json", sid, protoHdr, callBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /mcp MCP-Protocol-Version=%q 期望 200，实际=%d body=%s", protoHdr, rec.Code, rec.Body.String())
		}
		var rpcResp protocol.Response
		requireNoErr(t, jsonv2.Unmarshal(rec.Body.Bytes(), &rpcResp), "Unmarshal HTTP tools/call resp")
		if rpcResp.Error != nil {
			t.Fatalf("HTTP tools/call 返回 JSON-RPC 错误: %+v", rpcResp.Error)
		}
	}
	assertHTTPRejectsUnsupportedProtoVersion(t, h, sid, callBody)
}

func assertHTTPRejectsUnsupportedProtoVersion(t *testing.T, h http.Handler, sid, callBody string) {
	t.Helper()
	badPost := doLocalHTTPWithProto(h, http.MethodPost, "/mcp", "application/json", sid, "1999-01-01", callBody)
	if badPost.Code != http.StatusBadRequest || !strings.Contains(badPost.Body.String(), `"invalid_protocol_version"`) {
		t.Fatalf("非法 MCP-Protocol-Version POST 期望 400 invalid_protocol_version，实际=%d body=%s", badPost.Code, badPost.Body.String())
	}

	badGetReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/mcp", nil)
	badGetReq.Host = "127.0.0.1:8080"
	badGetReq.Header.Set("Mcp-Session-Id", sid)
	badGetReq.Header.Set("Accept", "text/event-stream")
	badGetReq.Header.Set("MCP-Protocol-Version", "1999-01-01")
	badGetRec := httptest.NewRecorder()
	h.ServeHTTP(badGetRec, badGetReq)
	if badGetRec.Code != http.StatusBadRequest || !strings.Contains(badGetRec.Body.String(), `"invalid_protocol_version"`) {
		t.Fatalf("非法 MCP-Protocol-Version GET 期望 400 invalid_protocol_version，实际=%d body=%s", badGetRec.Code, badGetRec.Body.String())
	}

	badDel := doLocalHTTPWithProto(h, http.MethodDelete, "/mcp", "", sid, "1999-01-01", "")
	if badDel.Code != http.StatusBadRequest {
		t.Fatalf("非法 MCP-Protocol-Version DELETE 期望 400，实际=%d body=%s", badDel.Code, badDel.Body.String())
	}
	okDel := doLocalHTTPWithProto(h, http.MethodDelete, "/mcp", "", sid, protocol.ProtocolVersion20250618, "")
	if okDel.Code != http.StatusNoContent {
		t.Fatalf("合法 MCP-Protocol-Version DELETE 期望 204，实际=%d body=%s", okDel.Code, okDel.Body.String())
	}
}

func doLocalHTTPWithProto(h http.Handler, method, path, ct, sid, protoVer, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://127.0.0.1:8080"+path, strings.NewReader(body))
	req.Host = "127.0.0.1:8080"
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	if protoVer != "" {
		req.Header.Set("MCP-Protocol-Version", protoVer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
