package protocol_test

import (
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
)

func TestProtocolVersionNegotiationAndSupport(t *testing.T) {
	defer goleak.VerifyNone(t)

	wantSupported := []string{
		protocol.LatestProtocolVersion,
		protocol.ProtocolVersion20250618,
		protocol.ProtocolVersion20250326,
		protocol.LegacyProtocolVersion,
	}
	got := protocol.SupportedProtocolVersions()
	if !slices.Equal(got, wantSupported) {
		t.Fatalf("SupportedProtocolVersions 失配: got=%v want=%v", got, wantSupported)
	}
	got[0] = "tampered"
	if !slices.Equal(protocol.SupportedProtocolVersions(), wantSupported) {
		t.Fatalf("SupportedProtocolVersions 必须返回独立副本")
	}

	for _, ver := range wantSupported {
		if !protocol.IsSupportedProtocolVersion(ver) {
			t.Fatalf("受支持版本 %q 必须返回 true", ver)
		}
		if negotiated := protocol.NegotiateProtocolVersion(ver); negotiated != ver {
			t.Fatalf("NegotiateProtocolVersion(%q) 期望原样采纳，实际=%q", ver, negotiated)
		}
	}
	for _, bad := range []string{"", "1999-01-01", "2099-12-31", "2025-11-25 ", "invalid"} {
		if protocol.IsSupportedProtocolVersion(bad) {
			t.Fatalf("非法或未知版本 %q 必须返回 false", bad)
		}
		if negotiated := protocol.NegotiateProtocolVersion(bad); negotiated != protocol.LatestProtocolVersion {
			t.Fatalf("未知版本 %q 期望回退 LatestProtocolVersion(%q)，实际=%q", bad, protocol.LatestProtocolVersion, negotiated)
		}
	}
}

func TestMCPParams_MetaAndExtendedImplementationStrictDecode(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertCallToolParamsMetaDecode(t)
	assertInitializeParamsExtendedDecode(t)
	assertListAndPingParamsMetaDecode(t)
	assertOptionalJSONObjectCheck(t)
	assertCanonicalResultsOmitEmptyOptionalFields(t)
}

func assertCallToolParamsMetaDecode(t *testing.T) {
	t.Helper()
	validPayloads := []string{
		`{"name":"nodes","arguments":{"action":"list_nodes"},"_meta":{"progressToken":1,"antigravity/trace":"t-1"}}`,
		`{"name":"nodes","arguments":{"action":"list_nodes"},"_meta":{"progressToken":"tok-abc","nested":{"k":[1,2]}}}`,
		`{"name":"nodes","arguments":{"action":"list_nodes"},"_meta":{}}`,
		`{"name":"nodes","arguments":{"action":"list_nodes"},"_meta":null}`,
		`{"name":"nodes"}`,
	}
	for _, raw := range validPayloads {
		var p protocol.CallToolParams
		if err := protocol.UnmarshalStrict([]byte(raw), &p); err != nil || p.Name != "nodes" {
			t.Fatalf("合法 CallToolParams 解码失败: raw=%s p=%+v err=%v", raw, p, err)
		}
	}
	invalidPayloads := []string{
		`{"name":"nodes","arguments":{},"_meta":"not-an-object"}`,
		`{"name":"nodes","arguments":{},"_meta":123}`,
		`{"name":"nodes","arguments":{},"_meta":[1,2]}`,
		`{"name":"nodes","arguments":{},"unknown":1}`,
	}
	for _, raw := range invalidPayloads {
		var p protocol.CallToolParams
		if err := protocol.UnmarshalStrict([]byte(raw), &p); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("非法 CallToolParams 期望 ErrInvalidParams，raw=%s 实际=%v", raw, err)
		}
	}
}

func assertInitializeParamsExtendedDecode(t *testing.T) {
	t.Helper()
	validInit := `{
		"protocolVersion": "2025-11-25",
		"capabilities": {"roots": {"listChanged": true}},
		"clientInfo": {
			"name": "antigravity-cli",
			"title": "Antigravity CLI",
			"version": "2.0.0",
			"description": "Agentic CLI client",
			"websiteUrl": "https://example.invalid",
			"icons": [{"src": "https://example.invalid/icon.png", "mimeType": "image/png", "sizes": ["48x48"], "theme": "dark"}]
		},
		"_meta": {"progressToken": "init-1", "vendor/session": "s-1"}
	}`
	var p protocol.InitializeParams
	if err := protocol.UnmarshalStrict([]byte(validInit), &p); err != nil {
		t.Fatalf("含扩展 clientInfo 与 _meta 的 InitializeParams 解码失败: %v", err)
	}
	if p.ProtocolVersion != "2025-11-25" || p.ClientInfo.Title != "Antigravity CLI" || len(p.ClientInfo.Icons) != 1 || len(p.Meta) != 2 {
		t.Fatalf("InitializeParams 字段解码失配: %+v", p)
	}

	invalidPayloads := []string{
		`{"protocolVersion":"2025-11-25","_meta":"bad"}`,
		`{"protocolVersion":"2025-11-25","clientInfo":{"name":"c","version":"1","icons":"bad"}}`,
		`{"protocolVersion":"2025-11-25","clientInfo":{"name":"c","version":"1","extra":1}}`,
		`{"protocolVersion":"2025-11-25","unknown":true}`,
	}
	for _, raw := range invalidPayloads {
		var bad protocol.InitializeParams
		if err := protocol.UnmarshalStrict([]byte(raw), &bad); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("非法 InitializeParams 期望 ErrInvalidParams，raw=%s 实际=%v", raw, err)
		}
	}
}

func assertListAndPingParamsMetaDecode(t *testing.T) {
	t.Helper()
	for _, raw := range []string{`{}`, `{"_meta":{"progressToken":"p1"}}`, `{"_meta":null}`, `{"cursor":null}`, `{"cursor":"c-1","_meta":{}}`} {
		var lp protocol.ListToolsParams
		if err := protocol.UnmarshalStrict([]byte(raw), &lp); err != nil {
			t.Fatalf("合法 ListToolsParams 解码失败: raw=%s err=%v", raw, err)
		}
	}
	for _, raw := range []string{`{"_meta":"bad"}`, `{"extra":1}`} {
		var lp protocol.ListToolsParams
		if err := protocol.UnmarshalStrict([]byte(raw), &lp); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("非法 ListToolsParams 期望 ErrInvalidParams: raw=%s err=%v", raw, err)
		}
	}
	for _, raw := range []string{`{}`, `{"_meta":{"progressToken":9}}`, `{"_meta":null}`} {
		var pp protocol.PingParams
		if err := protocol.UnmarshalStrict([]byte(raw), &pp); err != nil {
			t.Fatalf("合法 PingParams 解码失败: raw=%s err=%v", raw, err)
		}
	}
	for _, raw := range []string{`{"_meta":123}`, `{"extra":1}`} {
		var pp protocol.PingParams
		if err := protocol.UnmarshalStrict([]byte(raw), &pp); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("非法 PingParams 期望 ErrInvalidParams: raw=%s err=%v", raw, err)
		}
	}
}

func assertOptionalJSONObjectCheck(t *testing.T) {
	t.Helper()
	for _, okRaw := range []string{"", "   ", "null", "{}", `{"a":1}`} {
		if !protocol.IsOptionalJSONObject(jsontext.Value(okRaw)) {
			t.Fatalf("IsOptionalJSONObject(%q) 期望 true", okRaw)
		}
	}
	for _, badRaw := range []string{"[]", "[1]", `"str"`, "123", "true"} {
		if protocol.IsOptionalJSONObject(jsontext.Value(badRaw)) {
			t.Fatalf("IsOptionalJSONObject(%q) 期望 false", badRaw)
		}
	}
}

func assertCanonicalResultsOmitEmptyOptionalFields(t *testing.T) {
	t.Helper()
	initRaw, err := protocol.MarshalCanonical(protocol.InitializeResult{
		ProtocolVersion: protocol.LatestProtocolVersion,
		Capabilities:    protocol.ServerCapabilities{Tools: &protocol.ToolsCapability{ListChanged: false}},
		ServerInfo:      protocol.ImplementationInfo{Name: "xops-mcp", Version: "2.0.0"},
	})
	if err != nil {
		t.Fatalf("MarshalCanonical InitializeResult: %v", err)
	}
	for _, forbidden := range []string{`"_meta"`, `"title"`, `"description"`, `"websiteUrl"`, `"icons"`} {
		if strings.Contains(string(initRaw), forbidden) {
			t.Fatalf("InitializeResult 未设置可选字段 %s 时必须省略: %s", forbidden, initRaw)
		}
	}
	listRaw, err := protocol.MarshalCanonical(protocol.ListToolsResult{Tools: []protocol.ToolDescriptor{}})
	if err != nil {
		t.Fatalf("MarshalCanonical ListToolsResult: %v", err)
	}
	if strings.Contains(string(listRaw), `"nextCursor"`) || strings.Contains(string(listRaw), `"_meta"`) {
		t.Fatalf("ListToolsResult 未设置可选字段时必须省略: %s", listRaw)
	}
}
