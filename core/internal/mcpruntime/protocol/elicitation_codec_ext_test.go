package protocol_test

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"unicode"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestParseClientCapabilities_VersionMatrixAndFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	var zero protocol.ClientCapabilities
	if zero.IsValid() || !zero.IsZero() || zero.SupportsElicitationForm() || zero.SupportsElicitationURL() || zero.Equal(zero) {
		t.Fatalf("零值 ClientCapabilities 必须严格失败关闭且永不相等")
	}

	assertClientCapabilitiesMatrix(t)
	assertClientCapabilitiesMalformedRejected(t)
}

func assertClientCapabilitiesMatrix(t *testing.T) {
	t.Helper()
	cases := []struct {
		name     string
		ver      string
		raw      string
		wantForm bool
		wantURL  bool
	}{
		{"legacy_empty", protocol.LegacyProtocolVersion, ``, false, false},
		{"legacy_elicit_obj", protocol.LegacyProtocolVersion, `{"elicitation":{}}`, false, false},
		{"legacy_elicit_both", protocol.LegacyProtocolVersion, `{"elicitation":{"form":{},"url":{}}}`, false, false},
		{"20250326_elicit_both", protocol.ProtocolVersion20250326, `{"elicitation":{"form":{},"url":{}}}`, false, false},
		{"20250618_empty", protocol.ProtocolVersion20250618, ``, false, false},
		{"20250618_null_top", protocol.ProtocolVersion20250618, `null`, false, false},
		{"20250618_missing_elicit", protocol.ProtocolVersion20250618, `{"roots":{"listChanged":true},"sampling":{},"experimental":{},"tasks":{}}`, false, false},
		{"20250618_null_elicit", protocol.ProtocolVersion20250618, `{"elicitation":null}`, false, false},
		{"20250618_empty_elicit", protocol.ProtocolVersion20250618, `{"elicitation":{}}`, true, false},
		{"20250618_form_only", protocol.ProtocolVersion20250618, `{"elicitation":{"form":{}}}`, true, false},
		{"20250618_url_only_frozen", protocol.ProtocolVersion20250618, `{"elicitation":{"url":{}}}`, false, false},
		{"20250618_both_url_frozen", protocol.ProtocolVersion20250618, `{"elicitation":{"form":{},"url":{}}}`, true, false},
		{"20251125_null_elicit", protocol.LatestProtocolVersion, `{"elicitation":null}`, false, false},
		{"20251125_empty_elicit_compat", protocol.LatestProtocolVersion, `{"elicitation":{}}`, true, false},
		{"20251125_form_only", protocol.LatestProtocolVersion, `{"roots":{},"elicitation":{"form":{}}}`, true, false},
		{"20251125_url_only", protocol.LatestProtocolVersion, `{"elicitation":{"url":{}}}`, false, true},
		{"20251125_both", protocol.LatestProtocolVersion, `{"elicitation":{"form":{},"url":{}}}`, true, true},
		{"20251125_null_subkeys", protocol.LatestProtocolVersion, `{"elicitation":{"form":null,"url":null}}`, false, false},
		{"20251125_unknown_subkey_only", protocol.LatestProtocolVersion, `{"elicitation":{"future":{}}}`, false, false},
		{"20251125_form_with_unknown_subkey", protocol.LatestProtocolVersion, `{"elicitation":{"form":{},"future":{"x":1}}}`, true, false},
	}
	for _, tc := range cases {
		caps, err := protocol.ParseClientCapabilities(tc.ver, jsontext.Value(tc.raw))
		if err != nil || !caps.IsValid() || caps.IsZero() {
			t.Fatalf("%s 解析失败: caps=%+v err=%v", tc.name, caps, err)
		}
		if caps.SupportsElicitationForm() != tc.wantForm || caps.SupportsElicitationURL() != tc.wantURL {
			t.Fatalf("%s 能力失配: got=(form=%v,url=%v) want=(form=%v,url=%v)",
				tc.name, caps.SupportsElicitationForm(), caps.SupportsElicitationURL(), tc.wantForm, tc.wantURL)
		}
	}
	c1, _ := protocol.ParseClientCapabilities(protocol.LatestProtocolVersion, jsontext.Value(`{"elicitation":{"form":{}}}`))
	c2, _ := protocol.ParseClientCapabilities(protocol.ProtocolVersion20250618, jsontext.Value(`{"elicitation":{}}`))
	c3, _ := protocol.ParseClientCapabilities(protocol.LatestProtocolVersion, jsontext.Value(`{"elicitation":{"url":{}}}`))
	if !c1.Equal(c2) || c1.Equal(c3) {
		t.Fatalf("ClientCapabilities.Equal 语义失配")
	}
}

func assertClientCapabilitiesMalformedRejected(t *testing.T) {
	t.Helper()
	badPayloads := []string{
		`[]`,
		`true`,
		`123`,
		`"form"`,
		`{not-json`,
		`{"elicitation":true}`,
		`{"elicitation":[]}`,
		`{"elicitation":"form"}`,
		`{"elicitation":1}`,
		`{"elicitation":{"form":true}}`,
		`{"elicitation":{"form":[]}}`,
		`{"elicitation":{"url":"https://example.invalid"}}`,
		`{"elicitation":{"url":123}}`,
	}
	for _, ver := range protocol.SupportedProtocolVersions() {
		for _, bad := range badPayloads {
			if caps, err := protocol.ParseClientCapabilities(ver, jsontext.Value(bad)); !errors.Is(err, protocol.ErrInvalidParams) || caps.IsValid() {
				t.Fatalf("版本 %s 畸形能力 %s 期望 ErrInvalidParams，实际 caps=%+v err=%v", ver, bad, caps, err)
			}
		}
	}
	for _, badVer := range []string{"", "1999-01-01", "unknown"} {
		if _, err := protocol.ParseClientCapabilities(badVer, jsontext.Value(`{}`)); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("非法版本 %q 期望 ErrInvalidParams，实际=%v", badVer, err)
		}
	}
}

func TestElicitActionSchemaAndRequestConstruction(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertElicitActionCodec(t)
	assertApprovalElicitSchemaContract(t)
	assertNewApprovalElicitRequestContract(t)
}

func assertElicitActionCodec(t *testing.T) {
	t.Helper()
	var zero protocol.ElicitAction
	if zero.IsValid() || !zero.IsZero() || zero.String() != "" {
		t.Fatalf("零值 ElicitAction 必须无效")
	}
	if _, err := zero.MarshalText(); !errors.Is(err, protocol.ErrElicitationInvalid) {
		t.Fatalf("零值 ElicitAction.MarshalText 期望 ErrElicitationInvalid，实际=%v", err)
	}
	assertValidElicitActions(t)
	for _, bad := range []string{"", "ACCEPT", "allow", "reject", "unknown"} {
		if got, err := protocol.ParseElicitAction(bad); !errors.Is(err, protocol.ErrElicitationInvalid) || got.IsValid() {
			t.Fatalf("非法动作 %q 期望 ErrElicitationInvalid，实际 got=%v err=%v", bad, got, err)
		}
	}
}

func assertValidElicitActions(t *testing.T) {
	t.Helper()
	for _, want := range []struct {
		raw string
		act protocol.ElicitAction
	}{
		{"accept", protocol.ElicitActionAccept},
		{"decline", protocol.ElicitActionDecline},
		{"cancel", protocol.ElicitActionCancel},
	} {
		got, err := protocol.ParseElicitAction(want.raw)
		if err != nil || got != want.act || !got.IsValid() || got.String() != want.raw {
			t.Fatalf("ParseElicitAction(%q) 失配: got=%v err=%v", want.raw, got, err)
		}
		txt, err := got.MarshalText()
		if err != nil || string(txt) != want.raw {
			t.Fatalf("MarshalText(%v) 失配: %q %v", got, txt, err)
		}
		var round protocol.ElicitAction
		if err := round.UnmarshalText(txt); err != nil || round != got {
			t.Fatalf("UnmarshalText(%q) 失配: %v %v", txt, round, err)
		}
	}
}

func assertApprovalElicitSchemaContract(t *testing.T) {
	t.Helper()
	s1, err := protocol.ApprovalElicitSchema()
	if err != nil {
		t.Fatalf("ApprovalElicitSchema: %v", err)
	}
	s2, err := protocol.ApprovalElicitSchema()
	if err != nil || string(s1) != string(s2) {
		t.Fatalf("ApprovalElicitSchema 必须完全确定性")
	}
	for _, r := range string(s1) {
		if unicode.Is(unicode.Han, r) || (r >= 0x3000 && r <= 0x303F) || (r >= 0xFF00 && r <= 0xFFEF) {
			t.Fatalf("ApprovalElicitSchema 必须纯英文，发现字符 %q", r)
		}
	}
	var obj map[string]any
	if err := jsonv2.Unmarshal(s1, &obj); err != nil {
		t.Fatalf("解析 ApprovalElicitSchema 失败: %v", err)
	}
	props := obj["properties"].(map[string]any)
	confirm := props["confirm"].(map[string]any)
	comment := props["comment"].(map[string]any)
	if obj["type"] != "object" || confirm["type"] != "boolean" || confirm["default"] != false ||
		comment["type"] != "string" || comment["maxLength"] != float64(256) {
		t.Fatalf("ApprovalElicitSchema 字段契约失配: %+v", obj)
	}
	reqList := obj["required"].([]any)
	if len(reqList) != 1 || reqList[0] != "confirm" {
		t.Fatalf("ApprovalElicitSchema required 必须精确为 [\"confirm\"]，实际=%v", reqList)
	}
}

func assertNewApprovalElicitRequestContract(t *testing.T) {
	t.Helper()
	id, _ := protocol.StringRequestID("xops-elicit-deadbeef")

	req1125, err := protocol.NewApprovalElicitRequest(id, protocol.LatestProtocolVersion, "[DANGEROUS] Approve\nNode: prod-1\r\x1b[31m\u202e")
	if err != nil {
		t.Fatalf("2025-11-25 NewApprovalElicitRequest 失败: %v", err)
	}
	raw1125, err := req1125.MarshalCanonical()
	if err != nil {
		t.Fatalf("MarshalCanonical 2025-11-25: %v", err)
	}
	if err := protocol.ValidateSingleLineJSON(raw1125); err != nil {
		t.Fatalf("出站 elicitation 请求必须为单行安全 JSON: %v", err)
	}
	var p1125 protocol.ElicitRequestParams
	if err := protocol.UnmarshalStrict(req1125.Params, &p1125); err != nil {
		t.Fatalf("解码 2025-11-25 params 失败: %v", err)
	}
	if p1125.Mode != protocol.ElicitModeForm || !strings.Contains(p1125.Message, "\nNode: prod-1") || strings.ContainsAny(p1125.Message, "\r\x1b\u202e") {
		t.Fatalf("2025-11-25 params 失配或未净化: %+v", p1125)
	}

	req0618, err := protocol.NewApprovalElicitRequest(id, protocol.ProtocolVersion20250618, "Approve operation")
	if err != nil {
		t.Fatalf("2025-06-18 NewApprovalElicitRequest 失败: %v", err)
	}
	if strings.Contains(string(req0618.Params), `"mode"`) {
		t.Fatalf("2025-06-18 请求不得包含 mode 字段: %s", req0618.Params)
	}
	assertNewApprovalElicitRequestRejections(t, id)
}

func assertNewApprovalElicitRequestRejections(t *testing.T, id protocol.RequestID) {
	t.Helper()
	for _, oldVer := range []string{protocol.LegacyProtocolVersion, protocol.ProtocolVersion20250326} {
		if _, err := protocol.NewApprovalElicitRequest(id, oldVer, "Approve"); !errors.Is(err, protocol.ErrElicitationUnsupported) {
			t.Fatalf("旧版本 %s 期望 ErrElicitationUnsupported，实际=%v", oldVer, err)
		}
	}
	if _, err := protocol.NewApprovalElicitRequest(id, "bad-ver", "Approve"); !errors.Is(err, protocol.ErrElicitationInvalid) {
		t.Fatalf("非法版本期望 ErrElicitationInvalid，实际=%v", err)
	}
	var zeroID protocol.RequestID
	if _, err := protocol.NewApprovalElicitRequest(zeroID, protocol.LatestProtocolVersion, "Approve"); !errors.Is(err, protocol.ErrInvalidRequestID) {
		t.Fatalf("无效 ID 期望 ErrInvalidRequestID，实际=%v", err)
	}
	for _, badMsg := range []string{"", "   \n\t ", "\x00\u202e", strings.Repeat("A", protocol.MaxElicitMessageBytes+1), strings.Repeat("A", protocol.MaxElicitMessageBytes-2) + "\u202e"} {
		if _, err := protocol.NewApprovalElicitRequest(id, protocol.LatestProtocolVersion, badMsg); !errors.Is(err, protocol.ErrElicitationInvalid) {
			t.Fatalf("非法/超长消息(len=%d)期望 ErrElicitationInvalid，实际=%v", len(badMsg), err)
		}
	}
}

func TestDecodeApprovalElicitResultAndResponse_StrictFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	var zero protocol.ApprovalElicitOutcome
	if zero.IsValid() || !zero.IsZero() || zero.Approved() || zero.Canceled() || !zero.Denied() || zero.Equal(zero) {
		t.Fatalf("零值 ApprovalElicitOutcome 必须严格失败关闭拒绝")
	}

	assertValidElicitOutcomes(t)
	assertMalformedElicitResultsRejected(t)
	assertDecodeApprovalElicitResponse(t)
}

func assertValidElicitOutcomes(t *testing.T) {
	t.Helper()
	dec, err := protocol.DecodeApprovalElicitResult(jsontext.Value(`{"action":"decline","content":null,"_meta":{"ui":"dialog"}}`))
	if err != nil || !dec.IsValid() || dec.Action() != protocol.ElicitActionDecline || dec.Decision() != ports.ApprovalDecisionDenied || dec.Approved() || !dec.Denied() || dec.Canceled() {
		t.Fatalf("decline 映射失配: out=%+v err=%v", dec, err)
	}

	can, err := protocol.DecodeApprovalElicitResult(jsontext.Value(`{"action":"cancel","content":{}}`))
	if err != nil || !can.IsValid() || can.Action() != protocol.ElicitActionCancel || can.Decision() != ports.ApprovalDecisionCanceled || can.Approved() || can.Denied() || !can.Canceled() {
		t.Fatalf("cancel 映射失配: out=%+v err=%v", can, err)
	}

	app, err := protocol.DecodeApprovalElicitResult(jsontext.Value(`{"action":"accept","content":{"confirm":true,"comment":" ok\r\n\u202e "}}`))
	if err != nil || !app.IsValid() || !app.Approved() || app.Denied() || app.Canceled() || app.Decision() != ports.ApprovalDecisionApproved || strings.ContainsAny(
		app.Comment(),
		"\r\n\u202e",
	) || !strings.HasPrefix(app.Comment(), "ok") {
		t.Fatalf("accept+confirm=true 映射失配: out=%+v comment=%q err=%v", app, app.Comment(), err)
	}

	den, err := protocol.DecodeApprovalElicitResult(jsontext.Value(`{"action":"accept","content":{"confirm":false,"comment":"wrong host"}}`))
	if err != nil || !den.IsValid() || den.Approved() || !den.Denied() || den.Decision() != ports.ApprovalDecisionDenied || den.Comment() != "wrong host" {
		t.Fatalf("accept+confirm=false 映射失配: out=%+v err=%v", den, err)
	}

	app2, err := protocol.DecodeApprovalElicitResult(jsontext.Value(`{"action":"accept","content":{"confirm":true}}`))
	if err != nil || !app2.Approved() || app2.Comment() != "" || app.Equal(app2) {
		t.Fatalf("accept 无 comment 映射失配: out=%+v err=%v", app2, err)
	}
}

func assertMalformedElicitResultsRejected(t *testing.T) {
	t.Helper()
	over256 := strings.Repeat("a", protocol.MaxElicitCommentBytes+1)
	bidiExpandedOver256 := strings.Repeat("a", protocol.MaxElicitCommentBytes-2) + "\u202e"
	badCases := []string{
		``,
		`null`,
		`[]`,
		`"accept"`,
		`{not-json`,
		`{}`,
		`{"action":null}`,
		`{"action":"allow","content":{"confirm":true}}`,
		`{"action":"ACCEPT","content":{"confirm":true}}`,
		`{"action":"decline","extra":1}`,
		`{"action":"decline","content":"garbage"}`,
		`{"action":"decline","content":[1,2]}`,
		`{"action":"cancel","_meta":"bad"}`,
		`{"action":"cancel","content":123}`,
		`{"action":"cancel","content":true}`,
		`{"action":"accept"}`,
		`{"action":"accept","content":null}`,
		`{"action":"accept","content":[]}`,
		`{"action":"accept","content":{}}`,
		`{"action":"accept","content":{"confirm":null}}`,
		`{"action":"accept","content":{"confirm":"true"}}`,
		`{"action":"accept","content":{"confirm":1}}`,
		`{"action":"accept","content":{"confirm":true,"extra":1}}`,
		`{"action":"accept","content":{"confirm":true,"comment":123}}`,
		`{"action":"accept","content":{"confirm":true,"comment":"` + over256 + `"}}`,
		`{"action":"accept","content":{"confirm":true,"comment":"` + bidiExpandedOver256 + `"}}`,
	}
	for _, raw := range badCases {
		if out, err := protocol.DecodeApprovalElicitResult(jsontext.Value(raw)); !errors.Is(err, protocol.ErrElicitationInvalid) || out.IsValid() || out.Approved() {
			t.Fatalf("畸形响应 %q 期望 ErrElicitationInvalid，实际 out=%+v err=%v", raw, out, err)
		}
	}
}

func assertDecodeApprovalElicitResponse(t *testing.T) {
	t.Helper()
	dig, err := security.ParseDigest("sha256:" + strings.Repeat("a", 64))
	if err != nil {
		t.Fatalf("ParseDigest: %v", err)
	}
	id, _ := protocol.StringRequestID("elicit-42")

	okResp := protocol.Response{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      algebraic.Some(id),
		Result:  jsontext.Value(`{"action":"accept","content":{"confirm":true,"comment":"approved by ops"}}`),
	}
	decResp, err := protocol.DecodeApprovalElicitResponse(okResp, dig)
	if err != nil || !decResp.Approved() || decResp.Channel() != ports.ApprovalChannelMCPElicitation || !decResp.EnvelopeDigest().Equal(dig) || decResp.Comment() != "approved by ops" {
		t.Fatalf("DecodeApprovalElicitResponse 正常路径失配: resp=%+v err=%v", decResp, err)
	}

	rpcErrResp := protocol.Response{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      algebraic.Some(id),
		Error:   &protocol.RPCError{Code: -32601, Message: "client rejected\r\n\x1b[31m\u202e"},
	}
	badOut, err := protocol.DecodeApprovalElicitResponse(rpcErrResp, dig)
	if !errors.Is(err, protocol.ErrElicitationInvalid) || badOut.IsValid() || badOut.Approved() {
		t.Fatalf("RPC error 响应期望 ErrElicitationInvalid，实际 resp=%+v err=%v", badOut, err)
	}
	if !strings.Contains(err.Error(), "code=-32601") || strings.ContainsAny(err.Error(), "\r\n\x1b\u202e") {
		t.Fatalf("RPC error 错误文本未正确净化或缺失错误码: %q", err.Error())
	}

	var zeroDigest security.Digest
	if _, err := protocol.DecodeApprovalElicitResponse(okResp, zeroDigest); !errors.Is(err, protocol.ErrElicitationInvalid) {
		t.Fatalf("无效摘要期望 ErrElicitationInvalid，实际=%v", err)
	}
	for _, bad := range []protocol.Response{
		{JSONRPC: "1.0", ID: algebraic.Some(id), Result: okResp.Result},
		{JSONRPC: protocol.JSONRPCVersion, Result: okResp.Result},
		{JSONRPC: protocol.JSONRPCVersion, ID: algebraic.Some(id)},
		{JSONRPC: protocol.JSONRPCVersion, ID: algebraic.Some(id), Result: okResp.Result, Error: rpcErrResp.Error},
	} {
		if _, err := protocol.DecodeApprovalElicitResponse(bad, dig); !errors.Is(err, protocol.ErrElicitationInvalid) {
			t.Fatalf("畸形 Response %+v 期望 ErrElicitationInvalid，实际=%v", bad, err)
		}
	}
}

func FuzzDecodeApprovalElicitResult(f *testing.F) {
	for _, s := range []string{
		`{"action":"accept","content":{"confirm":true,"comment":"ok"}}`,
		`{"action":"accept","content":{"confirm":false}}`,
		`{"action":"decline"}`,
		`{"action":"cancel"}`,
		`{"action":"accept","content":{}}`,
		`null`,
		`{}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		out, err := protocol.DecodeApprovalElicitResult(jsontext.Value(raw))
		if err != nil {
			if out.IsValid() || out.Approved() {
				t.Fatalf("错误时结果必须无效且未批准: %+v err=%v", out, err)
			}
			return
		}
		if !out.IsValid() || len(out.Comment()) > protocol.MaxElicitCommentBytes {
			t.Fatalf("解码成功但结果违例: %+v", out)
		}
		if out.Approved() != (out.Action() == protocol.ElicitActionAccept && out.Decision() == ports.ApprovalDecisionApproved) {
			t.Fatalf("Approved 语义不变量违例: %+v", out)
		}
	})
}
