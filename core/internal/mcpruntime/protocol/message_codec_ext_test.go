package protocol_test

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
)

func TestDecodeInboundMessage_ValidVariantsAndExhaustiveSwitch(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertValidInboundRequest(t)
	assertValidInboundNotification(t)
	assertValidInboundResponses(t)
}

func assertValidInboundRequest(t *testing.T) {
	t.Helper()
	msg, err := protocol.DecodeInboundMessage([]byte(`{"jsonrpc":"2.0","id":"req-1","method":"tools/call","params":{"name":"nodes"}}`))
	if err != nil || msg == nil || !msg.IsValid() {
		t.Fatalf("合法字符串 ID 请求解码失败: msg=%#v err=%v", msg, err)
	}
	kind, req, _, _ := classifyInboundExhaustive(t, msg)
	if kind != "request" || req.ID().String() != "req-1" || req.Method() != "tools/call" {
		t.Fatalf("入站请求字段失配: kind=%s id=%s method=%s", kind, req.ID(), req.Method())
	}
	pCopy := req.Params()
	pCopy[0] = 'X'
	if string(req.Params()) != `{"name":"nodes"}` || string(req.Request().Params) != `{"name":"nodes"}` {
		t.Fatalf("InboundRequest.Params 防御性拷贝失效: %s", req.Params())
	}

	intMsg, err := protocol.DecodeInboundMessage([]byte(`{"jsonrpc":"2.0","id":0,"method":"ping"}`))
	if err != nil || intMsg == nil || !intMsg.IsValid() {
		t.Fatalf("合法整数 0 ID 请求解码失败: msg=%#v err=%v", intMsg, err)
	}
	kind2, req2, _, _ := classifyInboundExhaustive(t, intMsg)
	if kind2 != "request" || !req2.ID().Equal(protocol.IntRequestID(0)) || len(req2.Params()) != 0 {
		t.Fatalf("整数 ID 请求失配: kind=%s id=%s params=%q", kind2, req2.ID(), req2.Params())
	}
}

func assertValidInboundNotification(t *testing.T) {
	t.Helper()
	msg, err := protocol.DecodeInboundMessage([]byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"r-1"}}`))
	if err != nil || msg == nil || !msg.IsValid() {
		t.Fatalf("合法通知解码失败: msg=%#v err=%v", msg, err)
	}
	kind, _, notif, _ := classifyInboundExhaustive(t, msg)
	if kind != "notification" || notif.Method() != protocol.MethodCancelledNote || !notif.Request().IsNotification() {
		t.Fatalf("入站通知失配: kind=%s method=%s", kind, notif.Method())
	}
	pCopy := notif.Params()
	pCopy[0] = 'Z'
	if string(notif.Params()) != `{"requestId":"r-1"}` {
		t.Fatalf("InboundNotification.Params 防御性拷贝失效: %s", notif.Params())
	}
}

func assertValidInboundResponses(t *testing.T) {
	t.Helper()
	okMsg, err := protocol.DecodeInboundMessage([]byte(`{"jsonrpc":"2.0","id":"elicit-1","result":{"action":"accept","content":{"confirm":true}}}`))
	if err != nil || okMsg == nil || !okMsg.IsValid() {
		t.Fatalf("合法对象结果响应解码失败: msg=%#v err=%v", okMsg, err)
	}
	kind, _, _, resp := classifyInboundExhaustive(t, okMsg)
	if kind != "response" || resp.ID().String() != "elicit-1" || resp.Error() != nil || !strings.Contains(string(resp.Result()), `"accept"`) {
		t.Fatalf("对象结果响应失配: kind=%s id=%s err=%+v res=%s", kind, resp.ID(), resp.Error(), resp.Result())
	}
	rCopy := resp.Result()
	rCopy[0] = '!'
	if resp.Result()[0] != '{' {
		t.Fatalf("InboundResponse.Result 防御性拷贝失效")
	}

	nullResMsg, err := protocol.DecodeInboundMessage([]byte(`{"jsonrpc":"2.0","id":7,"result":null}`))
	if err != nil || nullResMsg == nil || !nullResMsg.IsValid() {
		t.Fatalf(`显式 "result":null 响应应合法解码: msg=%#v err=%v`, nullResMsg, err)
	}
	_, _, _, nullResp := classifyInboundExhaustive(t, nullResMsg)
	if string(nullResp.Result()) != "null" || nullResp.Error() != nil {
		t.Fatalf(`"result":null 响应字段失配: res=%q err=%+v`, nullResp.Result(), nullResp.Error())
	}

	errMsg, err := protocol.DecodeInboundMessage([]byte(`{"jsonrpc":"2.0","id":"elicit-2","error":{"code":-32601,"message":"unsupported","data":{"detail":"no ui"}}}`))
	if err != nil || errMsg == nil || !errMsg.IsValid() {
		t.Fatalf("合法错误响应解码失败: msg=%#v err=%v", errMsg, err)
	}
	_, _, _, errResp := classifyInboundExhaustive(t, errMsg)
	rpcErr := errResp.Error()
	if rpcErr == nil || rpcErr.Code != -32601 || rpcErr.Message != "unsupported" || string(rpcErr.Data) != `{"detail":"no ui"}` || len(errResp.Result()) != 0 {
		t.Fatalf("错误响应字段失配: rpcErr=%+v result=%q", rpcErr, errResp.Result())
	}
	rpcErr.Message = "mutated"
	rpcErr.Data[0] = 'X'
	if errResp.Error().Message != "unsupported" || errResp.Error().Data[0] != '{' {
		t.Fatalf("InboundResponse.Error 防御性拷贝失效")
	}
}

func classifyInboundExhaustive(t *testing.T, msg protocol.InboundMessage) (string, *protocol.InboundRequest, *protocol.InboundNotification, *protocol.InboundResponse) {
	t.Helper()
	switch m := msg.(type) {
	case *protocol.InboundRequest:
		return "request", m, nil, nil
	case *protocol.InboundNotification:
		return "notification", nil, m, nil
	case *protocol.InboundResponse:
		return "response", nil, nil, m
	default:
		t.Fatalf("未预期 InboundMessage 变体: %T", msg)
		return "", nil, nil, nil
	}
}

func TestInboundMessage_ZeroAndNilFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	var (
		zeroReq   protocol.InboundRequest
		zeroNotif protocol.InboundNotification
		zeroResp  protocol.InboundResponse
		nilReq    *protocol.InboundRequest
		nilNotif  *protocol.InboundNotification
		nilResp   *protocol.InboundResponse
	)
	for _, m := range []protocol.InboundMessage{&zeroReq, &zeroNotif, &zeroResp, nilReq, nilNotif, nilResp} {
		if m.IsValid() {
			t.Fatalf("零值或 nil InboundMessage(%T) 必须失败关闭返回 IsValid()==false", m)
		}
	}
	if zeroReq.ID().IsValid() || zeroReq.Method() != "" || zeroReq.Params() != nil || zeroReq.Request().Method != "" {
		t.Fatalf("零值 InboundRequest 访问器必须返回零值")
	}
	if zeroNotif.Method() != "" || zeroNotif.Params() != nil || zeroNotif.Request().Method != "" {
		t.Fatalf("零值 InboundNotification 访问器必须返回零值")
	}
	if zeroResp.ID().IsValid() || zeroResp.Result() != nil || zeroResp.Error() != nil || zeroResp.Response().JSONRPC != "" {
		t.Fatalf("零值 InboundResponse 访问器必须返回零值")
	}
}

func TestDecodeInboundMessage_RejectsMalformedBatchAndAmbiguousFrames(t *testing.T) {
	defer goleak.VerifyNone(t)

	parseCases := []string{
		``,
		"   \t\r\n  ",
		`{`,
		`{not-json`,
		`[not-json`,
		`{"jsonrpc":"2.0","id":1,"method":"ping"} trailing`,
	}
	for _, raw := range parseCases {
		if msg, err := protocol.DecodeInboundMessage([]byte(raw)); !errors.Is(err, protocol.ErrParseJSON) || msg != nil {
			t.Fatalf("语法损坏输入 %q 期望 ErrParseJSON，实际 msg=%#v err=%v", raw, msg, err)
		}
	}

	batchCases := []string{
		`[]`,
		`[1,2,3]`,
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
	}
	for _, raw := range batchCases {
		msg, err := protocol.DecodeInboundMessage([]byte(raw))
		if msg != nil || !errors.Is(err, protocol.ErrBatchForbidden) || !errors.Is(err, protocol.ErrInvalidJSONRPC) {
			t.Fatalf("Batch 输入 %q 期望 ErrBatchForbidden+ErrInvalidJSONRPC，实际 msg=%#v err=%v", raw, msg, err)
		}
	}

	invalidCases := []struct {
		name string
		raw  string
	}{
		{"null_top", `null`},
		{"bool_top", `true`},
		{"number_top", `42`},
		{"string_top", `"hello"`},
		{"missing_jsonrpc", `{"id":1,"method":"ping"}`},
		{"wrong_jsonrpc", `{"jsonrpc":"1.0","id":1,"method":"ping"}`},
		{"null_jsonrpc", `{"jsonrpc":null,"id":1,"method":"ping"}`},
		{"number_jsonrpc", `{"jsonrpc":2.0,"id":1,"method":"ping"}`},
		{"unknown_member", `{"jsonrpc":"2.0","id":1,"method":"ping","extra":true}`},
		{"req_id_null", `{"jsonrpc":"2.0","id":null,"method":"ping"}`},
		{"notif_id_null", `{"jsonrpc":"2.0","id":null,"method":"notifications/initialized"}`},
		{"resp_id_null", `{"jsonrpc":"2.0","id":null,"result":{}}`},
		{"resp_id_missing", `{"jsonrpc":"2.0","result":{}}`},
		{"id_empty_string", `{"jsonrpc":"2.0","id":"","method":"ping"}`},
		{"id_float", `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`},
		{"id_bool", `{"jsonrpc":"2.0","id":true,"method":"ping"}`},
		{"id_array", `{"jsonrpc":"2.0","id":[1],"method":"ping"}`},
		{"id_object", `{"jsonrpc":"2.0","id":{},"method":"ping"}`},
		{"method_empty", `{"jsonrpc":"2.0","id":1,"method":""}`},
		{"method_blank", `{"jsonrpc":"2.0","id":1,"method":"   "}`},
		{"method_control", `{"jsonrpc":"2.0","id":1,"method":"ping\n"}`},
		{"method_null", `{"jsonrpc":"2.0","id":1,"method":null}`},
		{"method_number", `{"jsonrpc":"2.0","id":1,"method":123}`},
		{"method_and_result", `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`},
		{"method_and_result_null", `{"jsonrpc":"2.0","id":1,"method":"ping","result":null}`},
		{"method_and_error", `{"jsonrpc":"2.0","id":1,"method":"ping","error":{"code":-32600,"message":"bad"}}`},
		{"resp_with_params", `{"jsonrpc":"2.0","id":1,"params":{},"result":{}}`},
		{"resp_both_result_error", `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32600,"message":"bad"}}`},
		{"resp_result_null_and_error", `{"jsonrpc":"2.0","id":1,"result":null,"error":{"code":-32600,"message":"bad"}}`},
		{"resp_neither_result_nor_error", `{"jsonrpc":"2.0","id":1}`},
		{"resp_error_null", `{"jsonrpc":"2.0","id":1,"error":null}`},
		{"resp_error_array", `{"jsonrpc":"2.0","id":1,"error":[]}`},
		{"resp_error_empty_obj", `{"jsonrpc":"2.0","id":1,"error":{}}`},
		{"resp_error_missing_code", `{"jsonrpc":"2.0","id":1,"error":{"message":"bad"}}`},
		{"resp_error_float_code", `{"jsonrpc":"2.0","id":1,"error":{"code":-32.5,"message":"bad"}}`},
		{"resp_error_missing_msg", `{"jsonrpc":"2.0","id":1,"error":{"code":-32600}}`},
		{"resp_error_null_msg", `{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":null}}`},
		{"resp_error_unknown_field", `{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"bad","extra":1}}`},
	}
	for _, tc := range invalidCases {
		if msg, err := protocol.DecodeInboundMessage([]byte(tc.raw)); !errors.Is(err, protocol.ErrInvalidJSONRPC) || msg != nil {
			t.Fatalf("非法报文 %s (%s) 期望 ErrInvalidJSONRPC，实际 msg=%#v err=%v", tc.name, tc.raw, msg, err)
		}
	}

	if msg, err := protocol.DecodeInboundMessage([]byte(`{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}`)); err == nil || msg != nil {
		t.Fatalf("重复 JSON 键必须被拒绝: msg=%#v err=%v", msg, err)
	}
}

func TestServerRequestNotificationCancelledAndSingleLineJSON(t *testing.T) {
	defer goleak.VerifyNone(t)

	id, err := protocol.StringRequestID("xops-elicit-01")
	if err != nil {
		t.Fatalf("StringRequestID: %v", err)
	}
	sReq, err := protocol.NewServerRequest(id, protocol.MethodElicitationCreate, map[string]any{"b": 2, "a": 1})
	if err != nil {
		t.Fatalf("NewServerRequest: %v", err)
	}
	rawReq, err := sReq.MarshalCanonical()
	if err != nil {
		t.Fatalf("ServerRequest.MarshalCanonical: %v", err)
	}
	if !strings.Contains(string(rawReq), `"params":{"a":1,"b":2}`) {
		t.Fatalf("ServerRequest 确定性编码失配: %s", rawReq)
	}
	if decoded, err := protocol.DecodeInboundMessage(rawReq); err != nil || !decoded.IsValid() {
		t.Fatalf("ServerRequest 往返解码失败: decoded=%#v err=%v", decoded, err)
	}

	var zeroReq protocol.ServerRequest
	if _, err := zeroReq.MarshalCanonical(); err == nil {
		t.Fatalf("零值 ServerRequest 编码必须失败关闭")
	}
	var zeroID protocol.RequestID
	if _, err := protocol.NewServerRequest(zeroID, "ping", nil); !errors.Is(err, protocol.ErrInvalidRequestID) {
		t.Fatalf("无效 ID 期望 ErrInvalidRequestID，实际=%v", err)
	}
	if _, err := protocol.NewServerRequest(id, "bad\nmethod", nil); !errors.Is(err, protocol.ErrInvalidJSONRPC) {
		t.Fatalf("含控制字符 method 期望 ErrInvalidJSONRPC，实际=%v", err)
	}

	sNotif, err := protocol.NewServerNotification(protocol.MethodCancelledNote, nil)
	if err != nil {
		t.Fatalf("NewServerNotification: %v", err)
	}
	rawNotif, err := sNotif.MarshalCanonical()
	if err != nil || strings.Contains(string(rawNotif), `"id"`) {
		t.Fatalf("ServerNotification 不得包含 id 字段: raw=%s err=%v", rawNotif, err)
	}
	var zeroNotif protocol.ServerNotification
	if _, err := zeroNotif.MarshalCanonical(); err == nil {
		t.Fatalf("零值 ServerNotification 编码必须失败关闭")
	}

	assertCancelledRoundTripAndSanitization(t, id)
	assertValidateSingleLineJSON(t)
}

func assertCancelledRoundTripAndSanitization(t *testing.T, id protocol.RequestID) {
	t.Helper()
	dirtyReason := "approval expired\r\n\x1b[31m\u202e" + strings.Repeat("A", 600)
	note, err := protocol.NewCancelledNotification(id, dirtyReason)
	if err != nil {
		t.Fatalf("NewCancelledNotification: %v", err)
	}
	rawNote, err := note.MarshalCanonical()
	if err != nil {
		t.Fatalf("CancelledNotification.MarshalCanonical: %v", err)
	}
	if err := protocol.ValidateSingleLineJSON(rawNote); err != nil {
		t.Fatalf("取消通知帧必须为安全单行 JSON: %v", err)
	}
	decMsg, err := protocol.DecodeInboundMessage(rawNote)
	if err != nil {
		t.Fatalf("解码取消通知失败: %v", err)
	}
	kind, _, inNotif, _ := classifyInboundExhaustive(t, decMsg)
	if kind != "notification" || inNotif.Method() != protocol.MethodCancelledNote {
		t.Fatalf("取消通知变体失配: kind=%s method=%s", kind, inNotif.Method())
	}
	cp, err := protocol.DecodeCancelledParams(inNotif.Params())
	if err != nil || !cp.RequestID.Equal(id) || len(cp.Reason) > 512 || strings.ContainsAny(cp.Reason, "\r\n\x1b\u202e") {
		t.Fatalf("CancelledParams 净化或往返失配: cp=%+v err=%v", cp, err)
	}
	assertCancelledEdgeCases(t)
}

func assertCancelledEdgeCases(t *testing.T) {
	t.Helper()
	emptyNote, err := protocol.NewCancelledNotification(protocol.IntRequestID(9), "   ")
	if err != nil {
		t.Fatalf("NewCancelledNotification empty reason: %v", err)
	}
	rawEmpty, err := emptyNote.MarshalCanonical()
	if err != nil || strings.Contains(string(rawEmpty), `"reason"`) {
		t.Fatalf("空白原因应省略 reason 字段: raw=%s err=%v", rawEmpty, err)
	}
	var zeroID protocol.RequestID
	if _, err := protocol.NewCancelledNotification(zeroID, "x"); !errors.Is(err, protocol.ErrInvalidRequestID) {
		t.Fatalf("无效 ID 的取消通知期望 ErrInvalidRequestID，实际=%v", err)
	}
	if cpMeta, err := protocol.DecodeCancelledParams(jsontext.Value(`{"requestId":5,"_meta":{"trace":"t1"}}`)); err != nil ||
		!cpMeta.RequestID.Equal(protocol.IntRequestID(5)) || len(cpMeta.Meta) != 1 {
		t.Fatalf("含 _meta 的合法 CancelledParams 解码失败: cp=%+v err=%v", cpMeta, err)
	}
	for _, bad := range []string{``, `null`, `[]`, `{}`, `{"requestId":null}`, `{"requestId":""}`, `{"requestId":1,"extra":1}`, `{"requestId":1,"_meta":"bad"}`} {
		if _, err := protocol.DecodeCancelledParams(jsontext.Value(bad)); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("非法 CancelledParams %q 期望 ErrInvalidParams，实际=%v", bad, err)
		}
	}
}

func assertValidateSingleLineJSON(t *testing.T) {
	t.Helper()
	for _, okFrame := range [][]byte{
		[]byte(`{"jsonrpc":"2.0","method":"ping"}`),
		[]byte(`{"msg":"line1\nline2\r\n"}`),
	} {
		if err := protocol.ValidateSingleLineJSON(okFrame); err != nil {
			t.Fatalf("合法单行 JSON %q 误报失败: %v", okFrame, err)
		}
	}
	for _, badFrame := range [][]byte{
		nil,
		{},
		[]byte("{\"a\":1}\n{\"b\":2}"),
		[]byte("{\n\"a\":1\n}"),
		[]byte("{\"a\":1}\r"),
		[]byte("{not-json"),
	} {
		if err := protocol.ValidateSingleLineJSON(badFrame); !errors.Is(err, protocol.ErrInvalidJSONRPC) {
			t.Fatalf("非法帧 %q 期望 ErrInvalidJSONRPC，实际=%v", badFrame, err)
		}
	}
}

func FuzzDecodeInboundMessage(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`),
		[]byte(`{"jsonrpc":"2.0","id":"r1","method":"tools/call","params":{"name":"nodes"}}`),
		[]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`),
		[]byte(`{"jsonrpc":"2.0","id":"e1","result":{"action":"accept","content":{"confirm":true}}}`),
		[]byte(`{"jsonrpc":"2.0","id":2,"result":null}`),
		[]byte(`{"jsonrpc":"2.0","id":3,"error":{"code":-32600,"message":"bad"}}`),
		[]byte(`[]`),
		[]byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`),
		[]byte(`{"jsonrpc":"2.0","id":null,"method":"ping"}`),
		[]byte(`{"jsonrpc":"2.0","id":1,"error":null}`),
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`),
		[]byte(`{bad`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := protocol.DecodeInboundMessage(data)
		if err != nil {
			if msg != nil {
				t.Fatalf("错误时必须返回 nil InboundMessage: msg=%#v err=%v", msg, err)
			}
			return
		}
		assertFuzzedInboundInvariants(t, msg)
	})
}

func assertFuzzedInboundInvariants(t *testing.T, msg protocol.InboundMessage) {
	t.Helper()
	if msg == nil || !msg.IsValid() {
		t.Fatalf("解码成功但 InboundMessage 无效: %#v", msg)
	}
	switch m := msg.(type) {
	case *protocol.InboundRequest:
		if !m.ID().IsValid() || strings.TrimSpace(m.Method()) == "" {
			t.Fatalf("InboundRequest 不变量违例: id=%v method=%q", m.ID(), m.Method())
		}
		if raw, mErr := jsonv2.Marshal(m.Request(), jsonv2.Deterministic(true)); mErr != nil || bytes.ContainsAny(raw, "\r\n") {
			t.Fatalf("InboundRequest 重编码异常: raw=%q err=%v", raw, mErr)
		}
	case *protocol.InboundNotification:
		if !m.Request().IsNotification() || strings.TrimSpace(m.Method()) == "" {
			t.Fatalf("InboundNotification 不变量违例: method=%q", m.Method())
		}
	case *protocol.InboundResponse:
		hasRes, hasErr := len(bytes.TrimSpace(m.Result())) > 0, m.Error() != nil
		if !m.ID().IsValid() || hasRes == hasErr {
			t.Fatalf("InboundResponse 互斥不变量违例: id=%v hasRes=%v hasErr=%v", m.ID(), hasRes, hasErr)
		}
	default:
		t.Fatalf("未知 InboundMessage 变体: %T", msg)
	}
}
