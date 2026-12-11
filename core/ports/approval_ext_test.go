package ports_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

type approvalTestEntropy struct{ next byte }

func (e *approvalTestEntropy) Read(p []byte) (int, error) {
	for i := range p {
		e.next++
		if e.next == 0 {
			e.next = 1
		}
		p[i] = e.next
	}
	return len(p), nil
}

func mustTestApprovalEnvelope(t *testing.T, dec security.GuardrailDecision, risk security.RiskLevel) (security.ApprovalEnvelope, security.Digest) {
	t.Helper()
	ent := &approvalTestEntropy{next: 17}
	opID, err := security.NewOperationIDFrom(ent)
	if err != nil {
		t.Fatalf("NewOperationIDFrom: %v", err)
	}
	nonce, err := security.NewApprovalNonceFrom(ent)
	if err != nil {
		t.Fatalf("NewApprovalNonceFrom: %v", err)
	}
	ep, err := netaddr.ParseEndpoint("198.51.100.10:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityFileMut,
		Tool:       "file",
		Action:     "write",
		NodeID:     "prod-web-01",
		Endpoint:   algebraic.Some(ep),
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	env, err := security.NewApprovalEnvelope(security.ApprovalEnvelopeSpec{
		OperationID:  opID,
		Binding:      binding,
		Risk:         risk,
		Decision:     dec,
		ScopeSummary: "write /etc/nginx.conf on prod-web-01",
		IssuedAt:     time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC),
		TTL:          algebraic.FromStdDuration(5 * time.Minute),
		Nonce:        nonce,
	})
	if err != nil {
		t.Fatalf("NewApprovalEnvelope: %v", err)
	}
	dig, err := env.Digest()
	if err != nil {
		t.Fatalf("ApprovalEnvelope.Digest: %v", err)
	}
	return env, dig
}

func TestApprovalChannelCodecAndZeroFailClosed(t *testing.T) {
	assertApprovalChannelZeroAndNil(t)
	assertApprovalChannelRoundTrip(t)
	assertApprovalChannelRejections(t)
}

func assertApprovalChannelZeroAndNil(t *testing.T) {
	t.Helper()
	var zeroCh ports.ApprovalChannel
	if zeroCh.IsValid() || !zeroCh.IsZero() || zeroCh.String() != "invalid" {
		t.Fatalf("零值 ApprovalChannel 非法: valid=%v zero=%v str=%q", zeroCh.IsValid(), zeroCh.IsZero(), zeroCh.String())
	}
	if _, err := zeroCh.MarshalText(); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 MarshalText = %v, 期望 ErrInvalidArgument", err)
	}
	if _, err := zeroCh.AppendText(nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 AppendText = %v, 期望 ErrInvalidArgument", err)
	}
	var nilCh *ports.ApprovalChannel
	if err := nilCh.UnmarshalText([]byte("tty")); !errors.Is(err, ports.ErrNilReceiver) {
		t.Fatalf("nil UnmarshalText = %v, 期望 ErrNilReceiver", err)
	}
}

func assertApprovalChannelRoundTrip(t *testing.T) {
	t.Helper()
	validCases := []struct {
		raw  string
		want ports.ApprovalChannel
	}{
		{"tty", ports.ApprovalChannelTTY},
		{"mcp_elicitation", ports.ApprovalChannelMCPElicitation},
		{"mcp_url", ports.ApprovalChannelMCPURL},
		{"custom", ports.ApprovalChannelCustom},
	}
	for _, tc := range validCases {
		got, err := ports.ParseApprovalChannel(tc.raw)
		if err != nil || got != tc.want || !got.IsValid() || got.IsZero() || got.String() != tc.raw {
			t.Fatalf("ParseApprovalChannel(%q) = (%v, %v)", tc.raw, got, err)
		}
		rawJSON, err := jsonv2.Marshal(got)
		if err != nil || string(rawJSON) != `"`+tc.raw+`"` {
			t.Fatalf("jsonv2.Marshal(%v) = (%s, %v)", got, rawJSON, err)
		}
		var dec ports.ApprovalChannel
		if err := jsonv2.Unmarshal(rawJSON, &dec); err != nil || dec != got {
			t.Fatalf("jsonv2.Unmarshal(%s) = (%v, %v)", rawJSON, dec, err)
		}
	}
}

func assertApprovalChannelRejections(t *testing.T) {
	t.Helper()
	for _, bad := range []string{"", "invalid", "TTY", "mcp", "unknown"} {
		if _, err := ports.ParseApprovalChannel(bad); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("ParseApprovalChannel(%q) = %v, 期望 ErrInvalidArgument", bad, err)
		}
		dst := ports.ApprovalChannelTTY
		if err := dst.UnmarshalText([]byte(bad)); !errors.Is(err, ports.ErrInvalidArgument) || !dst.IsZero() {
			t.Fatalf("UnmarshalText(%q) 须失败并重置零值: dst=%v err=%v", bad, dst, err)
		}
	}
}

func TestApprovalDecisionKindCodecAndZeroFailClosed(t *testing.T) {
	assertApprovalDecisionKindZeroAndNil(t)
	assertApprovalDecisionKindRoundTrip(t)
	for _, bad := range []string{"", "invalid", "allow", "deny", "accept"} {
		dst := ports.ApprovalDecisionApproved
		if err := dst.UnmarshalText([]byte(bad)); !errors.Is(err, ports.ErrInvalidArgument) || !dst.IsZero() {
			t.Fatalf("UnmarshalText(%q) 须失败并重置零值: dst=%v err=%v", bad, dst, err)
		}
	}
}

func assertApprovalDecisionKindZeroAndNil(t *testing.T) {
	t.Helper()
	var zeroDec ports.ApprovalDecisionKind
	if zeroDec.IsValid() || !zeroDec.IsZero() || zeroDec.Approved() || zeroDec.Canceled() || !zeroDec.Denied() || !zeroDec.Verdict().Denied() || zeroDec.String() != "invalid" {
		t.Fatalf("零值 ApprovalDecisionKind 须失败关闭拒绝: %v", zeroDec)
	}
	if _, err := zeroDec.MarshalText(); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 MarshalText = %v, 期望 ErrInvalidArgument", err)
	}
	var nilDec *ports.ApprovalDecisionKind
	if err := nilDec.UnmarshalText([]byte("approved")); !errors.Is(err, ports.ErrNilReceiver) {
		t.Fatalf("nil UnmarshalText = %v, 期望 ErrNilReceiver", err)
	}
}

func assertApprovalDecisionKindRoundTrip(t *testing.T) {
	t.Helper()
	cases := []struct {
		raw      string
		want     ports.ApprovalDecisionKind
		approved bool
		denied   bool
		canceled bool
		verdict  security.Verdict
	}{
		{"approved", ports.ApprovalDecisionApproved, true, false, false, security.VerdictAllow},
		{"denied", ports.ApprovalDecisionDenied, false, true, false, security.VerdictDeny},
		{"canceled", ports.ApprovalDecisionCanceled, false, false, true, security.VerdictDeny},
	}
	for _, tc := range cases {
		got, err := ports.ParseApprovalDecisionKind(tc.raw)
		if err != nil || got != tc.want || !got.IsValid() || got.IsZero() ||
			got.Approved() != tc.approved || got.Denied() != tc.denied || got.Canceled() != tc.canceled ||
			got.Verdict() != tc.verdict || got.String() != tc.raw {
			t.Fatalf("ParseApprovalDecisionKind(%q) 异常: (%v, %v)", tc.raw, got, err)
		}
		rawJSON, err := jsonv2.Marshal(got)
		if err != nil || string(rawJSON) != `"`+tc.raw+`"` {
			t.Fatalf("jsonv2.Marshal(%v) = (%s, %v)", got, rawJSON, err)
		}
		var dec ports.ApprovalDecisionKind
		if err := jsonv2.Unmarshal(rawJSON, &dec); err != nil || dec != got {
			t.Fatalf("jsonv2.Unmarshal(%s) = (%v, %v)", rawJSON, dec, err)
		}
	}
}

func TestApprovalPromptRequestValidationEqualAndJSON(t *testing.T) {
	var zeroReq ports.ApprovalPromptRequest
	if zeroReq.IsValid() || !zeroReq.IsZero() || zeroReq.Escalated() || zeroReq.EscalationReasons() != nil ||
		zeroReq.PolicyProfile() != "" || zeroReq.ApprovalThreshold() != security.RiskUnknown || zeroReq.Reason() != "" ||
		zeroReq.Equal(zeroReq) {
		t.Fatal("零值 ApprovalPromptRequest 必须严格失败关闭")
	}
	if _, err := jsonv2.Marshal(zeroReq); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Marshal = %v, 期望 ErrInvalidArgument", err)
	}
	if err := zeroReq.MarshalJSONTo(nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("MarshalJSONTo(nil) = %v, 期望 ErrInvalidArgument", err)
	}

	needDec, err := security.NewDecisionNeedApproval(security.RiskDangerous, "protected path write")
	if err != nil {
		t.Fatalf("NewDecisionNeedApproval: %v", err)
	}
	env, dig := mustTestApprovalEnvelope(t, needDec, security.RiskDangerous)

	inReasons := []security.EscalationReason{security.EscalationProtectedTransition, security.EscalationRiskIncreased}
	req, err := ports.NewApprovalPromptRequest(ports.ApprovalPromptRequestSpec{
		Envelope:          env,
		EnvelopeDigest:    dig,
		Escalated:         true,
		EscalationReasons: inReasons,
		PolicyProfile:     "strict_agent",
		ApprovalThreshold: security.RiskModerate,
		Reason:            "  symlink\x1b[31m\u202eredirect  ",
	})
	if err != nil {
		t.Fatalf("NewApprovalPromptRequest(valid) 失败: %v", err)
	}
	inReasons[0] = security.EscalationUnknown
	gotReasons := req.EscalationReasons()
	if !req.IsValid() || req.IsZero() || !req.Envelope().Equal(env) || !req.EnvelopeDigest().Equal(dig) ||
		!req.Escalated() || !slices.Equal(gotReasons, []security.EscalationReason{security.EscalationProtectedTransition, security.EscalationRiskIncreased}) ||
		req.PolicyProfile() != "strict_agent" || req.ApprovalThreshold() != security.RiskModerate {
		t.Fatalf("ApprovalPromptRequest 访问器返回值异常: %+v", req)
	}
	gotReasons[0] = security.EscalationUnknown
	if req.EscalationReasons()[0] != security.EscalationProtectedTransition {
		t.Fatal("EscalationReasons 返回切片修改不得污染内部状态")
	}
	if strings.ContainsAny(req.Reason(), "\x1b\u202e") || !strings.Contains(req.Reason(), "symlink") {
		t.Fatalf("Reason 必须经过脱敏净化: %q", req.Reason())
	}

	assertApprovalPromptRequestJSONAndRejections(t, env, dig, req)
}

func assertApprovalPromptRequestJSONAndRejections(
	t *testing.T,
	env security.ApprovalEnvelope,
	dig security.Digest,
	validReq ports.ApprovalPromptRequest,
) {
	t.Helper()
	raw, err := jsonv2.Marshal(validReq)
	if err != nil {
		t.Fatalf("Marshal(ApprovalPromptRequest): %v", err)
	}
	var decoded ports.ApprovalPromptRequest
	if err := jsonv2.Unmarshal(raw, &decoded); err != nil || !decoded.Equal(validReq) {
		t.Fatalf("Unmarshal(ApprovalPromptRequest) 往返失败: err=%v equal=%v", err, decoded.Equal(validReq))
	}

	plainReq, err := ports.NewApprovalPromptRequest(ports.ApprovalPromptRequestSpec{
		Envelope:          env,
		EnvelopeDigest:    dig,
		PolicyProfile:     "strict_operator",
		ApprovalThreshold: security.RiskDangerous,
	})
	if err != nil {
		t.Fatalf("NewApprovalPromptRequest(plain): %v", err)
	}
	if plainReq.Equal(validReq) {
		t.Fatal("字段不同的 ApprovalPromptRequest 不应 Equal")
	}
	plainRaw, err := jsonv2.Marshal(plainReq)
	if err != nil {
		t.Fatalf("Marshal(plainReq): %v", err)
	}
	var topKeys map[string]any
	if err := jsonv2.Unmarshal(plainRaw, &topKeys); err != nil {
		t.Fatalf("Unmarshal(plainReq top keys): %v", err)
	}
	for _, omitted := range []string{"escalated", "escalation_reasons", "reason"} {
		if _, exists := topKeys[omitted]; exists {
			t.Fatalf("非升级且空 Reason 的请求应通过 omitzero 省略顶层字段 %q: raw=%s", omitted, plainRaw)
		}
	}

	assertApprovalPromptRequestBadSpecs(t, env, dig)

	badJSONs := []string{
		`null`,
		`{}`,
		strings.Replace(string(raw), dig.String(), security.DigestBytes([]byte("tampered")).String(), 1),
		strings.TrimSuffix(string(raw), "}") + `,"extra":1}`,
		strings.TrimSuffix(string(plainRaw), "}") + `,"escalated":true}`,
		strings.TrimSuffix(string(plainRaw), "}") + `,"escalated":true,"escalation_reasons":null}`,
		strings.TrimSuffix(string(plainRaw), "}") + `,"escalated":true,"escalation_reasons":[]}`,
		strings.TrimSuffix(string(plainRaw), "}") + `,"escalation_reasons":["protected_path_transition"]}`,
	}
	for i, bad := range badJSONs {
		dst := validReq
		if err := jsonv2.Unmarshal([]byte(bad), &dst); err == nil || dst.IsValid() {
			t.Fatalf("badJSONs[%d] 须失败关闭并重置零值: err=%v valid=%v", i, err, dst.IsValid())
		}
	}
	var nilPtr *ports.ApprovalPromptRequest
	if err := nilPtr.UnmarshalJSONFrom(nil); !errors.Is(err, ports.ErrNilReceiver) {
		t.Fatalf("nil UnmarshalJSONFrom = %v, 期望 ErrNilReceiver", err)
	}
}

func assertApprovalPromptRequestBadSpecs(t *testing.T, env security.ApprovalEnvelope, dig security.Digest) {
	t.Helper()
	denyEnv, denyDig := mustTestApprovalEnvelope(t, security.NewDecisionDeny("blocked"), security.RiskDangerous)
	allowEnv, allowDig := mustTestApprovalEnvelope(t, security.NewDecisionAllow("auto"), security.RiskSafe)
	wrongDig := security.DigestBytes([]byte("wrong-envelope"))
	var zeroEnv security.ApprovalEnvelope
	var zeroDig security.Digest

	if _, err := ports.NewApprovalPromptRequest(ports.ApprovalPromptRequestSpec{
		Envelope: env, EnvelopeDigest: wrongDig, PolicyProfile: "strict_agent", ApprovalThreshold: security.RiskModerate,
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("摘要失配必须返回 ErrInvalidArgument: %v", err)
	} else if id, ok := domi18n.ErrorID(err); !ok || id != domi18n.KeyPortsApprovalDigestMismatch {
		t.Fatalf("摘要失配错误键 = (%q, %v), 期望 %q", id, ok, domi18n.KeyPortsApprovalDigestMismatch)
	}

	for i, conflict := range []ports.ApprovalPromptRequestSpec{
		{
			Envelope:          env,
			EnvelopeDigest:    dig,
			Escalated:         false,
			EscalationReasons: []security.EscalationReason{security.EscalationProtectedTransition},
			PolicyProfile:     "strict_agent",
			ApprovalThreshold: security.RiskModerate,
		},
		{Envelope: env, EnvelopeDigest: dig, Escalated: true, EscalationReasons: nil, PolicyProfile: "strict_agent", ApprovalThreshold: security.RiskModerate},
		{Envelope: env, EnvelopeDigest: dig, Escalated: true, EscalationReasons: []security.EscalationReason{}, PolicyProfile: "strict_agent", ApprovalThreshold: security.RiskModerate},
	} {
		if _, err := ports.NewApprovalPromptRequest(conflict); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("升级冲突用例 %d 必须失败关闭: %v", i, err)
		} else if id, ok := domi18n.ErrorID(err); !ok || id != domi18n.KeyPortsApprovalEscalationConflict {
			t.Fatalf("升级冲突用例 %d 错误键 = (%q, %v), 期望 %q", i, id, ok, domi18n.KeyPortsApprovalEscalationConflict)
		}
	}

	badSpecs := []ports.ApprovalPromptRequestSpec{
		{Envelope: zeroEnv, EnvelopeDigest: dig, PolicyProfile: "strict_agent", ApprovalThreshold: security.RiskModerate},
		{Envelope: denyEnv, EnvelopeDigest: denyDig, PolicyProfile: "strict_agent", ApprovalThreshold: security.RiskModerate},
		{Envelope: allowEnv, EnvelopeDigest: allowDig, PolicyProfile: "strict_agent", ApprovalThreshold: security.RiskModerate},
		{Envelope: env, EnvelopeDigest: zeroDig, PolicyProfile: "strict_agent", ApprovalThreshold: security.RiskModerate},
		{
			Envelope:          env,
			EnvelopeDigest:    dig,
			Escalated:         true,
			EscalationReasons: []security.EscalationReason{security.EscalationUnknown},
			PolicyProfile:     "strict_agent",
			ApprovalThreshold: security.RiskModerate,
		},
		{
			Envelope:          env,
			EnvelopeDigest:    dig,
			Escalated:         true,
			EscalationReasons: []security.EscalationReason{security.EscalationRiskIncreased, security.EscalationRiskIncreased},
			PolicyProfile:     "strict_agent",
			ApprovalThreshold: security.RiskModerate,
		},
		{Envelope: env, EnvelopeDigest: dig, PolicyProfile: "", ApprovalThreshold: security.RiskModerate},
		{Envelope: env, EnvelopeDigest: dig, PolicyProfile: "strict agent", ApprovalThreshold: security.RiskModerate},
		{Envelope: env, EnvelopeDigest: dig, PolicyProfile: strings.Repeat("a", 129), ApprovalThreshold: security.RiskModerate},
		{Envelope: env, EnvelopeDigest: dig, PolicyProfile: "strict_agent", ApprovalThreshold: security.RiskUnknown},
		{Envelope: env, EnvelopeDigest: dig, PolicyProfile: "strict_agent", ApprovalThreshold: security.RiskModerate, Reason: strings.Repeat("r", 513)},
	}
	for i, sp := range badSpecs {
		if _, err := ports.NewApprovalPromptRequest(sp); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("badSpecs[%d] 期望 ErrInvalidArgument，实际: %v", i, err)
		}
	}
}

func TestApprovalDecisionResponseWithChannelAndJSON(t *testing.T) {
	var zeroResp ports.ApprovalDecisionResponse
	if zeroResp.IsValid() || !zeroResp.IsZero() || zeroResp.Approved() || zeroResp.Canceled() || !zeroResp.Denied() ||
		zeroResp.Decision() != ports.ApprovalDecisionInvalid || zeroResp.Channel() != ports.ApprovalChannelInvalid ||
		!zeroResp.Verdict().Denied() || zeroResp.EnvelopeDigest().IsValid() || zeroResp.Comment() != "" ||
		zeroResp.Equal(zeroResp) {
		t.Fatal("零值 ApprovalDecisionResponse 必须严格失败关闭并等价拒绝")
	}
	if _, err := jsonv2.Marshal(zeroResp); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Marshal = %v, 期望 ErrInvalidArgument", err)
	}

	dig := security.DigestBytes([]byte("approval-envelope-v2"))
	approved, err := ports.NewApprovalDecisionResponse(
		ports.ApprovalDecisionApproved, dig, ports.ApprovalChannelMCPElicitation, "ok\x1b[31m\u202eapproved",
	)
	if err != nil {
		t.Fatalf("NewApprovalDecisionResponse(approved): %v", err)
	}
	if !approved.IsValid() || approved.IsZero() || !approved.Approved() || approved.Denied() || approved.Canceled() ||
		approved.Decision() != ports.ApprovalDecisionApproved || approved.Channel() != ports.ApprovalChannelMCPElicitation ||
		approved.Verdict() != security.VerdictAllow || !approved.EnvelopeDigest().Equal(dig) ||
		strings.ContainsAny(approved.Comment(), "\x1b\u202e") {
		t.Fatalf("approved 回执访问器异常: %+v", approved)
	}

	denied, err := ports.NewApprovalDecisionResponse(ports.ApprovalDecisionDenied, dig, ports.ApprovalChannelTTY, "no")
	if err != nil || !denied.IsValid() || denied.Approved() || !denied.Denied() || denied.Canceled() || denied.Verdict() != security.VerdictDeny || denied.Equal(approved) {
		t.Fatalf("denied 回执异常: (%+v, %v)", denied, err)
	}
	canceled, err := ports.NewApprovalDecisionResponse(ports.ApprovalDecisionCanceled, dig, ports.ApprovalChannelMCPElicitation, "")
	if err != nil || !canceled.IsValid() || canceled.Approved() || canceled.Denied() || !canceled.Canceled() || canceled.Verdict() != security.VerdictDeny {
		t.Fatalf("canceled 回执异常: (%+v, %v)", canceled, err)
	}

	if _, err := ports.NewApprovalDecisionResponse(ports.ApprovalDecisionApproved, dig, ports.ApprovalChannelTTY, strings.Repeat("c", 256)); err != nil {
		t.Fatalf("256B 评论应被允许: %v", err)
	}
	if _, err := ports.NewApprovalDecisionResponse(ports.ApprovalDecisionApproved, dig, ports.ApprovalChannelTTY, strings.Repeat("c", 257)); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("257B 评论应被拒绝: %v", err)
	}
	var zeroDig security.Digest
	for i, tc := range []struct {
		dec ports.ApprovalDecisionKind
		dig security.Digest
		ch  ports.ApprovalChannel
	}{
		{ports.ApprovalDecisionInvalid, dig, ports.ApprovalChannelTTY},
		{ports.ApprovalDecisionApproved, zeroDig, ports.ApprovalChannelTTY},
		{ports.ApprovalDecisionApproved, dig, ports.ApprovalChannelInvalid},
	} {
		if _, err := ports.NewApprovalDecisionResponse(tc.dec, tc.dig, tc.ch, ""); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("非法构造用例 %d 期望 ErrInvalidArgument，实际: %v", i, err)
		}
	}

	assertApprovalDecisionResponseJSON(t, dig, approved, canceled)
}

func assertApprovalDecisionResponseJSON(t *testing.T, dig security.Digest, approved, canceled ports.ApprovalDecisionResponse) {
	t.Helper()
	for _, item := range []ports.ApprovalDecisionResponse{approved, canceled} {
		raw, err := jsonv2.Marshal(item)
		if err != nil {
			t.Fatalf("Marshal(ApprovalDecisionResponse): %v", err)
		}
		var out ports.ApprovalDecisionResponse
		if err := jsonv2.Unmarshal(raw, &out); err != nil || !out.Equal(item) {
			t.Fatalf("Unmarshal(ApprovalDecisionResponse) 往返失败: raw=%s err=%v equal=%v", raw, err, out.Equal(item))
		}
	}

	d := dig.String()
	badPayloads := []string{
		`null`,
		`{"envelope_digest":"` + d + `"}`,
		`{"decision":null,"envelope_digest":"` + d + `","channel":"tty"}`,
		`{"decision":"approved","envelope_digest":"` + d + `"}`,
		`{"decision":"approved","envelope_digest":"` + d + `","channel":null}`,
		`{"verdict":"allow","envelope_digest":"` + d + `","comment":"legacy"}`,
		`{"decision":null,"verdict":"allow","envelope_digest":"` + d + `"}`,
		`{"verdict":"allow","envelope_digest":"` + d + `","channel":null}`,
		`{"decision":"approved","verdict":null,"envelope_digest":"` + d + `","channel":"tty"}`,
		`{"decision":"denied","verdict":"allow","envelope_digest":"` + d + `","channel":"tty"}`,
		`{"decision":"approved","envelope_digest":"` + d + `","channel":"tty","extra":true}`,
	}
	for i, bad := range badPayloads {
		dst := approved
		if err := jsonv2.Unmarshal([]byte(bad), &dst); err == nil || dst.IsValid() || dst.Approved() {
			t.Fatalf("badPayloads[%d] 必须失败关闭并重置零值: err=%v valid=%v", i, err, dst.IsValid())
		}
	}
}

func TestDeniedApprovalPortAlwaysFailClosed(t *testing.T) {
	p := ports.DeniedApprovalPort()
	if p == nil || p.CanApprove() || p.Channel() != ports.ApprovalChannelInvalid {
		t.Fatalf("DeniedApprovalPort 须非 nil、CanApprove()==false、Channel()==Invalid")
	}
	if id, ok := domi18n.ErrorID(ports.ErrApprovalChannelUnavailable); !ok || id != domi18n.KeyPortsApprovalChannelUnavailable {
		t.Fatalf("ErrApprovalChannelUnavailable ErrorID = (%q, %v)", id, ok)
	}

	needDec, _ := security.NewDecisionNeedApproval(security.RiskDangerous, "need approval")
	env, dig := mustTestApprovalEnvelope(t, needDec, security.RiskDangerous)
	req, err := ports.NewApprovalPromptRequest(ports.ApprovalPromptRequestSpec{
		Envelope: env, EnvelopeDigest: dig, PolicyProfile: "strict_agent", ApprovalThreshold: security.RiskModerate,
	})
	if err != nil {
		t.Fatalf("NewApprovalPromptRequest: %v", err)
	}
	var nilCtx context.Context
	var zeroReq ports.ApprovalPromptRequest
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	for i, tc := range []struct {
		ctx context.Context
		req ports.ApprovalPromptRequest
	}{
		{context.Background(), req},
		{nilCtx, req},
		{context.Background(), zeroReq},
		{canceledCtx, req},
	} {
		resp, pErr := p.PromptApproval(tc.ctx, tc.req)
		if !errors.Is(pErr, ports.ErrApprovalChannelUnavailable) || resp.IsValid() || resp.Approved() || !resp.Denied() {
			t.Fatalf("DeniedApprovalPort 用例 %d 须恒返回 ErrApprovalChannelUnavailable 与无效拒绝回执: err=%v resp=%+v", i, pErr, resp)
		}
	}
}
