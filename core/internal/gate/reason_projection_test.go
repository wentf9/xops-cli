package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

type reasonProjectionCase struct {
	raw string
	id  domi18n.MessageID
}

func allGateReasonCases() []reasonProjectionCase {
	return []reasonProjectionCase{
		{"nil or uninitialized guardrail decision", domi18n.KeyGateReasonNilDecision},
		{"no guardrail decision evaluated", domi18n.KeyGateReasonEmptyDecisions},
		{"operation risk level is unknown or invalid", domi18n.KeyGateReasonUnknownRisk},
		{"approval threshold is unknown or invalid", domi18n.KeyGateReasonInvalidThreshold},
		{"operation risk meets or exceeds approval threshold", domi18n.KeyGateReasonRiskMeetsThreshold},
		{"operation risk is below approval threshold", domi18n.KeyGateReasonRiskBelowThreshold},
		{"node overrides set is uninitialized or invalid", domi18n.KeyGateReasonInvalidOverrides},
		{"node override permits threshold evaluation", domi18n.KeyGateReasonNodeOverrideAllow},
		{"node override approval floor with unknown risk", domi18n.KeyGateReasonNodeOverrideUnkRisk},
		{"node override requires explicit approval", domi18n.KeyGateReasonNodeOverrideAppr},
		{"node override denies operation", domi18n.KeyGateReasonNodeOverrideDeny},
		{"lexical verdict denied", domi18n.KeyGateReasonLexVerdictDenied},
		{"lexical guardrail denied", domi18n.KeyGateReasonLexGuardrailDenied},
		{"invalid lexical guardrail decision", domi18n.KeyGateReasonInvalidLexDecision},
		{"round2 canonicalization probe failed", domi18n.KeyGateReasonRound2CanonFailed},
		{"canonical identity or non-path binding drifted", domi18n.KeyGateReasonCanonBindingDrifted},
		{"round2 probe failed during escalation check", domi18n.KeyGateReasonRound2EscFailed},
		{"effective verdict denied", domi18n.KeyGateReasonEffVerdictDenied},
		{"canonical guardrail denied", domi18n.KeyGateReasonCanonGuardrailDeny},
		{"canonical_scope_escalated", domi18n.KeyGateReasonCanonScopeEscalated},
		{"invalid canonical guardrail decision", domi18n.KeyGateReasonInvalidCanonDecision},
		{"user rejected approval challenge", domi18n.KeyGateReasonUserRejected},
		{"approval token expired or binding mismatch", domi18n.KeyGateReasonTokenExpOrMismatch},
		{"approval token digest mismatch", domi18n.KeyGateReasonTokenDigestMismatch},
		{"round2 probe failed", domi18n.KeyGateReasonRound2ProbeFailed},
		{"post-challenge canonical scope escalated or binding drifted", domi18n.KeyGateReasonPostChallengeDrift},
		{"invalid policy profile", domi18n.KeyGateReasonInvalidProfile},
		{"security verdict denied", domi18n.KeyGateReasonVerdictDenied},
		{"direct operator profile allow", domi18n.KeyGateReasonDirectOperatorAllow},
		{"unexpected guardrail decision", domi18n.KeyGateReasonUnexpectedDecision},
		{"operation touches protected path", domi18n.KeyGateReasonProtectedPath},
		{"guardrail denied", domi18n.KeyGateReasonGuardrailDenied},
		{"canonical denied", domi18n.KeyGateReasonCanonicalDenied},
		{"approval required", domi18n.KeyGateReasonApprovalRequired},
		{"scope escalated", domi18n.KeyGateReasonScopeEscalated},
		{"token invalidated", domi18n.KeyGateReasonTokenInvalidated},
		{"authorization denied", domi18n.KeyGateReasonAuthDenied},
		{"gate halted", domi18n.KeyGateReasonGateHalted},
		{"privilege escalation requires approval", domi18n.KeyGateReasonPrivEscApproval},
		{"pre-escalation baseline", domi18n.KeyGateReasonPreEscBaseline},
		{"audit event is invalid", domi18n.KeyGateReasonInvalidAuditEvent},
		{blockedCommandDenyReason, domi18n.KeyGateReasonBlockedCommand},
		{"approval channel unavailable", domi18n.KeyGateReasonApprovalChannelUnavail},
		{"approval canceled by operator", domi18n.KeyGateReasonApprovalCanceled},
		{"approval expired", domi18n.KeyGateReasonApprovalExpired},
		{"approval rejected by operator", domi18n.KeyGateReasonApprovalRejected},
		{"approved via mcp elicitation", domi18n.KeyGateReasonApprovedViaMCP},
		{"approved via tty", domi18n.KeyGateReasonApprovedViaTTY},
	}
}

func TestKeyGateReasonBijectionAndCanonicalVerbatim(t *testing.T) {
	cases := allGateReasonCases()
	covered := make(map[domi18n.MessageID]string, len(cases))
	for _, tc := range cases {
		if prev, dup := covered[tc.id]; dup {
			t.Fatalf("重复注册键 %s（原=%q，新=%q）", tc.id, prev, tc.raw)
		}
		covered[tc.id] = tc.raw
		assertSingleReasonProjection(t, tc)
	}
	for _, key := range domi18n.CoreKeys() {
		if !strings.HasPrefix(string(key), "gate.reason.") {
			continue
		}
		if _, ok := covered[key]; !ok {
			t.Fatalf("core/domain/i18n 注册了 %s 但未纳入 reasonmsg 封闭投影表", key)
		}
	}
}

func assertSingleReasonProjection(t *testing.T, tc reasonProjectionCase) {
	t.Helper()
	if got := domi18n.CanonicalFallback(tc.id); got != tc.raw {
		t.Fatalf("CanonicalFallback(%s) = %q，期望逐字等于 %q", tc.id, got, tc.raw)
	}
	msg, ok := projectReasonMessage(tc.raw)
	if !ok || !msg.IsValid() || msg.ID() != tc.id || msg.Canonical() != tc.raw {
		t.Fatalf("projectReasonMessage(%q) = (%v, %v)，期望 id=%s canonical=%q", tc.raw, msg, ok, tc.id, tc.raw)
	}
	trimmedMsg, okTrim := projectReasonMessage("  " + tc.raw + "\n")
	if !okTrim || trimmedMsg.ID() != tc.id {
		t.Fatalf("projectReasonMessage(trimmed %q) 未命中 %s", tc.raw, tc.id)
	}
	param := reasonParam("reason", tc.raw, domi18n.KeyGateReasonApprovalRequired)
	nested, okMsg := param.MessageVal()
	if param.Kind() != domi18n.ParamKindMessage || !okMsg || nested.ID() != tc.id || nested.Canonical() != tc.raw {
		t.Fatalf("reasonParam(%q) 必须产出结构化 Message %s，实际 kind=%v nested=%v", tc.raw, tc.id, param.Kind(), nested)
	}
	err := reasonErrorForSentinel(ErrAuthorizationDenied, tc.raw, domi18n.KeyGateReasonGuardrailDenied)
	requireErrIs(t, err, ErrAuthorizationDenied, "reasonErrorForSentinel")
	view, okView := domi18n.InspectNode(err)
	requireTrue(t, okView && view.Cause != nil, "reasonErrorForSentinel 必须保留哨兵包装层")
	inner, okInner := domi18n.InspectNode(view.Cause)
	if !okInner || inner.Message.ID() != tc.id {
		t.Fatalf("reasonErrorForSentinel(%q) 内层消息 ID=%v，期望 %s（禁止回退非结构化明细）", tc.raw, inner.Message.ID(), tc.id)
	}
	wantText := ErrAuthorizationDenied.Error() + ": " + tc.raw
	if err.Error() != wantText {
		t.Fatalf("reasonErrorForSentinel(%q).Error() = %q，期望 %q", tc.raw, err.Error(), wantText)
	}
}

func TestLiveProducersMatchProjectedReasons(t *testing.T) {
	allowRule, err := security.NewNodeOverrideRuleWithFloor("allow-*", security.RiskDangerous, security.DecisionKindAllow)
	requireNoErr(t, err, "allowRule")
	apprRule, err := security.NewNodeOverrideRuleWithFloor("appr-*", security.RiskDangerous, security.DecisionKindNeedApproval)
	requireNoErr(t, err, "apprRule")
	denyRule, err := security.NewNodeOverrideRuleWithFloor("deny-*", security.RiskDangerous, security.DecisionKindDeny)
	requireNoErr(t, err, "denyRule")
	ov, err := security.NewNodeOverrides(allowRule, apprRule, denyRule)
	requireNoErr(t, err, "NewNodeOverrides")

	var zeroOverrides security.NodeOverrides
	var zeroAuditEv *events.AuditRecordEvent
	liveCases := []reasonProjectionCase{
		{security.NormalizeDecision(nil).Reason(), domi18n.KeyGateReasonNilDecision},
		{security.FoldDecisions().Reason(), domi18n.KeyGateReasonEmptyDecisions},
		{security.EvaluateThreshold(security.RiskUnknown, security.RiskModerate).Reason(), domi18n.KeyGateReasonUnknownRisk},
		{security.EvaluateThreshold(security.RiskSafe, security.RiskUnknown).Reason(), domi18n.KeyGateReasonInvalidThreshold},
		{security.EvaluateThreshold(security.RiskDangerous, security.RiskModerate).Reason(), domi18n.KeyGateReasonRiskMeetsThreshold},
		{security.EvaluateThreshold(security.RiskSafe, security.RiskDangerous).Reason(), domi18n.KeyGateReasonRiskBelowThreshold},
		{zeroOverrides.EvaluateNode(security.RiskModerate, security.RiskSafe, "n1").Reason(), domi18n.KeyGateReasonInvalidOverrides},
		{ov.EvaluateNode(security.RiskDangerous, security.RiskSafe, "allow-1").Reason(), domi18n.KeyGateReasonNodeOverrideAllow},
		{ov.EvaluateNode(security.RiskDangerous, security.RiskSafe, "appr-1").Reason(), domi18n.KeyGateReasonNodeOverrideAppr},
		{ov.EvaluateNode(security.RiskDangerous, security.RiskSafe, "deny-1").Reason(), domi18n.KeyGateReasonNodeOverrideDeny},
		{zeroAuditEv.Decision().Reason(), domi18n.KeyGateReasonInvalidAuditEvent},
		{directOperatorBaseDecision(security.NewDecisionAllow("")).Reason(), domi18n.KeyGateReasonDirectOperatorAllow},
		{blockedCommandDecisionDeny().Reason(), domi18n.KeyGateReasonBlockedCommand},
	}
	for _, tc := range liveCases {
		assertSingleReasonProjection(t, tc)
	}
	assertFSMLiveReasons(t)
}

func assertFSMLiveReasons(t *testing.T) {
	t.Helper()
	b := mustBinding(t, security.CapabilityMutate, "file_write", "write", "web-01", "/tmp/a")
	needDec := security.EvaluateThreshold(security.RiskDangerous, security.RiskModerate)
	snap, err := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
		Capability: security.CapabilityMutate, TargetNode: "web-01", Endpoint: b.Endpoint(),
		Verdict: security.VerdictAllow, Risk: security.RiskDangerous, Decision: needDec,
	})
	requireNoErr(t, err, "NewScopeSnapshot")
	opID := security.OperationIDFromBytes([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	appCtx, err := fsm.NewApprovalContext(fsm.ApprovalContextSpec{
		OperationID: opID, LexicalBinding: b, LexicalSnapshot: snap,
	})
	requireNoErr(t, err, "NewApprovalContext")
	st, err := fsm.NewApprovalState(appCtx)
	requireNoErr(t, err, "NewApprovalState")

	pending, _, _, err := fsm.TransitionApproval(st, fsm.ApprovalInputEvaluateLexical(false))
	requireNoErr(t, err, "TransitionApproval(lexical->challenge_pending)")
	requireTrue(t, pending.Phase() == fsm.ApprovalPhaseChallengePending, "应进入 ChallengePending")
	assertSingleReasonProjection(t, reasonProjectionCase{pending.Reason(), domi18n.KeyGateReasonRiskMeetsThreshold})
}

func TestApprovalEnvelopeDigestZeroDriftAndGateProjection(t *testing.T) {
	b := mustBinding(t, security.CapabilityExecute, "terminal_exec", "once", "web-01", "/etc/nginx/nginx.conf")
	opID := security.OperationIDFromBytes([16]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10})
	nonce, err := security.NewApprovalNonceFrom(bytes.NewReader([]byte{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf}))
	requireNoErr(t, err, "NewApprovalNonceFrom")
	dec, err := security.NewDecisionNeedApproval(security.RiskDangerous, "operation risk meets or exceeds approval threshold")
	requireNoErr(t, err, "NewDecisionNeedApproval")
	env, err := security.NewApprovalEnvelope(security.ApprovalEnvelopeSpec{
		OperationID: opID, Binding: b, Risk: security.RiskDangerous, Decision: dec,
		ScopeSummary: "exec once on web-01", IssuedAt: baseTestTime(),
		TTL: algebraic.FromStdDuration(2 * time.Minute), Nonce: nonce,
	})
	requireNoErr(t, err, "NewApprovalEnvelope")

	var canonBuf bytes.Buffer
	requireNoErr(t, env.WriteCanonical(&canonBuf), "WriteCanonical")
	wantDigest := security.DigestFromSHA256(sha256.Sum256(canonBuf.Bytes()))
	gotDigest, err := env.Digest()
	requireNoErr(t, err, "Digest")
	requireTrue(t, gotDigest.Equal(wantDigest), "ApprovalEnvelope.Digest 必须与 WriteCanonical SHA-256 逐字节一致")
	jsonRaw, err := env.CanonicalJSON()
	requireNoErr(t, err, "CanonicalJSON")
	requireTrue(t, strings.Contains(string(jsonRaw), `"reason":"operation risk meets or exceeds approval threshold"`), "ApprovalEnvelope.CanonicalJSON 必须保持规范英文原因")

	msg, okMsg := projectReasonMessage(dec.Reason())
	requireTrue(t, okMsg && msg.ID() == domi18n.KeyGateReasonRiskMeetsThreshold, "原因必须投影为 KeyGateReasonRiskMeetsThreshold")

	afterDigest, err := env.Digest()
	requireNoErr(t, err, "Digest after ProjectMessage")
	requireTrue(t, afterDigest.Equal(gotDigest), "reasonmsg 投影不得改变 ApprovalEnvelope.Digest")

	assertGateEndToEndProjectedErrors(t)
}

func assertGateEndToEndProjectedErrors(t *testing.T) {
	t.Helper()
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(91)
	sink := newFakeAuditSink(t, "gate-reason-proj-01")
	etcRule, err := pathalg.NewProtectedRule("/etc/**", "etc")
	requireNoErr(t, err, "NewProtectedRule")
	pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		ProtectedRules:    []pathalg.ProtectedRule{etcRule},
		ProtectedPathRisk: algebraic.Some(security.RiskModerate),
	})
	requireNoErr(t, err, "NewGuardrailPolicy")

	var capturedReq ports.ApprovalPromptRequest
	approve := false
	approver := &fakeApprover{
		canApprove: true, channel: ports.ApprovalChannelTTY,
		promptFn: func(_ context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			capturedReq = req
			decKind := ports.ApprovalDecisionDenied
			if approve {
				decKind = ports.ApprovalDecisionApproved
			}
			return ports.NewApprovalDecisionResponse(decKind, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "")
		},
	}
	g := mustGate(t, GateConfig{
		Profile: PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Approver: approver, Clock: clk, Entropy: ent,
	})

	riskReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "web-01"),
		Risk:    security.RiskDangerous,
	})
	err = WithAuthorized(context.Background(), g, riskReq, func(context.Context, Authorized[security.CapExecute]) error { return nil })
	requireErrIs(t, err, ErrApprovalRejected, "高风险拒绝")
	assertPromptReasonProjected(t, capturedReq, domi18n.KeyGateReasonRiskMeetsThreshold, "operation risk meets or exceeds approval threshold")

	protReq := mustNewRequest(t, GateRequestSpec[security.CapMutate]{
		Binding: mustBinding(t, security.CapabilityMutate, "file_write", "write", "web-01", "/etc/hosts"),
		Risk:    security.RiskSafe,
	})
	err = WithAuthorized(context.Background(), g, protReq, func(context.Context, Authorized[security.CapMutate]) error { return nil })
	requireErrIs(t, err, ErrApprovalRejected, "受保护路径拒绝")
	assertPromptReasonProjected(t, capturedReq, domi18n.KeyGateReasonProtectedPath, "operation touches protected path")

	denyReq := mustNewRequest(t, GateRequestSpec[security.CapInspect]{
		Binding: mustBinding(t, security.CapabilityInspect, "nodes", "list", "web-01"),
		Risk:    security.RiskSafe,
		Verdict: algebraic.Some(security.VerdictDeny),
	})
	err = WithAuthorized(context.Background(), g, denyReq, func(context.Context, Authorized[security.CapInspect]) error { return nil })
	requireErrIs(t, err, ErrAuthorizationDenied, "VerdictDeny 必须返回 ErrAuthorizationDenied")
	view, okView := domi18n.InspectNode(err)
	requireTrue(t, okView && view.Cause != nil, "拒绝错误应包装原因节点")
	inner, okInner := domi18n.InspectNode(view.Cause)
	requireTrue(t, okInner && inner.Message.ID() == domi18n.KeyGateReasonLexVerdictDenied, "拒绝原因应投影为 KeyGateReasonLexVerdictDenied")

	approve = true
	assertRound2DriftProjected(t, g)
}

func assertRound2DriftProjected(t *testing.T, g *Gate) {
	t.Helper()
	bLex := mustBinding(t, security.CapabilityMutate, "file_write", "write", "web-01", "/tmp/link")
	bProt := mustBinding(t, security.CapabilityMutate, "file_write", "write", "web-01", "/etc/shadow")
	step := 0
	canonFn := func(context.Context) (CanonicalizeResult, error) {
		step++
		if step == 1 {
			return CanonicalizeResult{Binding: bLex, Risk: algebraic.Some(security.RiskDangerous)}, nil
		}
		return CanonicalizeResult{Binding: bProt, Risk: algebraic.Some(security.RiskDangerous)}, nil
	}
	req := mustNewRequest(t, GateRequestSpec[security.CapMutate]{
		Binding: bLex, Risk: security.RiskSafe, Canonicalize: canonFn,
	})
	err := WithAuthorized(context.Background(), g, req, func(context.Context, Authorized[security.CapMutate]) error { return nil })
	requireErrIs(t, err, ErrScopeEscalated, "审批后漂移应返回 ErrScopeEscalated")
	requireErrIs(t, err, ErrApprovalInvalidated, "审批后漂移应返回 ErrApprovalInvalidated")
	outer, _ := domi18n.InspectNode(err)
	mid, _ := domi18n.InspectNode(outer.Cause)
	inner, okInner := domi18n.InspectNode(mid.Cause)
	requireTrue(t, okInner && inner.Message.ID() == domi18n.KeyGateReasonPostChallengeDrift, "审批后漂移原因应投影为 KeyGateReasonPostChallengeDrift")
}

func assertPromptReasonProjected(t *testing.T, req ports.ApprovalPromptRequest, wantID domi18n.MessageID, wantRaw string) {
	t.Helper()
	if req.Reason() != wantRaw {
		t.Fatalf("ApprovalPromptRequest.Reason() = %q，期望 %q", req.Reason(), wantRaw)
	}
	msg, ok := projectReasonMessage(req.Reason())
	if !ok || !msg.IsValid() || msg.ID() != wantID || msg.Canonical() != wantRaw {
		t.Fatalf("projectReasonMessage(%q) = (%v, %v)，期望 id=%s canonical=%q", req.Reason(), msg, ok, wantID, wantRaw)
	}
}

func TestReasonMsgFallbackAndFreeFormBoundary(t *testing.T) {
	if _, ok := projectReasonMessage(""); ok {
		t.Fatal("空字符串不应命中封闭投影集")
	}
	if _, ok := projectReasonMessage("custom external policy note"); ok {
		t.Fatal("未知自由文本不应命中封闭投影集")
	}

	emptyParam := reasonParam("reason", "   ", domi18n.KeyGateReasonGuardrailDenied)
	nested, ok := emptyParam.MessageVal()
	requireTrue(t, ok && nested.ID() == domi18n.KeyGateReasonGuardrailDenied, "空原因必须使用 fallbackID")

	invalidFallbackParam := reasonParam("reason", "", domi18n.MessageIDInvalid)
	nestedFB, okFB := invalidFallbackParam.MessageVal()
	requireTrue(t, okFB && nestedFB.ID() == domi18n.KeyGateReasonApprovalRequired, "非法 fallbackID 必须失败关闭至 KeyGateReasonApprovalRequired")

	freeParam := reasonParam("reason", "custom external policy note", domi18n.KeyGateReasonApprovalRequired)
	gotStr, okStr := freeParam.StringVal()
	requireTrue(t, freeParam.Kind() == domi18n.ParamKindString && okStr && gotStr == "custom external policy note", "未知自由文本必须安全回退 BoundStr")

	emptyErr := reasonErrorForSentinel(ErrAuthorizationDenied, "", domi18n.KeyGateReasonGuardrailDenied)
	requireErrIs(t, emptyErr, ErrAuthorizationDenied, "空原因 reasonErrorForSentinel")
	vEmpty, _ := domi18n.InspectNode(emptyErr)
	innerEmpty, _ := domi18n.InspectNode(vEmpty.Cause)
	requireTrue(t, innerEmpty.Message.ID() == domi18n.KeyGateReasonGuardrailDenied, "空原因 reasonErrorForSentinel 应使用 fallbackID")

	freeErr := reasonErrorForSentinel(ErrAuthorizationDenied, "custom external policy note", domi18n.KeyGateReasonGuardrailDenied)
	requireErrIs(t, freeErr, ErrAuthorizationDenied, "自由文本 reasonErrorForSentinel")
	wantFree := ErrAuthorizationDenied.Error() + ": custom external policy note"
	requireTrue(t, freeErr.Error() == wantFree, "自由文本 reasonErrorForSentinel 必须保留哨兵头段与明细")
}
