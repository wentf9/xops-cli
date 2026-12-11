package gate

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestBlockedCommandsPolicyValidationAndFailClosed(t *testing.T) {
	defaultPol, err := NewGuardrailPolicy(GuardrailPolicySpec{ApprovalThreshold: security.RiskModerate})
	requireNoErr(t, err, "默认策略")
	requireTrue(t, defaultPol.IsValid() && defaultPol.BlockedCommands().IsValid() && defaultPol.BlockedCommands().Len() == 0, "默认黑名单应为空且有效")

	explicitEmpty, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		BlockedCommands:   algebraic.Some(security.EmptyBlockedCommandMatcher()),
	})
	requireNoErr(t, err, "显式空匹配器策略")
	requireTrue(t, defaultPol.Digest().Equal(explicitEmpty.Digest()), "默认空黑名单与显式 EmptyBlockedCommandMatcher 摘要必须一致")

	var zeroMatcher security.BlockedCommandMatcher
	_, err = NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		BlockedCommands:   algebraic.Some(zeroMatcher),
	})
	requireErrIs(t, err, ErrInvalidPolicy, "零值 BlockedCommandMatcher 必须拒绝")

	for _, bad := range [][]string{{""}, {"[unclosed"}, {"[z-a]"}, {"bad\x00cmd"}, {"bad\ncmd"}, {"bidi\u202ecmd"}, {"\xff"}} {
		_, pErr := NewGuardrailPolicy(GuardrailPolicySpec{
			ApprovalThreshold: security.RiskModerate,
			BlockedPatterns:   bad,
		})
		requireErrIs(t, pErr, ErrInvalidPolicy, "非法 BlockedPatterns ErrInvalidPolicy")
		requireErrIs(t, pErr, security.ErrInvalidGlob, "非法 BlockedPatterns ErrInvalidGlob")
	}

	baseMatcher, err := security.NewBlockedCommandMatcher([]string{"curl*", "*.sh"})
	requireNoErr(t, err, "NewBlockedCommandMatcher")
	rawPats := []string{"*.sh", "rm -rf *"}
	mergedPol, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		BlockedCommands:   algebraic.Some(baseMatcher),
		BlockedPatterns:   rawPats,
	})
	requireNoErr(t, err, "合并黑名单策略")
	rawPats[0] = "mutated"
	wantPats := []string{"*.sh", "curl*", "rm -rf *"}
	requireTrue(t, slices.Equal(mergedPol.BlockedCommands().Patterns(), wantPats), "合并后黑名单必须规范排序去重且不受原切片修改影响")

	var zeroPol GuardrailPolicy
	requireTrue(t, !zeroPol.IsValid() && !zeroPol.BlockedCommands().IsValid() && zeroPol.BlockedCommands().Matches("echo ok"), "零值策略黑名单必须失败关闭")
	requireTrue(t, matchesBlockedCommands(zeroMatcher, nil), "零值匹配器在空 CommandTexts 下亦须失败关闭")
	bind := mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "web-01")
	_, err = zeroPol.evaluateScopeSnapshot(PolicyProfileDirectOperator, bind, security.RiskSafe, security.VerdictAllow, algebraic.None[security.GuardrailDecision](), nil, nil, nil)
	requireErrIs(t, err, ErrInvalidPolicy, "零值策略 evaluateScopeSnapshot 必须失败关闭")
}

func TestGateRequestCommandTextsDefensiveCopy(t *testing.T) {
	bind := mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "web-01")
	input := []string{"echo hello", "ls -la"}
	req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding:      bind,
		Risk:         security.RiskSafe,
		CommandTexts: input,
	})
	input[0] = "curl https://tampered.example"
	got := req.CommandTexts()
	requireTrue(t, slices.Equal(got, []string{"echo hello", "ls -la"}), "修改入参切片不得污染 GateRequest")

	got[1] = "deploy.sh"
	requireTrue(t, slices.Equal(req.CommandTexts(), []string{"echo hello", "ls -la"}), "修改返回切片不得污染 GateRequest")

	emptyReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding:      bind,
		Risk:         security.RiskSafe,
		CommandTexts: []string{},
	})
	requireTrue(t, emptyReq.CommandTexts() == nil, "空 CommandTexts 应规范化为 nil")

	var zeroReq GateRequest[security.CapExecute]
	requireTrue(t, zeroReq.CommandTexts() == nil, "零值 GateRequest.CommandTexts 应返回 nil")
}

func TestBlockedCommandsDenyAcrossAllProfiles(t *testing.T) {
	pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		BlockedPatterns:   []string{"*.sh", "curl*", "中文*脚本", "*mkfs.[a-z0-9]*"},
	})
	requireNoErr(t, err, "NewGuardrailPolicy")

	profiles := []string{"direct_operator", "strict", "strict_operator", "strict_agent"}
	blockedInputs := [][]string{
		{"deploy.sh"},
		{"/tmp/nested/install.sh"},
		{"curl https://example.com"},
		{"curl"},
		{"中文危险脚本"},
		{"sudo mkfs.ext4 /dev/sda"},
		{"echo ok\ndeploy.sh"},
		{"echo \xff invalid-utf8"},
		{"echo safe", "deploy.sh"},
	}
	allowedInputs := [][]string{
		{"cur"},
		{"cur -v"},
		{"deploy.sh.bak"},
		{"echo safe", "ls -la"},
		nil,
	}

	for i, rawProfile := range profiles {
		prof, pErr := ParsePolicyProfileKind(rawProfile)
		requireNoErr(t, pErr, "ParsePolicyProfileKind("+rawProfile+")")
		verifyBlockedAndAllowedForProfile(t, pol, prof, byte(150+i), blockedInputs, allowedInputs)
	}

	emptyPol, err := NewGuardrailPolicy(GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	requireNoErr(t, err, "emptyPol")
	bind := mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "web-01")
	snap, err := emptyPol.evaluateScopeSnapshot(
		PolicyProfileDirectOperator,
		bind,
		security.RiskSafe,
		security.VerdictAllow,
		algebraic.None[security.GuardrailDecision](),
		nil,
		nil,
		[]string{"bad\xffutf8"},
	)
	requireNoErr(t, err, "emptyPol evaluateScopeSnapshot")
	requireTrue(t, snap.Decision().Kind() == security.DecisionKindAllow, "空黑名单不应阻断命令")
}

func verifyBlockedAndAllowedForProfile(
	t *testing.T,
	pol GuardrailPolicy,
	prof PolicyProfileKind,
	seed byte,
	blockedInputs, allowedInputs [][]string,
) {
	t.Helper()
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(seed)
	sink := newFakeAuditSink(t, "gate-blocked-"+prof.String())
	promptCalls := 0
	approver := &fakeApprover{
		canApprove: true,
		channel:    ports.ApprovalChannelTTY,
		promptFn: func(ctx context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			promptCalls++
			return respondByMode(ctx, clk, req, "approve")
		},
	}
	g := mustGate(t, GateConfig{
		Profile: prof, Policy: pol, AuditSink: sink, Approver: approver, Clock: clk, Entropy: ent,
	})
	bind := mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "web-01")

	for _, cmds := range blockedInputs {
		snap, err := pol.evaluateScopeSnapshot(prof, bind, security.RiskDangerous, security.VerdictAllow, algebraic.None[security.GuardrailDecision](), nil, nil, cmds)
		requireNoErr(t, err, "evaluateScopeSnapshot(blocked)")
		denyDec, isDeny := snap.Decision().(*security.DecisionDeny)
		requireTrue(t, isDeny && denyDec.Code() == blockedCommandDenyCode, "黑名单命中必须产出 *security.DecisionDeny")

		req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
			Binding: bind, Risk: security.RiskDangerous, CommandTexts: cmds,
		})
		ran := false
		wErr := WithAuthorized(context.Background(), g, req, func(context.Context, Authorized[security.CapExecute]) error {
			ran = true
			return nil
		})
		requireTrue(t, !ran, "黑名单命中绝不得执行 run")
		requireErrIs(t, wErr, ErrAuthorizationDenied, "黑名单命中必须返回 ErrAuthorizationDenied")
		requireTrue(t, !errors.Is(wErr, ErrApprovalRequired), "黑名单命中绝不可降级为审批挑战")
	}
	requireTrue(t, promptCalls == 0, "黑名单拒绝绝不得触发交互审批")

	for _, cmds := range allowedInputs {
		req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
			Binding: bind, Risk: security.RiskSafe, CommandTexts: cmds,
		})
		ran := false
		requireNoErr(t, WithAuthorized(context.Background(), g, req, func(context.Context, Authorized[security.CapExecute]) error {
			ran = true
			return nil
		}), "非黑名单低危命令应放行")
		requireTrue(t, ran, "非黑名单低危命令应执行 run")
	}
	assertNoOrphanAudit(t, g, sink)
}

func TestPolicyDigestBindingAndV2DomainSeparation(t *testing.T) {
	polLoose, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
	})
	requireNoErr(t, err, "polLoose")

	polTightA, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		BlockedPatterns:   []string{"curl*", "*.sh", "curl*"},
	})
	requireNoErr(t, err, "polTightA")

	matcherB, err := security.NewBlockedCommandMatcher([]string{"*.sh", "curl*"})
	requireNoErr(t, err, "NewBlockedCommandMatcher(B)")
	polTightB, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		BlockedCommands:   algebraic.Some(matcherB),
	})
	requireNoErr(t, err, "polTightB")

	polTighter, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		BlockedPatterns:   []string{"*.sh", "curl*", "rm -rf *"},
	})
	requireNoErr(t, err, "polTighter")

	requireTrue(t, guardrailPolicyDigestTag == "xops.gate.guardrail_policy.v2", "guardrailPolicyDigestTag 须为 v2")
	requireTrue(t, polTightA.Digest().Equal(polTightB.Digest()), "排列去重等价的黑名单策略必须产出相同 PolicyDigest")
	requireTrue(t, !polLoose.Digest().Equal(polTightA.Digest()), "新增黑名单模式必须改变 PolicyDigest")
	requireTrue(t, !polTightA.Digest().Equal(polTighter.Digest()), "追加黑名单模式必须改变 PolicyDigest")

	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(181)
	var capturedEnv security.ApprovalEnvelope
	approver := &fakeApprover{
		canApprove: true, channel: ports.ApprovalChannelTTY,
		promptFn: func(_ context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			capturedEnv = req.Envelope()
			return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionDenied, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "")
		},
	}
	gLoose := mustGate(t, GateConfig{
		Profile: PolicyProfileStrictAgent, Policy: polLoose,
		AuditSink: newFakeAuditSink(t, "gate-loose-01"), Approver: approver, Clock: clk, Entropy: ent,
	})
	bind := mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "prod-01")
	req1 := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: bind, Risk: security.RiskModerate, CommandTexts: []string{"echo ok"},
	})
	requireErrIs(t, WithAuthorized(context.Background(), gLoose, req1, noopRun[security.CapExecute]), ErrApprovalRejected, "拒绝后仍验证信封摘要绑定")
	envPD, okPD := capturedEnv.PolicyDigest().Get()
	requireTrue(t, okPD && envPD.Equal(polLoose.Digest()) && !envPD.Equal(polTightA.Digest()), "签发信封 PolicyDigest 必须锚定当前策略且异于收紧后策略")
}

func TestCommandTextsZeroLeakageInAuditEventsAndErrors(t *testing.T) {
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(205)
	sink := newFakeAuditSink(t, "gate-noleak-01")
	pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		BlockedPatterns:   []string{"curl*", "*.sh"},
	})
	requireNoErr(t, err, "NewGuardrailPolicy")
	var capturedReq ports.ApprovalPromptRequest
	approver := &fakeApprover{
		canApprove: true, channel: ports.ApprovalChannelTTY,
		promptFn: func(_ context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			capturedReq = req
			return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionDenied, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "")
		},
	}
	g := mustGate(t, GateConfig{
		Profile: PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Approver: approver, Clock: clk, Entropy: ent,
	})

	canaries := []string{
		"CANARY_DENY_GLOB_7711",
		"CANARY_DENY_UTF8_8822",
		"CANARY_ALLOW_OK_9933",
		"CANARY_CHALLENGE_4455",
	}
	bind := mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "prod-01")

	tid, err := security.NewTraceIDFrom(ent)
	requireNoErr(t, err, "NewTraceIDFrom")
	oid, err := security.NewOperationIDFrom(ent)
	requireNoErr(t, err, "NewOperationIDFrom")
	stream, err := events.NewOperationStream(events.OperationStreamConfig{TraceID: tid, OperationID: oid, OperationBuffer: 16})
	requireNoErr(t, err, "NewOperationStream")
	denyReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding:         bind,
		Risk:            security.RiskSafe,
		CommandTexts:    []string{"curl https://internal.invalid/?token=" + canaries[0]},
		OperationStream: stream,
	})
	denyErr := WithAuthorized(context.Background(), g, denyReq, noopRun[security.CapExecute])
	requireErrIs(t, denyErr, ErrAuthorizationDenied, "黑名单拒绝")
	assertNoCanaries(t, "denyErr", denyErr.Error(), canaries)
	assertNoCanaries(t, "denyReq.ScopeSummary", denyReq.ScopeSummary(), canaries)
	stream.Close()
	assertStreamNoCanaries(t, stream, canaries)

	badUTF8Req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding:      bind,
		Risk:         security.RiskSafe,
		CommandTexts: []string{canaries[1] + "_\xff_payload"},
	})
	badUTF8Err := WithAuthorized(context.Background(), g, badUTF8Req, noopRun[security.CapExecute])
	requireErrIs(t, badUTF8Err, ErrAuthorizationDenied, "非法 UTF-8 拒绝")
	assertNoCanaries(t, "badUTF8Err", badUTF8Err.Error(), canaries)

	allowReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding:      bind,
		Risk:         security.RiskSafe,
		CommandTexts: []string{"echo " + canaries[2]},
	})
	requireNoErr(t, WithAuthorized(context.Background(), g, allowReq, noopRun[security.CapExecute]), "放行路径")

	chReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding:      bind,
		Risk:         security.RiskModerate,
		CommandTexts: []string{"echo " + canaries[3]},
	})
	chErr := WithAuthorized(context.Background(), g, chReq, noopRun[security.CapExecute])
	requireErrIs(t, chErr, ErrApprovalRejected, "审批拒绝路径")
	assertNoCanaries(t, "ApprovalRejectedErr", chErr.Error(), canaries)
	assertNoCanaries(t, "ApprovalPromptRequest.Reason", capturedReq.Reason(), canaries)
	envJSON, err := capturedReq.Envelope().CanonicalJSON()
	requireNoErr(t, err, "Envelope.CanonicalJSON")
	assertNoCanaries(t, "ApprovalEnvelope.CanonicalJSON", string(envJSON), canaries)

	entries := sink.snapshotEntries()
	requireTrue(t, len(entries) >= 5, "应记录拒绝、放行与挑战全部审计条目")
	for i, entry := range entries {
		raw, mErr := jsonv2.Marshal(entry)
		requireNoErr(t, mErr, "jsonv2.Marshal(AuditEntry)")
		assertNoCanaries(t, "AuditEntry.JSON", string(raw), canaries)
		assertNoCanaries(t, "AuditEntry.Reason", entry.Reason(), canaries)
		assertNoCanaries(t, "AuditEntry.ErrorCode", entry.ErrorCode(), canaries)
		if i == 0 {
			requireTrue(t, entry.Phase() == ports.AuditPhaseDenied && entry.Decision() == security.DecisionKindDeny, "首条审计须为 Denied")
		}
	}
	assertNoOrphanAudit(t, g, sink)
}

func assertStreamNoCanaries(t *testing.T, stream *events.OperationStream, canaries []string) {
	t.Helper()
	for ev, err := range stream.All(context.Background()) {
		requireNoErr(t, err, "stream.All")
		if tr, ok := ev.(*events.FSMTransitionEvent); ok {
			assertNoCanaries(t, "FSMTransitionEvent.Detail", tr.Detail(), canaries)
		}
		if ch, ok := ev.(*events.ApprovalChallengeEvent); ok {
			assertNoCanaries(t, "ApprovalChallengeEvent.Reason", ch.Reason(), canaries)
		}
	}
}

func assertNoCanaries(t *testing.T, label, content string, canaries []string) {
	t.Helper()
	for _, c := range canaries {
		if strings.Contains(content, c) {
			t.Fatalf("%s 发生 CommandTexts 原文泄露（命中金丝雀 %q）: %q", label, c, content)
		}
	}
}
