package gate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestPathSplitBrainCannotMaskBoundProtectedPaths(t *testing.T) {
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(201)
	sink := newFakeAuditSink(t, "gate-splitbrain-01")
	var lastReq ports.ApprovalPromptRequest
	approver := &fakeApprover{
		canApprove: true, channel: ports.ApprovalChannelTTY,
		promptFn: func(_ context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			lastReq = req
			return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionDenied, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "")
		},
	}
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustPolicy(t, security.RiskDangerous, "/etc/**"),
		AuditSink: sink, Approver: approver, Clock: clk, Entropy: ent,
	})

	bindProt := mustBinding(t, security.CapabilityFileRead, "file", "read", "web-01", "/etc/shadow")

	t.Run("lexical_direct_path_split_brain_requires_approval", func(t *testing.T) {
		req1 := mustNewRequest(t, GateRequestSpec[security.CapFileRead]{
			Binding: bindProt, Risk: security.RiskSafe, Paths: []string{"/tmp/work"},
		})
		requireErrIs(t, WithAuthorized(context.Background(), g, req1, noopRun[security.CapFileRead]), ErrApprovalRejected, "词法直接路径裂脑须触发审批")
	})

	t.Run("lexical_recursive_path_split_brain_requires_approval", func(t *testing.T) {
		bindRec, err := security.NewOperationBinding(security.OperationBindingSpec{
			Capability: security.CapabilityFileMut, Tool: "file", Action: "delete", NodeID: "web-01",
			Endpoint: algebraic.Some(mustEndpoint(t, "198.51.100.20", 22)), RecursivePaths: []string{"/etc"},
		})
		requireNoErr(t, err, "NewOperationBinding(recursive)")
		req2 := mustNewRequest(t, GateRequestSpec[security.CapFileMut]{
			Binding: bindRec, Risk: security.RiskSafe, RecursivePaths: []string{"/tmp"},
		})
		requireErrIs(t, WithAuthorized(context.Background(), g, req2, noopRun[security.CapFileMut]), ErrApprovalRejected, "词法递归路径裂脑须触发审批")
	})

	t.Run("round2_canonical_path_split_brain_escalates", func(t *testing.T) {
		lexBenign := mustBinding(t, security.CapabilityFileRead, "file", "read", "web-01", "/tmp/link")
		req3 := mustNewRequest(t, GateRequestSpec[security.CapFileRead]{
			Binding: lexBenign, Risk: security.RiskSafe,
			Canonicalize: func(context.Context) (CanonicalizeResult, error) {
				return CanonicalizeResult{Binding: bindProt, Paths: []string{"/tmp/work"}}, nil
			},
		})
		requireErrIs(t, WithAuthorized(context.Background(), g, req3, noopRun[security.CapFileRead]), ErrApprovalRejected, "Round-2 裂脑须触发审批")
		requireTrue(t, lastReq.Escalated(), "Round-2 绑定受保护路径即使搭配良性 res.Paths 也必须触发升级审批")
	})
}

func TestInteractiveApprovalRound2ReprobeAndAntiOracle(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(231)
	sink := newFakeAuditSink(t, "gate-inter-r2-01")
	ruleA, err := pathalg.NewProtectedRule("/etc/**", "zone-etc")
	requireNoErr(t, err, "NewProtectedRule(A)")
	ruleB, err := pathalg.NewProtectedRule("/root/**", "zone-root")
	requireNoErr(t, err, "NewProtectedRule(B)")
	pol := mustClassifiedPolicy(t, security.RiskDangerous, ruleA, ruleB)

	lexBind := mustBinding(t, security.CapabilityFileRead, "file", "read", "web-01", "/tmp/link")
	canBindA := mustBinding(t, security.CapabilityFileRead, "file", "read", "web-01", "/etc/passwd")
	canBindB := mustBinding(t, security.CapabilityFileRead, "file", "read", "web-01", "/root/.ssh/id_rsa")
	probeErr := errors.New("sftp lstat broken")

	var mode string
	approver := &fakeApprover{
		canApprove: true, channel: ports.ApprovalChannelTTY,
		promptFn: func(ctx context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			return respondByMode(ctx, clk, req, mode)
		},
	}
	g := mustGate(t, GateConfig{
		Profile: PolicyProfileStrictAgent, Policy: pol, AuditSink: sink,
		Approver: approver, Clock: clk, Entropy: ent,
	})

	probes := 0
	reqOK := mustNewRequest(t, GateRequestSpec[security.CapFileRead]{
		Binding: lexBind, Risk: security.RiskSafe,
		Canonicalize: func(context.Context) (CanonicalizeResult, error) {
			probes++
			return CanonicalizeResult{Binding: canBindA, Paths: []string{"/etc/passwd"}}, nil
		},
	})

	t.Run("consistent_round2_reprobe_allows_and_audits_need_approval", func(t *testing.T) {
		mode = "approve"
		probes = 0
		beforeLen := len(sink.snapshotEntries())
		ran := false
		requireNoErr(t, WithAuthorized(context.Background(), g, reqOK, func(context.Context, Authorized[security.CapFileRead]) error {
			ran = true
			return nil
		}), "交互式 Round-2 一致放行")
		requireTrue(t, ran && probes == 2, "期望执行 run 且恰好完成 2 次探测（预检 + 批准后复检）")
		assertLastPairAuditDecision(t, sink, beforeLen, security.DecisionKindNeedApproval)
	})

	t.Run("protected_a_to_b_redirect_invalidates_token", func(t *testing.T) {
		mode = "approve"
		probes = 0
		reqRedirect := mustNewRequest(t, GateRequestSpec[security.CapFileRead]{
			Binding: lexBind, Risk: security.RiskSafe,
			Canonicalize: func(context.Context) (CanonicalizeResult, error) {
				probes++
				if probes == 1 {
					return CanonicalizeResult{Binding: canBindA, Paths: []string{"/etc/passwd"}}, nil
				}
				return CanonicalizeResult{Binding: canBindB, Paths: []string{"/root/.ssh/id_rsa"}}, nil
			},
		})
		redErr := WithAuthorized(context.Background(), g, reqRedirect, noopRun[security.CapFileRead])
		requireErrIs(t, redErr, ErrScopeEscalated, "交互式 Round-2 重定向 ErrScopeEscalated")
		requireErrIs(t, redErr, ErrApprovalInvalidated, "交互式 Round-2 重定向 ErrApprovalInvalidated")
		requireTrue(t, probes == 2, "重定向场景期望精确 2 次探测")
	})

	t.Run("round2_reprobe_error_invalidates_token", func(t *testing.T) {
		mode = "approve"
		probes = 0
		reqProbeFail := mustNewRequest(t, GateRequestSpec[security.CapFileRead]{
			Binding: lexBind, Risk: security.RiskSafe,
			Canonicalize: func(context.Context) (CanonicalizeResult, error) {
				probes++
				if probes == 1 {
					return CanonicalizeResult{Binding: canBindA, Paths: []string{"/etc/passwd"}}, nil
				}
				return CanonicalizeResult{}, probeErr
			},
		})
		pfErr := WithAuthorized(context.Background(), g, reqProbeFail, noopRun[security.CapFileRead])
		requireErrIs(t, pfErr, ErrApprovalInvalidated, "交互式 Round-2 探针失败 ErrApprovalInvalidated")
		requireErrIs(t, pfErr, probeErr, "交互式 Round-2 探针失败根因")
		requireTrue(t, probes == 2, "探针失败场景期望精确 2 次探测")
	})

	t.Run("inv_e5_anti_oracle_blocks_before_second_probe", func(t *testing.T) {
		verifyInteractiveAntiOracle(t, g, reqOK, &mode, &probes)
	})
	assertNoOrphanAudit(t, g, sink)
}

func verifyInteractiveAntiOracle(t *testing.T, g *Gate, reqOK GateRequest[security.CapFileRead], mode *string, probes *int) {
	t.Helper()
	for _, tc := range []struct {
		name, m string
		want    error
	}{
		{"wrong_digest", "wrong_digest", ErrApprovalMismatch},
		{"reject", "reject", ErrApprovalRejected},
		{"cancel", "cancel_resp", ErrApprovalCanceled},
		{"expire", "expire", ErrApprovalExpired},
	} {
		*mode = tc.m
		*probes = 0
		err := WithAuthorized(context.Background(), g, reqOK, noopRun[security.CapFileRead])
		requireErrIs(t, err, tc.want, "交互式反预言机 "+tc.name)
		requireTrue(t, *probes == 1, "INV-E5 违规："+tc.name+" 不得触发批准后额外 Round-2 探测")
	}
}

func TestLongOutcomeErrorCodeClampedWithoutHaltingStrictAgent(t *testing.T) {
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(241)
	sink := newFakeAuditSink(t, "gate-codeclamp-01")
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustPolicy(t, security.RiskDangerous),
		AuditSink: sink, Clock: clk, Entropy: ent,
	})
	req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "prod-01"),
		Risk:    security.RiskModerate,
	})
	const (
		maxAuditCodeBytes  = 64
		maxDomainCodeBytes = 128
	)
	overAuditLimitCode := strings.Repeat("transport_eof_", 6)
	requireTrue(t, len(overAuditLimitCode) > maxAuditCodeBytes && len(overAuditLimitCode) <= maxDomainCodeBytes, "code must sit between audit 64B and domain 128B limits")
	unk, err := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, overAuditLimitCode, "transport dropped after write")
	requireNoErr(t, err, "NewOutcomeUnknown(84B)")
	ns, err := execution.NewOutcomeNotStarted(execution.StartPhaseDial, overAuditLimitCode, "dial refused")
	requireNoErr(t, err, "NewOutcomeNotStarted(84B)")

	requireNoErr(t, WithAuthorized(context.Background(), g, req, func(_ context.Context, auth Authorized[security.CapExecute]) error {
		return auth.ReportOutcome(unk)
	}), "长 Code OutcomeUnknown")
	requireNoErr(t, WithAuthorized(context.Background(), g, req, func(_ context.Context, auth Authorized[security.CapExecute]) error {
		return auth.ReportOutcome(ns)
	}), "长 Code OutcomeNotStarted")

	requireTrue(t, !g.IsHalted() && g.Stats().PostWriteErrors == 0, "合法长 Outcome.Code 绝不得误触发 Halted 熔断")
	assertNoOrphanAudit(t, g, sink)
	entries := sink.snapshotEntries()
	requireTrue(t, len(entries) == 4, "期望 2 组完整配对审计条目")
	requireTrue(t, entries[0].Decision() == security.DecisionKindAllow && entries[1].Decision() == security.DecisionKindAllow, "直通操作必须记录 DecisionKindAllow")
	requireTrue(t, entries[1].Outcome() == ports.AuditOutcomeUnknown && entries[1].ErrorCode() == overAuditLimitCode[:maxAuditCodeBytes], "OutcomeUnknown 必须完整保留且错误码钳制为 64 字节")
	requireTrue(t, entries[3].Outcome() == ports.AuditOutcomeFailed && entries[3].ErrorCode() == overAuditLimitCode[:maxAuditCodeBytes], "OutcomeNotStarted 错误码必须钳制为 64 字节")
}

func TestReplayHistoryStrictlyBoundedInSingleTTLAndExpiredChurn(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(251)
	sink := newFakeAuditSink(t, "gate-replay-cap-01")
	pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		MaxReplayHistory:  3,
	})
	requireNoErr(t, err, "NewGuardrailPolicy")
	g := mustGate(t, GateConfig{
		Profile: PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Approver: newAutoApprovePort(), Clock: clk, Entropy: ent,
	})
	bind := mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "web-01")
	req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{Binding: bind, Risk: security.RiskModerate})

	t.Run("single_ttl_burst_bounded_fail_closed_without_evicting_unexpired", func(t *testing.T) {
		for range 3 {
			requireNoErr(t, WithAuthorized(context.Background(), g, req, noopRun[security.CapExecute]), "单 TTL 容量内消费")
			assertReplayTableBounded(t, g, 3)
		}
		g.mu.Lock()
		firstEntry := g.consumedOrder[g.consumedHead]
		g.mu.Unlock()
		for range 7 {
			err := WithAuthorized(context.Background(), g, req, func(context.Context, Authorized[security.CapExecute]) error {
				t.Fatal("未过期防重放表已满时不得放行")
				return nil
			})
			requireErrIs(t, err, ErrPendingLimitExceeded, "未过期防重放表满须 fail-closed 拒绝")
			assertReplayTableBounded(t, g, 3)
		}
		g.mu.Lock()
		_, stillHasDig := g.consumedDig[firstEntry.dig]
		_, stillHasNonce := g.consumedNonce[firstEntry.nonce]
		g.mu.Unlock()
		requireTrue(t, stillHasDig && stillHasNonce, "防重放表满载拒绝时绝不得淘汰未过期活性 nonce")
	})
	t.Run("cross_ttl_expiry_churn_bounded", func(t *testing.T) {
		for range 6 {
			clk.Advance(defaultApprovalTTL + time.Second)
			requireNoErr(t, WithAuthorized(context.Background(), g, req, noopRun[security.CapExecute]), "跨 TTL 消费")
			assertReplayTableBounded(t, g, 3)
		}
	})
}

func assertReplayTableBounded(t *testing.T, g *Gate, maxCap int) {
	t.Helper()
	g.mu.Lock()
	digLen, nonceLen, orderActive := len(g.consumedDig), len(g.consumedNonce), len(g.consumedOrder)-g.consumedHead
	g.mu.Unlock()
	if digLen > maxCap || nonceLen > maxCap || orderActive > maxCap {
		t.Fatalf("防重放表超出 MaxReplayHistory=%d 上限: dig=%d nonce=%d orderActive=%d", maxCap, digLen, nonceLen, orderActive)
	}
}

func TestOperationStreamIDInheritanceAndMismatchValidation(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(161)
	sink := newFakeAuditSink(t, "gate-stream-id-01")
	var capturedOpID security.OperationID
	approver := &fakeApprover{
		canApprove: true, channel: ports.ApprovalChannelTTY,
		promptFn: func(_ context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			capturedOpID = req.Envelope().OperationID()
			return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionApproved, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "")
		},
	}
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustPolicy(t, security.RiskModerate, "/etc/**"),
		AuditSink: sink, Approver: approver, Clock: clk, Entropy: ent,
	})

	tid1, err := security.NewTraceIDFrom(ent)
	requireNoErr(t, err, "NewTraceIDFrom(1)")
	tid2, err := security.NewTraceIDFrom(ent)
	requireNoErr(t, err, "NewTraceIDFrom(2)")
	op1, err := security.NewOperationIDFrom(ent)
	requireNoErr(t, err, "NewOperationIDFrom(1)")
	op2, err := security.NewOperationIDFrom(ent)
	requireNoErr(t, err, "NewOperationIDFrom(2)")
	stream, err := events.NewOperationStream(events.OperationStreamConfig{
		TraceID: tid1, OperationID: op1, OperationBuffer: 16,
	})
	requireNoErr(t, err, "NewOperationStream")
	defer stream.Close()

	bind := mustBinding(t, security.CapabilityFileRead, "file", "read", "web-01", "/etc/shadow")
	t.Run("inherits_ids_and_emits_challenge_and_transition_events", func(t *testing.T) {
		reqAuto := mustNewRequest(t, GateRequestSpec[security.CapFileRead]{
			Binding: bind, Risk: security.RiskModerate, OperationStream: stream,
		})
		requireNoErr(t, WithAuthorized(context.Background(), g, reqAuto, noopRun[security.CapFileRead]), "同步审批发射流事件")
		requireTrue(t, capturedOpID.Equal(op1), "自动继承 OperationStream.OperationID 失败")
		stream.Close()
		sawChallenge, sawTransition := false, false
		for ev, sErr := range stream.All(context.Background()) {
			requireNoErr(t, sErr, "stream.All")
			if _, ok := ev.(*events.ApprovalChallengeEvent); ok {
				sawChallenge = true
			}
			if _, ok := ev.(*events.FSMTransitionEvent); ok {
				sawTransition = true
			}
		}
		requireTrue(t, sawChallenge && sawTransition, "期望 OperationStream 自动对齐并收到挑战与转移事件")
	})

	t.Run("explicit_trace_or_op_id_mismatch_rejected", func(t *testing.T) {
		stream2, err := events.NewOperationStream(events.OperationStreamConfig{
			TraceID: tid1, OperationID: op1, OperationBuffer: 8,
		})
		requireNoErr(t, err, "NewOperationStream(2)")
		defer stream2.Close()

		_, err = NewGateRequest(GateRequestSpec[security.CapFileRead]{
			TraceID: algebraic.Some(tid2), Binding: bind, Risk: security.RiskModerate, OperationStream: stream2,
		})
		requireErrIs(t, err, ErrInvalidRequest, "TraceID 与 OperationStream 冲突")

		_, err = NewGateRequest(GateRequestSpec[security.CapFileRead]{
			OperationID: algebraic.Some(op2), Binding: bind, Risk: security.RiskModerate, OperationStream: stream2,
		})
		requireErrIs(t, err, ErrInvalidRequest, "OperationID 与 OperationStream 冲突")
	})
}

func TestRecordDeniedAuditFailureExposure(t *testing.T) {
	clk2, ent2 := newFakeClock(baseTestTime()), newFakeEntropy(172)
	sink2 := newFakeAuditSink(t, "gate-denied-clock-02")
	g2 := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustPolicy(t, security.RiskDangerous),
		AuditSink: sink2, Clock: clk2, Entropy: ent2,
	})
	denyReq := mustNewRequest(t, GateRequestSpec[security.CapInspect]{
		Binding: mustBinding(t, security.CapabilityInspect, "nodes", "list", "web-01"),
		Risk:    security.RiskSafe,
		Verdict: algebraic.Some(security.VerdictDeny),
	})
	clk2.Set(time.Time{})
	err := WithAuthorized(context.Background(), g2, denyReq, noopRun[security.CapInspect])
	requireErrIs(t, err, ErrAuthorizationDenied, "保留原始拒绝错误")
	requireErrIs(t, err, ErrAuditPreWriteFailed, "拒绝审计构造失败必须暴露 ErrAuditPreWriteFailed")
}

func assertLastPairAuditDecision(t *testing.T, sink *fakeAuditSink, beforeLen int, want security.DecisionKind) {
	t.Helper()
	entries := sink.snapshotEntries()
	if len(entries) != beforeLen+2 {
		t.Fatalf("期望新增 2 条配对审计记录，before=%d after=%d", beforeLen, len(entries))
	}
	authEv, finEv := entries[beforeLen], entries[beforeLen+1]
	if authEv.Phase() != ports.AuditPhaseAuthorized || finEv.Phase() != ports.AuditPhaseFinalized {
		t.Fatalf("审计阶段不匹配: auth=%s fin=%s", authEv.Phase(), finEv.Phase())
	}
	if authEv.Decision() != want || finEv.Decision() != want {
		t.Fatalf("审计决策来源不匹配: auth=%s fin=%s want=%s", authEv.Decision(), finEv.Decision(), want)
	}
}
