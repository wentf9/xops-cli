package fsm

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
)

func mustApprovalBinding(t *testing.T, path string) security.OperationBinding {
	t.Helper()
	b, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     security.CapabilityKindOf[security.CapFileMut](),
		Tool:           "sftp",
		Action:         "write",
		NodeID:         "prod-1",
		CanonicalPaths: []string{path},
	})
	if err != nil {
		t.Fatalf("NewOperationBinding(%q) 失败: %v", path, err)
	}
	return b
}

func mustScopeSnap(t *testing.T, path string, zones []string, risk security.RiskLevel, dec security.GuardrailDecision) security.ScopeSnapshot {
	t.Helper()
	sp, err := security.NewScopedPath(path, false, zones...)
	if err != nil {
		t.Fatalf("NewScopedPath(%q) 失败: %v", path, err)
	}
	snap, err := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
		Capability: security.CapabilityKindOf[security.CapFileMut](),
		TargetNode: "prod-1",
		Verdict:    security.VerdictAllow,
		Risk:       risk,
		Decision:   dec,
		Paths:      []security.ScopedPath{sp},
	})
	if err != nil {
		t.Fatalf("NewScopeSnapshot 失败: %v", err)
	}
	return snap
}

func mustApprovalEnvelope(t *testing.T, opID security.OperationID, bind security.OperationBinding, risk security.RiskLevel, issuedAt time.Time) (security.ApprovalEnvelope, security.Digest) {
	t.Helper()
	dec, err := security.NewDecisionNeedApproval(risk, "need operator approval")
	if err != nil {
		t.Fatalf("NewDecisionNeedApproval 失败: %v", err)
	}
	ttl := algebraic.FromStdDuration(5 * time.Minute)
	var nonce [16]byte
	nonce[0] = 0x7F
	env, err := security.NewApprovalEnvelope(security.ApprovalEnvelopeSpec{
		OperationID:  opID,
		Binding:      bind,
		Risk:         risk,
		Decision:     dec,
		ScopeSummary: "write " + bind.Action(),
		IssuedAt:     issuedAt,
		TTL:          ttl,
		Nonce:        nonce,
	})
	if err != nil {
		t.Fatalf("NewApprovalEnvelope 失败: %v", err)
	}
	dig, err := env.Digest()
	if err != nil {
		t.Fatalf("env.Digest 失败: %v", err)
	}
	return env, dig
}

func assertApprovalPhase(t *testing.T, st ApprovalState, err error, want ApprovalPhase) {
	t.Helper()
	if err != nil || st.Phase() != want {
		t.Fatalf("期望阶段 %s，实际 phase=%v err=%v", want, st.Phase(), err)
	}
}

func assertApprovalSingleEffect(t *testing.T, effs []ApprovalEffect, want ApprovalEffectKind) {
	t.Helper()
	if len(effs) != 1 || effs[0].Kind() != want {
		t.Fatalf("期望唯一副作用 %s，实际 %v", want, effs)
	}
}

func TestApprovalProtectedAToProtectedBRedirectForcesChallenge(t *testing.T) {
	opID := testOpID(10)
	lexBind := mustApprovalBinding(t, "/etc/app/a.conf")
	canBind := mustApprovalBinding(t, "/etc/shadow")
	lexSnap := mustScopeSnap(t, "/etc/app/a.conf", []string{"protected-a"}, security.RiskModerate, security.NewDecisionAllow("lex allow"))
	canSnap := mustScopeSnap(t, "/etc/shadow", []string{"protected-b"}, security.RiskModerate, security.NewDecisionAllow("can allow"))

	ctx, err := NewApprovalContext(ApprovalContextSpec{OperationID: opID, LexicalBinding: lexBind, LexicalSnapshot: lexSnap})
	if err != nil {
		t.Fatalf("NewApprovalContext 失败: %v", err)
	}
	st, err := NewApprovalState(ctx)
	assertApprovalPhase(t, st, err, ApprovalPhaseLexicalPrecheck)

	st, effs, _, err := TransitionApproval(st, ApprovalInputEvaluateLexical(true))
	assertApprovalPhase(t, st, err, ApprovalPhaseCanonicalizing)
	assertApprovalSingleEffect(t, effs, ApprovalEffectCanonicalize)

	inCan, err := ApprovalInputCanonicalized(canSnap, canBind)
	if err != nil {
		t.Fatalf("ApprovalInputCanonicalized 失败: %v", err)
	}
	st, _, _, err = TransitionApproval(st, inCan)
	assertApprovalPhase(t, st, err, ApprovalPhaseEvaluatingEscalation)

	st, effs, evs, err := TransitionApproval(st, ApprovalInputEvaluateEscalation())
	assertApprovalPhase(t, st, err, ApprovalPhaseChallengePending)
	assertApprovalSingleEffect(t, effs, ApprovalEffectRequestChallenge)
	if !st.Escalated() || !slices.Contains(st.EscalationReasons(), security.EscalationProtectedRedirect) {
		t.Fatalf("升级原因必须包含 EscalationProtectedRedirect: escalated=%v reasons=%v", st.Escalated(), st.EscalationReasons())
	}
	if len(evs) != 2 || evs[0].Kind() != ApprovalEventEscalationDetected {
		t.Fatalf("期望 EscalationDetected 事件，实际 %v", evs)
	}

	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	env, dig := mustApprovalEnvelope(t, opID, canBind, security.RiskModerate, now)
	inIssue, _ := ApprovalInputIssueChallenge(env)
	st, effs, _, err = TransitionApproval(st, inIssue)
	assertApprovalPhase(t, st, err, ApprovalPhaseChallengeIssued)
	assertApprovalSingleEffect(t, effs, ApprovalEffectPresentChallenge)

	inVerify, _ := ApprovalInputVerifyToken(dig, canBind, now.Add(time.Minute), true)
	st, _, _, err = TransitionApproval(st, inVerify)
	assertApprovalPhase(t, st, err, ApprovalPhaseApproved)
	if !st.IsApproved() || !st.Escalated() || !slices.Contains(st.EscalationReasons(), security.EscalationProtectedRedirect) {
		t.Fatalf("Approved 后必须保留 escalated 与 escalationReasons")
	}
}

func TestApprovalVerdictDenyAndMonotoneLatticeJoin(t *testing.T) {
	opID := testOpID(14)
	bind := mustApprovalBinding(t, "/etc/app/a.conf")
	sp, _ := security.NewScopedPath("/etc/app/a.conf", false)
	denyLex, _ := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
		Capability: security.CapabilityKindOf[security.CapFileMut](), TargetNode: "prod-1",
		Verdict: security.VerdictDeny, Risk: security.RiskSafe, Decision: security.NewDecisionAllow("allow"), Paths: []security.ScopedPath{sp},
	})

	t.Run("lexical_verdict_deny_overrides_decision_allow", func(t *testing.T) {
		ctxDeny, _ := NewApprovalContext(ApprovalContextSpec{OperationID: opID, LexicalBinding: bind, LexicalSnapshot: denyLex})
		st0, _ := NewApprovalState(ctxDeny)
		st0, _, _, err := TransitionApproval(st0, ApprovalInputEvaluateLexical(false))
		assertApprovalPhase(t, st0, err, ApprovalPhaseDenied)
	})

	t.Run("canonical_verdict_deny_skips_challenge_pending", func(t *testing.T) {
		allowLex := mustScopeSnap(t, "/etc/app/a.conf", nil, security.RiskSafe, security.NewDecisionAllow("allow"))
		ctxCanDeny, _ := NewApprovalContext(ApprovalContextSpec{OperationID: opID, LexicalBinding: bind, LexicalSnapshot: allowLex})
		stCan, _ := NewApprovalState(ctxCanDeny)
		stCan, _, _, _ = TransitionApproval(stCan, ApprovalInputEvaluateLexical(true))
		inCanDeny, _ := ApprovalInputCanonicalized(denyLex, bind)
		stCan, _, _, _ = TransitionApproval(stCan, inCanDeny)
		stCan, _, _, err := TransitionApproval(stCan, ApprovalInputEvaluateEscalation())
		assertApprovalPhase(t, stCan, err, ApprovalPhaseDenied)
	})

	t.Run("monotone_lattice_join_preserves_dangerous_risk_floor", func(t *testing.T) {
		needDec, _ := security.NewDecisionNeedApproval(security.RiskDangerous, "protected symlink")
		lexSnap := mustScopeSnap(t, "/etc/app/link", []string{"protected-a"}, security.RiskDangerous, needDec)
		canSnap := mustScopeSnap(t, "/tmp/target", nil, security.RiskSafe, security.NewDecisionAllow("outside"))
		ctxJoin, _ := NewApprovalContext(ApprovalContextSpec{OperationID: opID, LexicalBinding: mustApprovalBinding(t, "/etc/app/link"), LexicalSnapshot: lexSnap})
		st, _ := NewApprovalState(ctxJoin)
		st, _, _, err := TransitionApproval(st, ApprovalInputEvaluateLexical(true))
		assertApprovalPhase(t, st, err, ApprovalPhaseCanonicalizing)
		canBind := mustApprovalBinding(t, "/tmp/target")
		inCan, _ := ApprovalInputCanonicalized(canSnap, canBind)
		st, _, _, err = TransitionApproval(st, inCan)
		assertApprovalPhase(t, st, err, ApprovalPhaseEvaluatingEscalation)
		st, _, _, err = TransitionApproval(st, ApprovalInputEvaluateEscalation())
		assertApprovalPhase(t, st, err, ApprovalPhaseChallengePending)
		if st.EffectiveRisk() != security.RiskDangerous {
			t.Fatalf("有效合并风险必须保留 RiskDangerous，实际 %s", st.EffectiveRisk())
		}
		now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		lowEnv, _ := mustApprovalEnvelope(t, opID, canBind, security.RiskSafe, now)
		inLow, _ := ApprovalInputIssueChallenge(lowEnv)
		if _, _, _, err := TransitionApproval(st, inLow); !errors.Is(err, ErrInvalidApprovalEnvelope) {
			t.Fatalf("降级风险信封必须拒绝，实际 %v", err)
		}
	})
}

func TestApprovalIdentityDriftAndBenignRound2Pinning(t *testing.T) {
	opID := testOpID(15)
	lexBind := mustApprovalBinding(t, "/app/current/cfg")
	lexSnap := mustScopeSnap(t, "/app/current/cfg", nil, security.RiskSafe, security.NewDecisionAllow("ok"))
	ctx, _ := NewApprovalContext(ApprovalContextSpec{OperationID: opID, LexicalBinding: lexBind, LexicalSnapshot: lexSnap})

	t.Run("node_id_target_node_mismatch_rejected_in_constructor", func(t *testing.T) {
		otherNodeBind, _ := security.NewOperationBinding(security.OperationBindingSpec{
			Capability: security.CapabilityKindOf[security.CapFileMut](), Tool: "sftp", Action: "write", NodeID: "prod-2", CanonicalPaths: []string{"/app/current/cfg"},
		})
		if _, err := NewApprovalContext(ApprovalContextSpec{OperationID: opID, LexicalBinding: otherNodeBind, LexicalSnapshot: lexSnap}); !errors.Is(err, ErrInvalidContext) {
			t.Fatalf("NodeID 与 TargetNode 不一致必须拒绝: %v", err)
		}
	})

	t.Run("canonical_non_path_action_drift_denied", func(t *testing.T) {
		st, _ := NewApprovalState(ctx)
		st, _, _, _ = TransitionApproval(st, ApprovalInputEvaluateLexical(true))
		driftBind, _ := security.NewOperationBinding(security.OperationBindingSpec{
			Capability: security.CapabilityKindOf[security.CapFileMut](), Tool: "sftp", Action: "delete", NodeID: "prod-1", CanonicalPaths: []string{"/app/current/cfg"},
		})
		inDrift, _ := ApprovalInputCanonicalized(lexSnap, driftBind)
		stDrift, _, _, err := TransitionApproval(st, inDrift)
		assertApprovalPhase(t, stDrift, err, ApprovalPhaseDenied)
	})

	t.Run("benign_round2_pins_canonical_binding_and_verdict_deny_invalidates", func(t *testing.T) {
		stApp, _ := NewApprovalState(ctx)
		stApp, _, _, err := TransitionApproval(stApp, ApprovalInputEvaluateLexical(false))
		assertApprovalPhase(t, stApp, err, ApprovalPhaseApproved)
		realBind := mustApprovalBinding(t, "/app/releases/v2/cfg")
		realSnap := mustScopeSnap(t, "/app/releases/v2/cfg", nil, security.RiskSafe, security.NewDecisionAllow("ok"))
		inBenign, _ := ApprovalInputCanonicalized(realSnap, realBind)
		stPinned, _, _, err := TransitionApproval(stApp, inBenign)
		assertApprovalPhase(t, stPinned, err, ApprovalPhaseApproved)
		if !stPinned.ActiveBinding().Equal(realBind) {
			t.Fatalf("良性 Round-2 规范化必须将 ActiveBinding 钉住为规范目标路径")
		}
		spDeny, _ := security.NewScopedPath("/app/releases/v2/cfg", false)
		denySnap, _ := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
			Capability: security.CapabilityKindOf[security.CapFileMut](), TargetNode: "prod-1",
			Verdict: security.VerdictDeny, Risk: security.RiskSafe, Decision: security.NewDecisionAllow("allow"), Paths: []security.ScopedPath{spDeny},
		})
		inDeny, _ := ApprovalInputCanonicalized(denySnap, realBind)
		stInv, _, _, err := TransitionApproval(stPinned, inDeny)
		assertApprovalPhase(t, stInv, err, ApprovalPhaseTokenInvalidated)
	})

	t.Run("one_to_one_recursive_path_swap_forces_challenge_and_invalidates_reprobe", func(t *testing.T) {
		mkRecBind := func(path string) security.OperationBinding {
			b, bErr := security.NewOperationBinding(security.OperationBindingSpec{
				Capability:     security.CapabilityKindOf[security.CapFileMut](),
				Tool:           "sftp",
				Action:         "remove_tree",
				NodeID:         "prod-1",
				RecursivePaths: []string{path},
			})
			if bErr != nil {
				t.Fatalf("NewOperationBinding(%q): %v", path, bErr)
			}
			return b
		}
		mkRecSnap := func(path string) security.ScopeSnapshot {
			sp, sErr := security.NewScopedPath(path, true)
			if sErr != nil {
				t.Fatalf("NewScopedPath(%q): %v", path, sErr)
			}
			sn, sErr := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
				Capability: security.CapabilityKindOf[security.CapFileMut](),
				TargetNode: "prod-1",
				Verdict:    security.VerdictAllow,
				Risk:       security.RiskSafe,
				Decision:   security.NewDecisionAllow("ok"),
				Paths:      []security.ScopedPath{sp},
			})
			if sErr != nil {
				t.Fatalf("NewScopeSnapshot(%q): %v", path, sErr)
			}
			return sn
		}
		lexRecBind, canRecBind := mkRecBind("/tmp/a"), mkRecBind("/var/b")
		lexRecSnap, canRecSnap := mkRecSnap("/tmp/a"), mkRecSnap("/var/b")
		recCtx, err := NewApprovalContext(ApprovalContextSpec{OperationID: opID, LexicalBinding: lexRecBind, LexicalSnapshot: lexRecSnap})
		if err != nil {
			t.Fatalf("NewApprovalContext: %v", err)
		}

		// Round-1: 1-to-1 recursive redirect must escalate and force challenge.
		st1, _ := NewApprovalState(recCtx)
		st1, _, _, err = TransitionApproval(st1, ApprovalInputEvaluateLexical(true))
		assertApprovalPhase(t, st1, err, ApprovalPhaseCanonicalizing)
		inCan, _ := ApprovalInputCanonicalized(canRecSnap, canRecBind)
		st1, _, _, err = TransitionApproval(st1, inCan)
		assertApprovalPhase(t, st1, err, ApprovalPhaseEvaluatingEscalation)
		st1, _, _, err = TransitionApproval(st1, ApprovalInputEvaluateEscalation())
		assertApprovalPhase(t, st1, err, ApprovalPhaseChallengePending)
		if !st1.Escalated() || !slices.Contains(st1.EscalationReasons(), security.EscalationRecursiveExpanded) {
			t.Fatalf("1-to-1 recursive swap must include EscalationRecursiveExpanded: escalated=%v reasons=%v", st1.Escalated(), st1.EscalationReasons())
		}

		// Round-2 reprobe on un-enveloped approved state: 1-to-1 recursive redirect must invalidate.
		st2, _ := NewApprovalState(recCtx)
		st2, _, _, err = TransitionApproval(st2, ApprovalInputEvaluateLexical(false))
		assertApprovalPhase(t, st2, err, ApprovalPhaseApproved)
		st2Inv, _, _, err := TransitionApproval(st2, inCan)
		assertApprovalPhase(t, st2Inv, err, ApprovalPhaseTokenInvalidated)
		if !slices.Contains(st2Inv.EscalationReasons(), security.EscalationRecursiveExpanded) {
			t.Fatalf("Round-2 1-to-1 recursive swap must record EscalationRecursiveExpanded: reasons=%v", st2Inv.EscalationReasons())
		}
	})
}

func makeIssuedApproval(t *testing.T, opID security.OperationID, path string, now time.Time) (ApprovalState, security.OperationBinding, security.Digest, security.GuardrailDecision) {
	t.Helper()
	bind := mustApprovalBinding(t, path)
	needDec, _ := security.NewDecisionNeedApproval(security.RiskDangerous, "dangerous write")
	snap := mustScopeSnap(t, path, []string{"protected-a"}, security.RiskDangerous, needDec)
	ctx, err := NewApprovalContext(ApprovalContextSpec{OperationID: opID, LexicalBinding: bind, LexicalSnapshot: snap})
	if err != nil {
		t.Fatalf("NewApprovalContext 失败: %v", err)
	}
	env, dig := mustApprovalEnvelope(t, opID, bind, security.RiskDangerous, now)
	st, _ := NewApprovalState(ctx)
	st, _, _, _ = TransitionApproval(st, ApprovalInputEvaluateLexical(false))
	inIssue, _ := ApprovalInputIssueChallenge(env)
	st, _, _, err = TransitionApproval(st, inIssue)
	assertApprovalPhase(t, st, err, ApprovalPhaseChallengeIssued)
	return st, bind, dig, needDec
}

func TestApprovalRound2ProbeFailureAndTokenInvalidation(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	t.Run("probe_failure_after_issue_invalidates_and_blocks_reuse", func(t *testing.T) {
		issued, bind, dig, _ := makeIssuedApproval(t, testOpID(11), "/srv/config.yaml", now)
		inv, effs, _, err := TransitionApproval(issued, ApprovalInputRound2ProbeFailed("sftp lstat failed"))
		assertApprovalPhase(t, inv, err, ApprovalPhaseTokenInvalidated)
		assertApprovalSingleEffect(t, effs, ApprovalEffectInvalidateToken)
		inVerify, _ := ApprovalInputVerifyToken(dig, bind, now.Add(time.Second), true)
		if _, _, _, err := TransitionApproval(inv, inVerify); !errors.Is(err, ErrIllegalTransition) {
			t.Fatalf("已作废令牌严禁复用，期望 ErrIllegalTransition，实际 %v", err)
		}
	})

	t.Run("escalation_after_issue_invalidates_token", func(t *testing.T) {
		issued2, _, _, needDec := makeIssuedApproval(t, testOpID(11), "/srv/config.yaml", now)
		escSnap := mustScopeSnap(t, "/etc/passwd", []string{"protected-b"}, security.RiskDangerous, needDec)
		inEsc, _ := ApprovalInputCanonicalized(escSnap, mustApprovalBinding(t, "/etc/passwd"))
		inv2, effs2, _, err := TransitionApproval(issued2, inEsc)
		assertApprovalPhase(t, inv2, err, ApprovalPhaseTokenInvalidated)
		assertApprovalSingleEffect(t, effs2, ApprovalEffectInvalidateToken)
	})

	t.Run("probe_failure_after_approval_revokes_token", func(t *testing.T) {
		issued3, bind3, dig3, _ := makeIssuedApproval(t, testOpID(11), "/srv/config.yaml", now)
		inVerify, _ := ApprovalInputVerifyToken(dig3, bind3, now.Add(time.Second), true)
		approved, _, _, err := TransitionApproval(issued3, inVerify)
		assertApprovalPhase(t, approved, err, ApprovalPhaseApproved)
		revoked, _, _, err := TransitionApproval(approved, ApprovalInputRound2ProbeFailed("race detected"))
		assertApprovalPhase(t, revoked, err, ApprovalPhaseTokenInvalidated)
	})

	t.Run("bound_envelope_redirect_to_unprotected_path_invalidates_token", func(t *testing.T) {
		issued4, bind4, dig4, _ := makeIssuedApproval(t, testOpID(16), "/srv/config.yaml", now)
		inVerify4, _ := ApprovalInputVerifyToken(dig4, bind4, now.Add(time.Second), true)
		approvedEnv, _, _, err := TransitionApproval(issued4, inVerify4)
		assertApprovalPhase(t, approvedEnv, err, ApprovalPhaseApproved)
		if !approvedEnv.Envelope().IsSome() {
			t.Fatal("经挑战核准后的 Approved 状态必须持有已绑定信封")
		}
		unprotBind := mustApprovalBinding(t, "/var/data/prod.db")
		unprotSnap := mustScopeSnap(t, "/var/data/prod.db", nil, security.RiskSafe, security.NewDecisionAllow("unprotected"))
		inRedirect, _ := ApprovalInputCanonicalized(unprotSnap, unprotBind)
		invRedirect, effsRedir, _, err := TransitionApproval(approvedEnv, inRedirect)
		assertApprovalPhase(t, invRedirect, err, ApprovalPhaseTokenInvalidated)
		assertApprovalSingleEffect(t, effsRedir, ApprovalEffectInvalidateToken)
		if !invRedirect.InvalidatedDigest().IsSome() {
			t.Fatal("信封路径重定向作废必须保留被吊销的 InvalidatedDigest")
		}
	})
}

func TestApprovalTokenExpiryTamperAndUserDeny(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	issued1, bind, dig, _ := makeIssuedApproval(t, testOpID(13), "/srv/config.yaml", now)
	expiredIn, _ := ApprovalInputVerifyToken(dig, bind, now.Add(10*time.Minute), true)
	st, _, _, err := TransitionApproval(issued1, expiredIn)
	assertApprovalPhase(t, st, err, ApprovalPhaseTokenInvalidated)

	issued2, _, _, _ := makeIssuedApproval(t, testOpID(13), "/srv/config.yaml", now)
	badDigIn, _ := ApprovalInputVerifyToken(testDigest("tampered"), bind, now.Add(time.Second), true)
	st, _, _, err = TransitionApproval(issued2, badDigIn)
	assertApprovalPhase(t, st, err, ApprovalPhaseTokenInvalidated)

	issued3, _, _, _ := makeIssuedApproval(t, testOpID(13), "/srv/config.yaml", now)
	rejectIn, _ := ApprovalInputVerifyToken(algebraic.Zero[security.Digest](), algebraic.Zero[security.OperationBinding](), now.Add(time.Second), false)
	st, effs, _, err := TransitionApproval(issued3, rejectIn)
	assertApprovalPhase(t, st, err, ApprovalPhaseDenied)
	assertApprovalSingleEffect(t, effs, ApprovalEffectInvalidateToken)
	if !st.InvalidatedDigest().IsSome() || !st.ActiveBinding().Equal(bind) {
		t.Fatalf("用户拒绝已签发挑战必须保留 InvalidatedDigest 与 ActiveBinding")
	}
}

func TestApprovalExhaustivePhaseInputMatrix(t *testing.T) {
	opID := testOpID(12)
	bind := mustApprovalBinding(t, "/tmp/ok.txt")
	allowSnap := mustScopeSnap(t, "/tmp/ok.txt", nil, security.RiskSafe, security.NewDecisionAllow("ok"))
	needDec, _ := security.NewDecisionNeedApproval(security.RiskSafe, "ask")
	needSnap := mustScopeSnap(t, "/tmp/ok.txt", nil, security.RiskSafe, needDec)
	ctx, _ := NewApprovalContext(ApprovalContextSpec{OperationID: opID, LexicalBinding: bind, LexicalSnapshot: allowSnap})
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	env, dig := mustApprovalEnvelope(t, opID, bind, security.RiskSafe, now)

	states := []ApprovalState{
		approvalAt(ctx, ApprovalPhaseLexicalPrecheck, allowSnap, bind),
		approvalAt(ctx, ApprovalPhaseCanonicalizing, allowSnap, bind),
		approvalAt(ctx, ApprovalPhaseEvaluatingEscalation, needSnap, bind),
		approvalAt(ctx, ApprovalPhaseChallengePending, needSnap, bind),
		{
			phase:          ApprovalPhaseChallengeIssued,
			ctx:            ctx,
			activeSnapshot: needSnap,
			activeBinding:  bind,
			effectiveRisk:  needSnap.Risk(),
			envelope:       algebraic.Some(env),
			envelopeDigest: algebraic.Some(dig),
			valid:          true,
		},
		{
			phase:          ApprovalPhaseApproved,
			ctx:            ctx,
			activeSnapshot: allowSnap,
			activeBinding:  bind,
			effectiveRisk:  allowSnap.Risk(),
			envelope:       algebraic.Some(env),
			envelopeDigest: algebraic.Some(dig),
			valid:          true,
		},
		{phase: ApprovalPhaseTokenInvalidated, ctx: ctx, reason: "inv", valid: true},
		{phase: ApprovalPhaseDenied, ctx: ctx, reason: "den", valid: true},
	}
	inCan, _ := ApprovalInputCanonicalized(allowSnap, bind)
	inIssue, _ := ApprovalInputIssueChallenge(env)
	inVerify, _ := ApprovalInputVerifyToken(dig, bind, now.Add(time.Second), true)
	inputs := []ApprovalInput{
		ApprovalInputEvaluateLexical(false),
		inCan,
		ApprovalInputRound2ProbeFailed("fail"),
		ApprovalInputEvaluateEscalation(),
		inIssue,
		inVerify,
	}
	if _, _, _, err := TransitionApproval(ApprovalState{}, inputs[0]); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("零值状态应返回 ErrInvalidState: %v", err)
	}
	if _, _, _, err := TransitionApproval(states[0], ApprovalInput{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("零值输入应返回 ErrInvalidInput: %v", err)
	}
	allowed := map[[2]int]bool{
		{0, 0}: true,
		{1, 1}: true, {1, 2}: true,
		{2, 2}: true, {2, 3}: true,
		{3, 1}: true, {3, 2}: true, {3, 4}: true,
		{4, 1}: true, {4, 2}: true, {4, 5}: true,
		{5, 1}: true, {5, 2}: true,
	}
	for i, st := range states {
		for j, in := range inputs {
			next, effs, evs, err := TransitionApproval(st, in)
			if allowed[[2]int{i, j}] && err != nil {
				t.Fatalf("Approval 矩阵(%s, %d) 期望合法，实际 %v", st.Phase(), j, err)
			}
			if !allowed[[2]int{i, j}] && (!errors.Is(err, ErrIllegalTransition) || next.Phase() != st.Phase() || len(effs) != 0 || len(evs) != 0) {
				t.Fatalf("Approval 矩阵(%s, %d) 应失败关闭: next=%v err=%v", st.Phase(), j, next.Phase(), err)
			}
		}
	}
}
