package gate

import (
	"context"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func (g *Gate) runRound2Reprobe(
	ctx context.Context,
	traceID security.TraceID,
	opID security.OperationID,
	req rawGateRequest,
	st fsm.ApprovalState,
	activeBinding security.OperationBinding,
) (fsm.ApprovalState, security.OperationBinding, *policyRejection) {
	zSt, zBind := algebraic.Zero[fsm.ApprovalState](), algebraic.Zero[security.OperationBinding]()
	canSnap, canBinding, err := g.runCanonicalizeProbe(ctx, req)
	if err != nil {
		prev := st.Phase()
		inv, _, evs, tErr := fsm.TransitionApproval(st, fsm.ApprovalInputRound2ProbeFailed(err.Error()))
		if tErr == nil {
			g.emitApprovalEvents(ctx, req.opStream, traceID, opID, prev, inv, evs)
		}
		return zSt, zBind, denyRejection(domi18n.WrapSentinel(ErrApprovalInvalidated, err), opID, activeBinding, st.EffectiveRisk(), "round2_probe_failed")
	}
	canIn, err := fsm.ApprovalInputCanonicalized(canSnap, canBinding)
	if err != nil {
		return zSt, zBind, denyRejection(domi18n.WrapSentinel(ErrApprovalInvalidated, err), opID, activeBinding, st.EffectiveRisk(), "canonical_input_invalid")
	}
	prev := st.Phase()
	next, _, evs, err := fsm.TransitionApproval(st, canIn)
	if err != nil {
		return zSt, zBind, denyRejection(domi18n.WrapSentinel(ErrApprovalInvalidated, err), opID, canBinding, canSnap.Risk(), "reprobe_transition_failed")
	}
	g.emitApprovalEvents(ctx, req.opStream, traceID, opID, prev, next, evs)
	if next.Phase() == fsm.ApprovalPhaseTokenInvalidated {
		err := domi18n.WrapSentinel(ErrScopeEscalated, reasonErrorForSentinel(ErrApprovalInvalidated, next.Reason(), domi18n.KeyGateReasonScopeEscalated))
		return zSt, zBind, denyRejection(err, opID, canBinding, next.EffectiveRisk(), "scope_escalated")
	}
	return next, canBinding, nil
}

func (g *Gate) verifyTokenWithFSM(
	ctx context.Context,
	traceID security.TraceID,
	opID security.OperationID,
	req rawGateRequest,
	st fsm.ApprovalState,
	env security.ApprovalEnvelope,
	win approvalWindow,
	verifyBinding security.OperationBinding,
	resp ports.ApprovalDecisionResponse,
	successReason string,
) (approvalOutcome, *policyRejection) {
	now := g.clock.Now().UTC().Round(0)
	active := win.isActive(g.clock, env, now)
	verifyNow := now
	if !active && env.IsActiveAt(now) {
		if exp, ok := env.ExpiresAt(); ok {
			verifyNow = exp
		}
	}
	verifyIn, err := fsm.ApprovalInputVerifyToken(resp.EnvelopeDigest(), verifyBinding, verifyNow, resp.Approved())
	if err != nil {
		return approvalOutcome{}, denyRejection(domi18n.WrapSentinel(ErrApprovalMismatch, err), opID, verifyBinding, st.EffectiveRisk(), "approval_verify_input_invalid")
	}
	prev := st.Phase()
	finalState, _, evs, err := fsm.TransitionApproval(st, verifyIn)
	if err != nil {
		return approvalOutcome{}, denyRejection(domi18n.WrapSentinel(ErrApprovalInvalidated, err), opID, verifyBinding, st.EffectiveRisk(), "approval_verify_failed")
	}
	g.emitApprovalEvents(ctx, req.opStream, traceID, opID, prev, finalState, evs)

	switch finalState.Phase() {
	case fsm.ApprovalPhaseApproved:
		return approvalOutcome{
			opID: opID, binding: finalState.ActiveBinding(), risk: finalState.EffectiveRisk(),
			approvedViaChg: true, reason: successReason,
			approvalEnv: env, approvalWin: win, hasApprovalWin: true,
		}, nil
	case fsm.ApprovalPhaseDenied:
		if resp.Canceled() {
			err := domi18n.WrapSentinel(ErrApprovalRejected, ErrApprovalCanceled)
			return approvalOutcome{}, needApprovalRejectionWithReason(err, opID, verifyBinding, st.EffectiveRisk(), "approval_canceled", "approval canceled by operator")
		}
		return approvalOutcome{}, needApprovalRejectionWithReason(ErrApprovalRejected, opID, verifyBinding, st.EffectiveRisk(), "approval_rejected", "approval rejected by operator")
	case fsm.ApprovalPhaseTokenInvalidated:
		if !active {
			return approvalOutcome{}, needApprovalRejectionWithReason(ErrApprovalExpired, opID, verifyBinding, st.EffectiveRisk(), "approval_expired", "approval expired")
		}
		err := reasonErrorForSentinel(ErrApprovalMismatch, finalState.Reason(), domi18n.KeyGateReasonTokenInvalidated)
		return approvalOutcome{}, denyRejection(err, opID, verifyBinding, st.EffectiveRisk(), "approval_mismatch")
	default:
		return approvalOutcome{}, denyRejection(ErrApprovalInvalidated, opID, verifyBinding, st.EffectiveRisk(), "approval_invalidated")
	}
}

func (g *Gate) runCanonicalizeProbe(ctx context.Context, req rawGateRequest) (security.ScopeSnapshot, security.OperationBinding, error) {
	zSnap, zBind := algebraic.Zero[security.ScopeSnapshot](), algebraic.Zero[security.OperationBinding]()
	res, err := req.canonicalize(ctx)
	if err != nil {
		return zSnap, zBind, err
	}
	if !res.Binding.IsValid() || res.Binding.Capability() != req.capKind {
		return zSnap, zBind, domi18n.EF(ErrScopeEscalated, domi18n.KeyGateCanonBindingInvalid)
	}
	canRisk := req.risk
	if r, ok := res.Risk.Get(); ok {
		canRisk = canRisk.Join(r)
	}
	canVerdict := req.verdict
	if v, ok := res.Verdict.Get(); ok {
		canVerdict = canVerdict.Meet(v)
	}
	canFloor := mergeDecisionFloor(req.decisionFloor, res.DecisionFloor)
	paths := unionPaths(res.Binding.CanonicalPaths(), res.Paths)
	recPaths := unionPaths(res.Binding.RecursivePaths(), res.RecursivePaths)
	snap, err := g.policy.evaluateScopeSnapshot(g.profile, res.Binding, canRisk, canVerdict, canFloor, paths, recPaths, req.commandTexts)
	if err != nil {
		return zSnap, zBind, err
	}
	return snap, res.Binding, nil
}

type replayRecordStatus uint8

const (
	replayStatusRecorded replayRecordStatus = iota
	replayStatusReplayed
	replayStatusCapacityFull
)

func (g *Gate) recordSingleUseEnvelope(dig security.Digest, env security.ApprovalEnvelope, win approvalWindow, invalidated bool) replayRecordStatus {
	exp, okE := env.ExpiresAt()
	nonce, okN := env.Nonce()
	if !okE || !okN {
		// Fail closed if an envelope lacks expiry or nonce instead of treating it as recorded.
		return replayStatusReplayed
	}
	kind := consumedKindUsed
	if invalidated {
		kind = consumedKindInvalidated
	}
	now := g.clock.Now().UTC().Round(0)
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, seenDig := g.consumedDig[dig]; seenDig {
		return replayStatusReplayed
	}
	if _, seenNonce := g.consumedNonce[nonce]; seenNonce {
		return replayStatusReplayed
	}
	return g.recordConsumedLocked(dig, nonce, exp, win, kind, now)
}

func (g *Gate) recordConsumedLocked(dig security.Digest, nonce [16]byte, exp time.Time, win approvalWindow, kind uint8, now time.Time) replayRecordStatus {
	if len(g.consumedDig) >= g.policy.maxReplayHistory {
		g.pruneExpiredConsumedLocked(now)
		// Never evict unexpired active nonces; fail closed when replay table is full.
		if len(g.consumedDig) >= g.policy.maxReplayHistory {
			return replayStatusCapacityFull
		}
	}
	g.consumedDig[dig] = consumedRecord{expiresAt: exp, kind: kind}
	g.consumedNonce[nonce] = exp
	g.consumedOrder = append(g.consumedOrder, consumedEntry{dig: dig, nonce: nonce, expiresAt: exp, window: win})
	if g.earliestConsumedExp.IsZero() || exp.Before(g.earliestConsumedExp) {
		g.earliestConsumedExp = exp
	}
	return replayStatusRecorded
}

func (g *Gate) pruneExpiredConsumedLocked(now time.Time) {
	kept := g.consumedOrder[:0]
	var minExp time.Time
	for i := g.consumedHead; i < len(g.consumedOrder); i++ {
		e := g.consumedOrder[i]
		if e.window.isExpired(g.clock, e.expiresAt, now) {
			delete(g.consumedDig, e.dig)
			delete(g.consumedNonce, e.nonce)
			continue
		}
		kept = append(kept, e)
		if minExp.IsZero() || e.expiresAt.Before(minExp) {
			minExp = e.expiresAt
		}
	}
	clear(g.consumedOrder[len(kept):])
	g.consumedOrder = kept
	g.consumedHead = 0
	g.earliestConsumedExp = minExp
}
