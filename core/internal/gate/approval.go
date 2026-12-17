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

const (
	consumedKindUsed uint8 = iota + 1
	consumedKindInvalidated
)

type consumedRecord struct {
	expiresAt time.Time
	kind      uint8
}

type approvalWindow struct {
	issuedMono time.Time
	ttl        time.Duration
}

func (w approvalWindow) remaining(clk ports.Clock) time.Duration {
	if w.ttl <= 0 || w.issuedMono.IsZero() {
		return 0
	}
	elapsed := clk.Since(w.issuedMono)
	if elapsed < 0 || elapsed >= w.ttl {
		return 0
	}
	return w.ttl - elapsed
}

func (w approvalWindow) isActive(clk ports.Clock, env security.ApprovalEnvelope, wallNow time.Time) bool {
	if w.ttl <= 0 || w.issuedMono.IsZero() {
		return false
	}
	elapsed := clk.Since(w.issuedMono)
	if elapsed < 0 || elapsed >= w.ttl {
		return false
	}
	return env.IsActiveAt(wallNow)
}

func (w approvalWindow) isExpired(clk ports.Clock, wallExp, wallNow time.Time) bool {
	if wallNow.Before(wallExp) {
		return false
	}
	if w.issuedMono.IsZero() || w.ttl <= 0 {
		return true
	}
	return clk.Since(w.issuedMono) >= w.ttl
}

type consumedEntry struct {
	dig       security.Digest
	nonce     [16]byte
	expiresAt time.Time
	window    approvalWindow
}

type approvalOutcome struct {
	opID           security.OperationID
	binding        security.OperationBinding
	risk           security.RiskLevel
	approvedViaChg bool
	reason         string
	approvalEnv    security.ApprovalEnvelope
	approvalWin    approvalWindow
	hasApprovalWin bool
}

func (a approvalOutcome) isApprovalActive(clk ports.Clock, wallNow time.Time) bool {
	if !a.hasApprovalWin {
		return true
	}
	return a.approvalWin.isActive(clk, a.approvalEnv, wallNow)
}

type policyRejection struct {
	err       error
	decision  security.DecisionKind
	risk      security.RiskLevel
	binding   security.OperationBinding
	opID      security.OperationID
	errorCode string
	reason    string
}

func (g *Gate) evaluatePolicyAndApproval(
	ctx context.Context,
	traceID security.TraceID,
	req rawGateRequest,
) (approvalOutcome, *policyRejection) {
	return g.evaluateFreshRequest(ctx, traceID, req)
}

func (g *Gate) evaluateFreshRequest(
	ctx context.Context,
	traceID security.TraceID,
	req rawGateRequest,
) (approvalOutcome, *policyRejection) {
	opID, err := g.resolveFreshOperationID(req.operationID)
	if err != nil {
		return approvalOutcome{}, &policyRejection{
			err: err, decision: security.DecisionKindDeny, risk: req.risk,
			binding: req.binding, errorCode: "invalid_operation_id", reason: err.Error(),
		}
	}
	lexSnap, err := g.policy.evaluateScopeSnapshot(
		g.profile, req.binding, req.risk, req.verdict, req.decisionFloor, req.paths, req.recursivePaths, req.commandTexts,
	)
	if err != nil {
		return approvalOutcome{}, denyRejection(err, opID, req.binding, req.risk, "policy_eval_failed")
	}
	st, err := initApprovalFSM(opID, req.binding, lexSnap, g.policy.Digest())
	if err != nil {
		return approvalOutcome{}, denyRejection(domi18n.WrapSentinel(ErrAuthorizationDenied, err), opID, req.binding, lexSnap.Risk(), "approval_init_failed")
	}
	prevPhase := st.Phase()
	next, _, evs, err := fsm.TransitionApproval(st, fsm.ApprovalInputEvaluateLexical(req.canonicalize != nil))
	if err != nil {
		return approvalOutcome{}, denyRejection(domi18n.WrapSentinel(ErrAuthorizationDenied, err), opID, req.binding, lexSnap.Risk(), "approval_lexical_failed")
	}
	g.emitApprovalEvents(ctx, req.opStream, traceID, opID, prevPhase, next, evs)
	return g.dispatchFreshPhase(ctx, traceID, opID, req, next)
}

func (g *Gate) dispatchFreshPhase(
	ctx context.Context,
	traceID security.TraceID,
	opID security.OperationID,
	req rawGateRequest,
	st fsm.ApprovalState,
) (approvalOutcome, *policyRejection) {
	switch st.Phase() {
	case fsm.ApprovalPhaseApproved:
		return approvalOutcome{
			opID: opID, binding: st.ActiveBinding(), risk: st.EffectiveRisk(), reason: "policy_allow",
		}, nil
	case fsm.ApprovalPhaseDenied:
		err := reasonErrorForSentinel(ErrAuthorizationDenied, st.Reason(), domi18n.KeyGateReasonGuardrailDenied)
		return approvalOutcome{}, denyRejection(err, opID, st.ActiveBinding(), st.EffectiveRisk(), "policy_denied")
	case fsm.ApprovalPhaseCanonicalizing:
		return g.driveFreshCanonicalization(ctx, traceID, opID, req, st)
	case fsm.ApprovalPhaseChallengePending:
		return g.handleChallengePending(ctx, traceID, opID, req, st)
	default:
		err := domi18n.EF(ErrAuthorizationDenied, domi18n.KeyGateUnknownApprovalPhase, domi18n.Str("phase", st.Phase().String()))
		return approvalOutcome{}, denyRejection(err, opID, req.binding, req.risk, "invalid_approval_phase")
	}
}

func (g *Gate) driveFreshCanonicalization(
	ctx context.Context,
	traceID security.TraceID,
	opID security.OperationID,
	req rawGateRequest,
	st fsm.ApprovalState,
) (approvalOutcome, *policyRejection) {
	canSnap, canBinding, err := g.runCanonicalizeProbe(ctx, req)
	if err != nil {
		prev := st.Phase()
		denied, _, evs, tErr := fsm.TransitionApproval(st, fsm.ApprovalInputRound2ProbeFailed(err.Error()))
		if tErr == nil {
			g.emitApprovalEvents(ctx, req.opStream, traceID, opID, prev, denied, evs)
		}
		return approvalOutcome{}, denyRejection(domi18n.WrapSentinel(ErrCanonicalizeProbeFailed, err), opID, st.ActiveBinding(), st.EffectiveRisk(), "round2_probe_failed")
	}
	canIn, err := fsm.ApprovalInputCanonicalized(canSnap, canBinding)
	if err != nil {
		return approvalOutcome{}, denyRejection(domi18n.WrapSentinel(ErrAuthorizationDenied, err), opID, st.ActiveBinding(), st.EffectiveRisk(), "canonical_input_invalid")
	}
	prev := st.Phase()
	st, _, evs, err := fsm.TransitionApproval(st, canIn)
	if err != nil {
		return approvalOutcome{}, denyRejection(domi18n.WrapSentinel(ErrAuthorizationDenied, err), opID, canBinding, canSnap.Risk(), "canonical_transition_failed")
	}
	g.emitApprovalEvents(ctx, req.opStream, traceID, opID, prev, st, evs)
	if st.Phase() == fsm.ApprovalPhaseDenied {
		return approvalOutcome{}, denyRejection(
			reasonErrorForSentinel(ErrAuthorizationDenied, st.Reason(), domi18n.KeyGateReasonCanonicalDenied),
			opID,
			st.ActiveBinding(),
			st.EffectiveRisk(),
			"canonical_denied",
		)
	}
	prev = st.Phase()
	st, _, evs, err = fsm.TransitionApproval(st, fsm.ApprovalInputEvaluateEscalation())
	if err != nil {
		return approvalOutcome{}, denyRejection(domi18n.WrapSentinel(ErrAuthorizationDenied, err), opID, st.ActiveBinding(), st.EffectiveRisk(), "escalation_eval_failed")
	}
	g.emitApprovalEvents(ctx, req.opStream, traceID, opID, prev, st, evs)
	return g.dispatchPostEscalationPhase(ctx, traceID, opID, req, st)
}

func (g *Gate) dispatchPostEscalationPhase(
	ctx context.Context,
	traceID security.TraceID,
	opID security.OperationID,
	req rawGateRequest,
	st fsm.ApprovalState,
) (approvalOutcome, *policyRejection) {
	switch st.Phase() {
	case fsm.ApprovalPhaseApproved:
		return approvalOutcome{
			opID: opID, binding: st.ActiveBinding(), risk: st.EffectiveRisk(), reason: "canonical_allow",
		}, nil
	case fsm.ApprovalPhaseDenied:
		err := reasonErrorForSentinel(ErrAuthorizationDenied, st.Reason(), domi18n.KeyGateReasonCanonGuardrailDeny)
		return approvalOutcome{}, denyRejection(err, opID, st.ActiveBinding(), st.EffectiveRisk(), "canonical_denied")
	case fsm.ApprovalPhaseChallengePending:
		return g.handleChallengePending(ctx, traceID, opID, req, st)
	default:
		err := domi18n.EF(ErrAuthorizationDenied, domi18n.KeyGateUnknownApprovalPhase, domi18n.Str("phase", st.Phase().String()))
		return approvalOutcome{}, denyRejection(err, opID, st.ActiveBinding(), st.EffectiveRisk(), "invalid_approval_phase")
	}
}

func (g *Gate) resolveApprover(reqApprover ports.ApprovalPort) ports.ApprovalPort {
	if reqApprover != nil {
		return reqApprover
	}
	return g.approver
}

func (g *Gate) handleChallengePending(
	ctx context.Context,
	traceID security.TraceID,
	opID security.OperationID,
	req rawGateRequest,
	st fsm.ApprovalState,
) (approvalOutcome, *policyRejection) {
	approver := g.resolveApprover(req.approver)
	if approver == nil || !approver.CanApprove() {
		err := newApprovalRequiredError(st.EffectiveRisk(), st.ActiveBinding().Capability(), st.Reason(), ports.ErrApprovalChannelUnavailable)
		return approvalOutcome{}, needApprovalRejectionWithReason(
			err, opID, st.ActiveBinding(), st.EffectiveRisk(),
			"approval_channel_unavailable", "approval channel unavailable",
		)
	}
	env, issuedState, dig, win, err := g.mintAndIssueChallenge(ctx, traceID, opID, req, st)
	if err != nil {
		return approvalOutcome{}, denyRejection(err, opID, st.ActiveBinding(), st.EffectiveRisk(), "challenge_mint_failed")
	}
	return g.runInteractiveApproval(ctx, traceID, opID, req, issuedState, env, dig, win, approver)
}

func (g *Gate) mintAndIssueChallenge(
	ctx context.Context,
	traceID security.TraceID,
	opID security.OperationID,
	req rawGateRequest,
	st fsm.ApprovalState,
) (security.ApprovalEnvelope, fsm.ApprovalState, security.Digest, approvalWindow, error) {
	zEnv, zSt, zDig := algebraic.Zero[security.ApprovalEnvelope](), algebraic.Zero[fsm.ApprovalState](), algebraic.Zero[security.Digest]()
	var zWin approvalWindow
	issuedRaw := g.clock.Now()
	now := issuedRaw.UTC().Round(0)
	if !isValidRFC3339Time(now) {
		return zEnv, zSt, zDig, zWin, domi18n.EF(ErrInvalidConfig, domi18n.KeyGateInvalidClockTime)
	}
	nonce, err := security.NewApprovalNonceFrom(g.entropy)
	if err != nil {
		return zEnv, zSt, zDig, zWin, domi18n.WrapSentinel(ErrApprovalRequired, err)
	}
	effRisk := st.EffectiveRisk()
	needDec, err := security.NewDecisionNeedApproval(effRisk, sanitizeReason(st.Reason(), "approval required"))
	if err != nil {
		return zEnv, zSt, zDig, zWin, err
	}
	ttl := g.policy.ApprovalTTL()
	env, err := security.NewApprovalEnvelope(security.ApprovalEnvelopeSpec{
		OperationID:  opID,
		Binding:      st.ActiveBinding(),
		Risk:         effRisk,
		Decision:     needDec,
		ScopeSummary: req.scopeSummary,
		IssuedAt:     now,
		TTL:          ttl,
		Nonce:        nonce,
		PolicyDigest: algebraic.Some(g.policy.Digest()),
	})
	if err != nil {
		return zEnv, zSt, zDig, zWin, err
	}
	issueIn, err := fsm.ApprovalInputIssueChallenge(env)
	if err != nil {
		return zEnv, zSt, zDig, zWin, err
	}
	prev := st.Phase()
	next, _, evs, err := fsm.TransitionApproval(st, issueIn)
	if err != nil {
		return zEnv, zSt, zDig, zWin, err
	}
	dig, ok := next.EnvelopeDigest().Get()
	if !ok {
		return zEnv, zSt, zDig, zWin, ErrApprovalInvalidated
	}
	g.emitApprovalEvents(ctx, req.opStream, traceID, opID, prev, next, evs)
	g.emitChallengeEvent(ctx, req.opStream, traceID, opID, env, next.Phase(), next.Escalated(), next.Reason())
	return env, next, dig, approvalWindow{issuedMono: issuedRaw, ttl: ttl.Std()}, nil
}

func (g *Gate) effectiveApprovalThreshold(binding security.OperationBinding) security.RiskLevel {
	base := g.policy.ApprovalThreshold()
	ov := g.policy.NodeOverrides()
	if !ov.IsValid() || !binding.IsValid() || !base.IsValid() {
		return base
	}
	nodeIDs := binding.NodeIDs()
	if len(nodeIDs) == 0 {
		if th, err := ov.ResolveThreshold(base, binding.NodeID()); err == nil && th.IsValid() {
			return th
		}
		return base
	}
	all := nodeIDs
	if primary := binding.NodeID(); primary != "" {
		all = make([]string, 0, len(nodeIDs)+1)
		all = append(all, primary)
		all = append(all, nodeIDs...)
	}
	if th, err := ov.ResolveBatchThreshold(base, all...); err == nil && th.IsValid() {
		return th
	}
	return base
}
