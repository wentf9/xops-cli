package gate

import (
	"context"
	"errors"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func (g *Gate) runInteractiveApproval(
	ctx context.Context,
	traceID security.TraceID,
	opID security.OperationID,
	req rawGateRequest,
	st fsm.ApprovalState,
	env security.ApprovalEnvelope,
	dig security.Digest,
	approver ports.ApprovalPort,
) (approvalOutcome, *policyRejection) {
	now := g.clock.Now().UTC().Round(0)
	exp, okE := env.ExpiresAt()
	if !okE || !env.IsActiveAt(now) {
		g.recordSingleUseEnvelope(dig, env, true)
		return approvalOutcome{}, needApprovalRejectionWithReason(
			ErrApprovalExpired, opID, st.ActiveBinding(), st.EffectiveRisk(),
			"approval_expired", "approval expired",
		)
	}
	promptReq, err := ports.NewApprovalPromptRequest(ports.ApprovalPromptRequestSpec{
		Envelope:          env,
		EnvelopeDigest:    dig,
		Escalated:         st.Escalated(),
		EscalationReasons: st.EscalationReasons(),
		PolicyProfile:     g.profile.String(),
		ApprovalThreshold: g.effectiveApprovalThreshold(st.ActiveBinding()),
		Reason:            st.Reason(),
	})
	if err != nil {
		g.recordSingleUseEnvelope(dig, env, true)
		return approvalOutcome{}, denyRejection(
			domi18n.WrapSentinel(ErrApprovalInvalidated, err), opID, st.ActiveBinding(), st.EffectiveRisk(), "approval_prompt_invalid",
		)
	}
	resp, pErr, expiredByTimer, promptCause := g.promptApprovalWithTTL(ctx, approver, promptReq, exp.Sub(now))
	nowAfter := g.clock.Now().UTC().Round(0)
	haltedErr := g.haltedErr()
	approvedValid := haltedErr == nil && pErr == nil && resp.IsValid() && resp.Approved() && env.IsActiveAt(nowAfter) && dig.Equal(resp.EnvelopeDigest())
	replayed := g.recordSingleUseEnvelope(dig, env, !approvedValid)
	if haltedErr != nil {
		return approvalOutcome{}, denyRejection(haltedErr, opID, st.ActiveBinding(), st.EffectiveRisk(), "gate_halted")
	}
	if replayed {
		return approvalOutcome{}, denyRejection(ErrApprovalReplayed, opID, st.ActiveBinding(), st.EffectiveRisk(), "approval_replayed")
	}
	return g.resolveApprovalPromptOutcome(ctx, traceID, opID, req, st, env, dig, resp, pErr, expiredByTimer, promptCause, nowAfter)
}

func (g *Gate) promptApprovalWithTTL(
	ctx context.Context,
	approver ports.ApprovalPort,
	promptReq ports.ApprovalPromptRequest,
	remaining time.Duration,
) (ports.ApprovalDecisionResponse, error, bool, error) {
	promptCtx, promptCancel := context.WithCancelCause(ctx)
	defer promptCancel(nil)

	var (
		resp ports.ApprovalDecisionResponse
		pErr error
	)
	scopeErr := conc.RunScoped(ctx, func(_ context.Context, n *conc.Nursery) error {
		timer := g.clock.NewTimer(remaining)
		if err := n.Go(func(tCtx context.Context) error {
			defer timer.Stop()
			select {
			case <-timer.C():
				promptCancel(ErrApprovalExpired)
			case <-tCtx.Done():
			}
			return nil
		}); err != nil {
			timer.Stop()
			return err
		}
		resp, pErr = approver.PromptApproval(promptCtx, promptReq)
		return nil
	})
	if scopeErr != nil && pErr == nil {
		pErr = scopeErr
	}
	promptCause := context.Cause(promptCtx)
	expiredByTimer := errors.Is(promptCause, ErrApprovalExpired)
	if !errors.Is(promptCause, ErrGateHalted) {
		if parentCause := context.Cause(ctx); errors.Is(parentCause, ErrGateHalted) {
			promptCause = parentCause
		}
	}
	return resp, pErr, expiredByTimer, promptCause
}

func (g *Gate) resolveApprovalPromptOutcome(
	ctx context.Context,
	traceID security.TraceID,
	opID security.OperationID,
	req rawGateRequest,
	st fsm.ApprovalState,
	env security.ApprovalEnvelope,
	dig security.Digest,
	resp ports.ApprovalDecisionResponse,
	pErr error,
	expiredByTimer bool,
	promptCause error,
	nowAfter time.Time,
) (approvalOutcome, *policyRejection) {
	if errors.Is(promptCause, ErrGateHalted) {
		return approvalOutcome{}, denyRejection(firstHaltedErr(pErr, promptCause), opID, st.ActiveBinding(), st.EffectiveRisk(), "gate_halted")
	}
	if pErr == nil && resp.Approved() && env.IsActiveAt(nowAfter) {
		return g.finalizeApprovedResponse(ctx, traceID, opID, req, st, env, dig, resp)
	}
	if pErr != nil {
		return approvalOutcome{}, classifyApprovalPromptError(opID, st, env, pErr, expiredByTimer, promptCause, nowAfter)
	}
	return g.classifyNonApprovedResponse(ctx, traceID, opID, req, st, env, resp, expiredByTimer, nowAfter)
}

func (g *Gate) finalizeApprovedResponse(
	ctx context.Context,
	traceID security.TraceID,
	opID security.OperationID,
	req rawGateRequest,
	st fsm.ApprovalState,
	env security.ApprovalEnvelope,
	dig security.Digest,
	resp ports.ApprovalDecisionResponse,
) (approvalOutcome, *policyRejection) {
	verifyBinding := st.ActiveBinding()
	if req.canonicalize != nil && dig.Equal(resp.EnvelopeDigest()) {
		var rej *policyRejection
		st, verifyBinding, rej = g.runRound2Reprobe(ctx, traceID, opID, req, st, verifyBinding)
		if rej != nil {
			return approvalOutcome{}, rej
		}
	}
	return g.verifyTokenWithFSM(ctx, traceID, opID, req, st, env, verifyBinding, resp, formatApprovalReason(resp))
}

func classifyApprovalPromptError(
	opID security.OperationID,
	st fsm.ApprovalState,
	env security.ApprovalEnvelope,
	pErr error,
	expiredByTimer bool,
	promptCause error,
	nowAfter time.Time,
) *policyRejection {
	binding, risk := st.ActiveBinding(), st.EffectiveRisk()
	switch {
	case errors.Is(pErr, ErrGateHalted) || errors.Is(promptCause, ErrGateHalted):
		return denyRejection(firstHaltedErr(pErr, promptCause), opID, binding, risk, "gate_halted")
	case expiredByTimer || !env.IsActiveAt(nowAfter) || errors.Is(pErr, context.DeadlineExceeded):
		return needApprovalRejectionWithReason(ErrApprovalExpired, opID, binding, risk, "approval_expired", "approval expired")
	case errors.Is(pErr, ErrPendingLimitExceeded):
		return needApprovalRejectionWithReason(pErr, opID, binding, risk, "approval_queue_full", pErr.Error())
	case errors.Is(pErr, ports.ErrApprovalChannelUnavailable):
		err := newApprovalRequiredError(risk, binding.Capability(), st.Reason(), ports.ErrApprovalChannelUnavailable)
		return needApprovalRejectionWithReason(err, opID, binding, risk, "approval_channel_unavailable", "approval channel unavailable")
	case errors.Is(pErr, context.Canceled):
		err := domi18n.WrapSentinel(ErrApprovalRejected, ErrApprovalCanceled)
		return needApprovalRejectionWithReason(err, opID, binding, risk, "approval_canceled", "approval canceled by operator")
	case errors.Is(pErr, ErrApprovalMismatch):
		return needApprovalRejectionWithReason(pErr, opID, binding, risk, "approval_mismatch", pErr.Error())
	default:
		err := domi18n.WrapSentinel(ErrApprovalRejected, pErr)
		return needApprovalRejectionWithReason(err, opID, binding, risk, "approval_interaction_failed", pErr.Error())
	}
}

func firstHaltedErr(pErr, promptCause error) error {
	if errors.Is(pErr, ErrGateHalted) {
		return pErr
	}
	return promptCause
}

func (g *Gate) classifyNonApprovedResponse(
	ctx context.Context,
	traceID security.TraceID,
	opID security.OperationID,
	req rawGateRequest,
	st fsm.ApprovalState,
	env security.ApprovalEnvelope,
	resp ports.ApprovalDecisionResponse,
	expiredByTimer bool,
	nowAfter time.Time,
) (approvalOutcome, *policyRejection) {
	binding, risk := st.ActiveBinding(), st.EffectiveRisk()
	if !resp.IsValid() {
		return approvalOutcome{}, needApprovalRejectionWithReason(ErrApprovalMismatch, opID, binding, risk, "approval_mismatch", "invalid approval response")
	}
	if expiredByTimer || !env.IsActiveAt(nowAfter) {
		return approvalOutcome{}, needApprovalRejectionWithReason(ErrApprovalExpired, opID, binding, risk, "approval_expired", "approval expired")
	}
	return g.verifyTokenWithFSM(ctx, traceID, opID, req, st, env, binding, resp, "")
}

func formatApprovalReason(resp ports.ApprovalDecisionResponse) string {
	base := "approved_" + resp.Channel().String()
	comment := resp.Comment()
	if comment == "" {
		return base
	}
	return sanitizeReason(base+"; comment="+comment, base)
}
