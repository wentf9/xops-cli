package gate

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate/internal/policyeval"
)

func initApprovalFSM(
	opID security.OperationID,
	binding security.OperationBinding,
	lexSnap security.ScopeSnapshot,
	policyDigest security.Digest,
) (fsm.ApprovalState, error) {
	appCtx, err := fsm.NewApprovalContext(fsm.ApprovalContextSpec{
		OperationID:     opID,
		LexicalBinding:  binding,
		LexicalSnapshot: lexSnap,
		PolicyDigest:    algebraic.Some(policyDigest),
	})
	if err != nil {
		return policyeval.Zero[fsm.ApprovalState](), err
	}
	return fsm.NewApprovalState(appCtx)
}

func (g *Gate) newEventMeta(traceID security.TraceID, opID security.OperationID) (events.EventMeta, error) {
	return events.NewEventMeta(events.EventMetaSpec{
		TraceID:     traceID,
		OperationID: algebraic.Some(opID),
		OccurredAt:  g.clock.Now().UTC().Round(0),
	})
}

func (g *Gate) emitApprovalEvents(
	ctx context.Context,
	stream *events.OperationStream,
	traceID security.TraceID,
	opID security.OperationID,
	from fsm.ApprovalPhase,
	toState fsm.ApprovalState,
	evs []fsm.ApprovalEvent,
) {
	if stream == nil || stream.IsClosed() || len(evs) == 0 {
		return
	}
	meta, err := g.newEventMeta(traceID, opID)
	if err != nil {
		return
	}
	for _, ev := range evs {
		if trEv, mErr := events.NewApprovalTransitionEvent(meta, from, toState.Phase(), ev, toState.IsTerminal()); mErr == nil {
			_ = stream.Emit(ctx, trEv)
		}
	}
}

func (g *Gate) emitChallengeEvent(
	ctx context.Context,
	stream *events.OperationStream,
	traceID security.TraceID,
	opID security.OperationID,
	env security.ApprovalEnvelope,
	phase fsm.ApprovalPhase,
	escalated bool,
	reason string,
) {
	if stream == nil || stream.IsClosed() {
		return
	}
	meta, err := g.newEventMeta(traceID, opID)
	if err != nil {
		return
	}
	if chEv, mErr := events.NewApprovalChallengeEvent(events.ApprovalChallengeSpec{
		Meta: meta, Envelope: env, Phase: phase, Escalated: escalated, Reason: reason,
	}); mErr == nil {
		_ = stream.Emit(ctx, chEv)
	}
}

func denyRejection(err error, opID security.OperationID, b security.OperationBinding, risk security.RiskLevel, code string) *policyRejection {
	return &policyRejection{
		err: err, decision: security.DecisionKindDeny, risk: risk, binding: b,
		opID: opID, errorCode: code, reason: policyeval.SanitizeReason(err.Error(), "authorization denied"),
	}
}

func needApprovalRejection(err error, opID security.OperationID, b security.OperationBinding, risk security.RiskLevel, code string) *policyRejection {
	return &policyRejection{
		err: err, decision: security.DecisionKindNeedApproval, risk: risk, binding: b,
		opID: opID, errorCode: code, reason: policyeval.SanitizeReason(err.Error(), "approval required"),
	}
}
