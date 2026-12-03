package inventory

import (
	"context"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

func (l *PendingEnrollmentLease) enterPhase(ctx context.Context, makeIn func(time.Time) (fsm.PendingEnrollInput, error), want fsm.PendingEnrollPhase) error {
	if ctx == nil || !l.IsValid() {
		return invresolve.PickIf(ctx == nil, ErrNilContext, ErrLeaseExpired)
	}
	return l.finishPhase(ctx, func() (fsm.PendingEnrollInput, error) { return makeIn(l.svc.clock.Now()) }, want, nil)
}

func (l *PendingEnrollmentLease) finishPhase(ctx context.Context, makeIn func() (fsm.PendingEnrollInput, error), want fsm.PendingEnrollPhase, causeErr error) error {
	if err := l.driveNew(ctx, false, makeIn); err != nil {
		return err
	}
	if l.Phase() != want {
		return l.terminalError(causeErr)
	}
	return nil
}

func (l *PendingEnrollmentLease) driveNew(ctx context.Context, allowExpired bool, makeIn func() (fsm.PendingEnrollInput, error)) error {
	in, err := makeIn()
	if err != nil {
		return err
	}
	return l.driveStep(ctx, in, allowExpired)
}

func (l *PendingEnrollmentLease) finishScopeDefer(ctx context.Context, returnedNormally bool, finalErr *error) {
	l.mu.Lock()
	l.expired = true
	phase, isTerm := l.state.Phase(), l.state.IsTerminal()
	l.mu.Unlock()
	if isTerm {
		return
	}
	reason := invresolve.PickIf(*finalErr != nil, invresolve.ErrMsg(*finalErr), invresolve.PickIf(returnedNormally, "scope exited without commit", "scope panicked"))
	if cleanErr := l.convergeUnfinished(ctx, phase, reason); *finalErr == nil && cleanErr != nil {
		*finalErr = cleanErr
	}
}

func (l *PendingEnrollmentLease) convergeUnfinished(ctx context.Context, phase fsm.PendingEnrollPhase, reason string) error {
	switch phase {
	case fsm.PendingEnrollPhaseCommitting:
		// CommitCAS 期间 panic 绝不可投递 Cancel（FSM 拒绝），须按结果未知转入 Uncertain 并保留钉住。
		l.recordCommitMeta(invresolve.ZeroVal[ports.Revision](), invresolve.ZeroVal[ports.DurabilityOutcome](), "enroll_commit_panic", domi18n.DynamicDetailError(reason))
		return l.driveNew(ctx, true, func() (fsm.PendingEnrollInput, error) {
			return fsm.EnrollInputCommitResult(fsm.DurabilityOutcomeUnknown, reason)
		})
	case fsm.PendingEnrollPhaseCleaningUp:
		l.recordCommitMeta(invresolve.ZeroVal[ports.Revision](), invresolve.ZeroVal[ports.DurabilityOutcome](), "enroll_cleanup_interrupted", domi18n.DynamicDetailError(reason))
		return l.driveNew(ctx, true, func() (fsm.PendingEnrollInput, error) {
			return fsm.EnrollInputCleanupResult(fsm.SideEffectOutcomeUnknown, reason)
		})
	default:
		now := l.svc.clock.Now()
		if leaseRead(l, func(x *PendingEnrollmentLease) bool { return x.state.Context().IsExpiredAt(now) }) && l.driveNew(ctx, true, func() (fsm.PendingEnrollInput, error) { return fsm.EnrollInputExpire(now) }) == nil {
			return nil
		}
		return l.driveStep(ctx, fsm.EnrollInputCancel(reason), true)
	}
}

func (l *PendingEnrollmentLease) stepLocked(in fsm.PendingEnrollInput, allowExpired bool) (pendingStepSnapshot, error) {
	if l == nil {
		return pendingStepSnapshot{}, ErrLeaseExpired
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.valid || (!allowExpired && l.expired) {
		return pendingStepSnapshot{}, ErrLeaseExpired
	}
	from := l.state.Phase()
	next, effs, evs, err := fsm.TransitionPendingEnroll(l.state, in)
	if err != nil {
		return pendingStepSnapshot{}, err
	}
	l.state, l.events = next, append(l.events, evs...)
	return pendingStepSnapshot{
		from: from, to: next.Phase(), terminal: next.IsTerminal(),
		leaseID: next.Context().LeaseID(), pins: next.Context().PendingSecretRefs(), effs: effs, evs: evs,
	}, nil
}

// driveStep 在锁外依次执行事件发射、钉住表维护与有界非取消暂存凭据清理，彻底杜绝持锁重入或 I/O 死锁。
func (l *PendingEnrollmentLease) driveStep(ctx context.Context, in fsm.PendingEnrollInput, allowExpired bool) error {
	curIn, curAllow := in, allowExpired
	for range 4 {
		snap, err := l.stepLocked(curIn, curAllow)
		if err != nil {
			return err
		}
		for _, fev := range snap.evs {
			l.emitter.Emit(ctx, func(m events.EventMeta) (events.Event, error) {
				return events.NewPendingEnrollTransitionEvent(m, snap.from, snap.to, fev, snap.terminal)
			})
		}
		nextIn, hasNext, effErr := l.runStepEffects(ctx, snap)
		if effErr != nil || !hasNext {
			return effErr
		}
		curIn, curAllow = nextIn, true
	}
	return ErrEnrollmentUncertain
}

func (l *PendingEnrollmentLease) runStepEffects(ctx context.Context, snap pendingStepSnapshot) (z fsm.PendingEnrollInput, hasNext bool, err error) {
	for _, eff := range snap.effs {
		switch eff.Kind() {
		case fsm.EnrollEffectPinSecrets:
			l.svc.updatePendingPins(snap.leaseID, snap.pins)
		case fsm.EnrollEffectReleasePins:
			l.svc.updatePendingPins(snap.leaseID, nil)
		case fsm.EnrollEffectCleanupPendingSecrets:
			outcome, cleanErr := l.cleanupPendingSecrets(ctx, snap.leaseID, eff.Refs())
			cIn, cErr := fsm.EnrollInputCleanupResult(outcome, invresolve.ErrMsg(cleanErr))
			return cIn, cErr == nil, cErr
		}
	}
	return z, false, nil
}

func (l *PendingEnrollmentLease) executeCommitCAS(ctx context.Context) (st fsm.DurabilityStatus, newRev ports.Revision, out ports.DurabilityOutcome, unkCode string, err error) {
	snap, err := l.svc.loadSnapshotAt(ctx, l.req.ExpectedRevision)
	var nextGraph inventory.Graph
	if err == nil {
		nextGraph, err = l.buildEnrollmentGraph(ctx, snap.Graph())
	}
	if err == nil {
		err = credential.CheckGraphMutationBaseline(snap.Graph(), nextGraph, nil, l.baseline)
	}
	if err != nil {
		return fsm.DurabilityNotApplied, newRev, out, "", err
	}
	return l.svc.commitGraphCAS(ctx, snap.Revision(), nextGraph, "enroll_commit_missing_revision")
}

func (l *PendingEnrollmentLease) buildEnrollmentGraph(ctx context.Context, g inventory.Graph) (inventory.Graph, error) {
	hosts, err := invresolve.MergeStagedAsset(g.Hosts(), l.req.Host, "host", func(a, b inventory.Host) bool { return a.ID().Equal(b.ID()) }, inventory.Host.Equal, func(h inventory.Host) string { return h.ID().String() })
	var idents []inventory.Identity
	if err == nil {
		idents, err = invresolve.MergeStagedAsset(g.Identities(), l.req.Identity, "identity", func(a, b inventory.Identity) bool { return a.ID().Equal(b.ID()) }, inventory.Identity.Equal, func(i inventory.Identity) string { return i.ID().String() })
	}
	var nodes []inventory.Node
	if err == nil {
		nodes, _, err = invresolve.UpsertAsset(g.Nodes(), l.req.Node, false, "node", l.req.Node.ID().String(), func(n inventory.Node) bool { return n.ID().Equal(l.req.Node.ID()) })
	}
	if err != nil {
		return invresolve.ZeroVal[inventory.Graph](), err
	}
	return l.svc.buildValidatedGraph(ctx, g, hosts, idents, g.Profiles(), g.DefaultIdentity(), nodes)
}

func (l *PendingEnrollmentLease) cleanupPendingSecrets(ctx context.Context, leaseID security.OperationID, refs []secret.Ref) (fsm.SideEffectOutcome, error) {
	if len(refs) == 0 {
		return fsm.SideEffectSucceeded, nil
	}
	_, loadFailed, err := l.svc.gcSecretsDetached(ctx, leaseID, refs, l.req.ExtraPending)
	if err == nil {
		return fsm.SideEffectSucceeded, nil
	}
	l.recordCommitMeta(invresolve.ZeroVal[ports.Revision](), invresolve.ZeroVal[ports.DurabilityOutcome](), invresolve.PickIf(loadFailed, "enroll_cleanup_load_failed", "enroll_cleanup_delete_failed"), err)
	return invresolve.PickIf(loadFailed, fsm.SideEffectFailedNotApplied, fsm.SideEffectOutcomeUnknown), err
}

func (l *PendingEnrollmentLease) recordCommitMeta(newRev ports.Revision, durOut ports.DurabilityOutcome, unkCode string, causeErr error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if newRev.IsValid() {
		l.revision = algebraic.Some(newRev)
	}
	if durOut.IsValid() {
		l.durability = algebraic.Some(durOut)
	}
	if unkCode != "" && l.unknownCode == "" && causeErr != nil {
		l.unknownCode, l.unknownMsg = unkCode, causeErr.Error()
	}
}

func (l *PendingEnrollmentLease) terminalError(cause error) error {
	l.mu.Lock()
	phase, reason := l.state.Phase(), l.state.Reason()
	l.mu.Unlock()
	return invresolve.WrapCommitError(invresolve.PickIf(phase == fsm.PendingEnrollPhaseUncertain, ErrEnrollmentUncertain, ErrEnrollmentAborted), reason, cause)
}

func (l *PendingEnrollmentLease) snapshotFinal() (PendingEnrollmentResult, string, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	res := PendingEnrollmentResult{
		phase: l.state.Phase(), leaseID: l.state.Context().LeaseID(), targetNode: l.state.Context().TargetNode(),
		hostKeyFP: l.state.HostKeyFingerprint(), revision: l.revision, durability: l.durability,
		events: slices.Clone(l.events), reason: l.state.Reason(), valid: true,
	}
	unkCode, unkMsg := l.unknownCode, l.unknownMsg
	if res.phase == fsm.PendingEnrollPhaseUncertain && unkCode == "" {
		unkCode, unkMsg = "enroll_uncertain", invresolve.PickIf(res.reason != "", res.reason, "pending enrollment ended uncertain")
	}
	return res, unkCode, unkMsg
}

func (s *Service) updatePendingPins(leaseID security.OperationID, pins []inventory.PendingSecretRef) {
	s.pending.mu.Lock()
	defer s.pending.mu.Unlock()
	if len(pins) == 0 {
		delete(s.pending.activePins, leaseID)
		return
	}
	s.pending.activePins[leaseID] = slices.Clone(pins)
}
