package inventory

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	PendingProbeFunc         func(ctx context.Context) (inventory.KeyFingerprint, error)
	PendingEnrollmentRequest = invmutate.PendingEnrollmentRequest
	//xops:opaque
	//xops:failclosed
	PendingEnrollmentResult struct {
		phase      fsm.PendingEnrollPhase
		leaseID    security.OperationID
		targetNode inventory.NodeID
		hostKeyFP  algebraic.Option[inventory.KeyFingerprint]
		revision   algebraic.Option[ports.Revision]
		durability algebraic.Option[ports.DurabilityOutcome]
		events     []fsm.PendingEnrollEvent
		reason     string
		valid      bool
	}
	//xops:opaque
	//xops:failclosed
	PendingEnrollmentLease struct {
		mu                      sync.Mutex
		svc                     *Service
		req                     PendingEnrollmentRequest
		baseline                gate.AuthorizedBaseline
		state                   fsm.PendingEnrollState
		emitter                 *credential.OpEmitter
		revision                algebraic.Option[ports.Revision]
		durability              algebraic.Option[ports.DurabilityOutcome]
		events                  []fsm.PendingEnrollEvent
		unknownCode, unknownMsg string
		expired, valid          bool
	}
	pendingStepSnapshot struct {
		from, to fsm.PendingEnrollPhase
		terminal bool
		leaseID  security.OperationID
		pins     []inventory.PendingSecretRef
		effs     []fsm.PendingEnrollEffect
		evs      []fsm.PendingEnrollEvent
	}
)

func (r PendingEnrollmentResult) IsValid() bool {
	return r.valid && r.phase.IsValid() && r.leaseID.IsValid() && r.targetNode.IsValid()
}
func (r PendingEnrollmentResult) IsZero() bool                  { return !r.IsValid() }
func (r PendingEnrollmentResult) Phase() fsm.PendingEnrollPhase { return r.phase }
func (r PendingEnrollmentResult) LeaseID() security.OperationID { return r.leaseID }
func (r PendingEnrollmentResult) TargetNode() inventory.NodeID  { return r.targetNode }
func (r PendingEnrollmentResult) HostKeyFingerprint() algebraic.Option[inventory.KeyFingerprint] {
	return r.hostKeyFP
}
func (r PendingEnrollmentResult) Revision() algebraic.Option[ports.Revision] { return r.revision }
func (r PendingEnrollmentResult) Durability() algebraic.Option[ports.DurabilityOutcome] {
	return r.durability
}
func (r PendingEnrollmentResult) Events() []fsm.PendingEnrollEvent { return slices.Clone(r.events) }
func (r PendingEnrollmentResult) Reason() string                   { return r.reason }

func leaseRead[T any](l *PendingEnrollmentLease, fn func(*PendingEnrollmentLease) T) (z T) {
	if l == nil {
		return z
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return fn(l)
}

func (l *PendingEnrollmentLease) IsValid() bool {
	return leaseRead(l, func(x *PendingEnrollmentLease) bool { return x.valid && !x.expired && x.state.IsValid() })
}
func (l *PendingEnrollmentLease) Phase() fsm.PendingEnrollPhase {
	return leaseRead(l, func(x *PendingEnrollmentLease) fsm.PendingEnrollPhase { return x.state.Phase() })
}
func (l *PendingEnrollmentLease) LeaseID() security.OperationID {
	return leaseRead(l, func(x *PendingEnrollmentLease) security.OperationID { return x.state.Context().LeaseID() })
}
func (l *PendingEnrollmentLease) TargetNode() inventory.NodeID {
	return leaseRead(l, func(x *PendingEnrollmentLease) inventory.NodeID { return x.state.Context().TargetNode() })
}
func (l *PendingEnrollmentLease) PinnedRefs() []secret.Ref {
	return leaseRead(l, func(x *PendingEnrollmentLease) []secret.Ref { return x.state.Context().PinnedRefs() })
}

//xops:syncclosure
//xops:borrowed
func (s *Service) WithPendingEnrollment(
	ctx context.Context,
	req PendingEnrollmentRequest,
	fn func(ctx context.Context, lease *PendingEnrollmentLease) error,
) (res PendingEnrollmentResult, gateErr error) {
	defer closeIfNonNil(req.OperationStream)
	if err := s.validatePendingEnrollRequest(ctx, req, fn); err != nil {
		return res, err
	}
	params, err := invmutate.PendingEnrollGateParams(req)
	if err != nil {
		return res, err
	}
	summary := req.ScopeSummary
	if summary == "" {
		summary = "pending enrollment " + req.Node.ID().String()
	}
	effRisk := credential.EnforceMinRisk(security.RiskModerate, req.Risk)
	gateReq, err := credential.BuildGateRequestWithTarget[security.CapMutate](
		security.CapabilityMutate,
		toolInventory,
		"pending_enrollment",
		credential.SingleNodeGateTarget(req.Node.ID().String()),
		params,
		effRisk,
		summary,
		req.Approver,
		req.OperationStream,
	)
	if err != nil {
		return res, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var (
		emitter    *credential.OpEmitter
		startedAt  time.Time
		outcomeOpt algebraic.Option[execution.ExecutionOutcome]
	)
	returnedNormally := false
	defer func() {
		emitter.EmitFinal(ctx, security.CapabilityMutate, startedAt, outcomeOpt, returnedNormally, "pending enrollment panicked", gateErr)
	}()
	gateErr = gate.WithAuthorized[security.CapMutate](ctx, s.gate, gateReq, func(c context.Context, auth gate.Authorized[security.CapMutate]) (runErr error) {
		startedAt = s.clock.Now().UTC().Round(0)
		emitter = credential.NewOpEmitter(req.OperationStream, s.clock, toolInventory, auth.TraceID(), auth.OperationID(), req.Node.ID().String())
		emitter.EmitStarted(c, security.CapabilityMutate, "pending_enrollment", summary)
		var unkCode, unkDetail string
		defer func() { outcomeOpt = credential.ReportOutcomeUnknown(auth, unkCode, unkDetail) }()
		res, runErr = s.runPendingEnrollmentScope(c, auth.OperationID(), auth.Baseline(), req, emitter, &unkCode, &unkDetail, fn)
		return runErr
	})
	returnedNormally = true
	return res, gateErr
}

func (s *Service) validatePendingEnrollRequest(ctx context.Context, req PendingEnrollmentRequest, fn func(context.Context, *PendingEnrollmentLease) error) error {
	if err := s.requireStoreAndGate(ctx, req.Risk); err != nil {
		return err
	}
	h, hasH := req.Host.Get()
	id, hasI := req.Identity.Get()
	rev, hasR := req.ExpectedRevision.Get()
	switch {
	case s.clock == nil:
		return ErrClockUnavailable
	case fn == nil:
		return ErrNilCallback
	case len(req.PinnedRefs) > 0 && s.vault == nil:
		return ErrVaultUnavailable
	case !req.Node.IsValid() || req.TTL.IsNegative() || (hasH && !h.IsValid()) || (hasI && !id.IsValid()) || (hasR && !rev.IsValid()):
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PendingEnrollmentRequest"))
	default:
		return invresolve.ValidateExtraPending(req.ExtraPending)
	}
}

func (s *Service) runPendingEnrollmentScope(
	ctx context.Context,
	leaseID security.OperationID,
	baseline gate.AuthorizedBaseline,
	req PendingEnrollmentRequest,
	emitter *credential.OpEmitter,
	unkCode, unkDetail *string,
	fn func(context.Context, *PendingEnrollmentLease) error,
) (res PendingEnrollmentResult, finalErr error) {
	ttl := req.TTL
	if ttl.IsZero() {
		ttl = s.defaultEnrollTTL
	}
	enrollCtx, err := fsm.NewPendingEnrollContext(fsm.PendingEnrollContextSpec{
		LeaseID: leaseID, TargetNode: req.Node.ID(), PinnedRefs: req.PinnedRefs,
		StagedAt: s.clock.Now().UTC().Round(0), TTL: ttl,
	})
	if err != nil {
		return res, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	lease := &PendingEnrollmentLease{svc: s, req: req, baseline: baseline, state: fsm.NewPendingEnrollState(), emitter: emitter, valid: true}
	if err = lease.driveNew(ctx, false, func() (fsm.PendingEnrollInput, error) { return fsm.EnrollInputStage(enrollCtx) }); err != nil {
		return res, err
	}
	s.setActiveEnrollNode(leaseID, req.Node.ID(), true)
	returnedNormally := false
	defer func() {
		lease.finishScopeDefer(ctx, returnedNormally, &finalErr)
		res, *unkCode, *unkDetail = lease.snapshotFinal()
		if res.Phase() != fsm.PendingEnrollPhaseUncertain {
			s.setActiveEnrollNode(leaseID, req.Node.ID(), false)
		}
		if returnedNormally && finalErr == nil && res.Phase() != fsm.PendingEnrollPhaseEnrolled {
			finalErr = lease.terminalError(nil)
		}
	}()
	finalErr = fn(ctx, lease)
	returnedNormally = true
	return res, finalErr
}

//xops:syncclosure
func (l *PendingEnrollmentLease) Probe(ctx context.Context, probeFn PendingProbeFunc) (z inventory.KeyFingerprint, err error) {
	if probeFn == nil {
		return z, ErrNilCallback
	}
	if err = l.enterPhase(ctx, fsm.EnrollInputStartProbe, fsm.PendingEnrollPhaseProbing); err != nil {
		return z, err
	}
	fp, probeErr := probeFn(ctx)
	ok := probeErr == nil && fp.IsValid()
	reason := ""
	if !ok {
		if probeErr != nil {
			reason = invresolve.ErrMsg(probeErr)
		} else {
			reason = "probe returned invalid host key fingerprint"
		}
	}
	if err = l.finishPhase(ctx, func() (fsm.PendingEnrollInput, error) {
		return fsm.EnrollInputProbeResult(ok, fp, l.svc.clock.Now(), reason)
	}, fsm.PendingEnrollPhaseVerified, probeErr); err != nil {
		return z, err
	}
	return fp, nil
}

func (l *PendingEnrollmentLease) Commit(ctx context.Context) (z ports.Revision, err error) {
	if err = l.enterPhase(ctx, fsm.EnrollInputCommit, fsm.PendingEnrollPhaseCommitting); err != nil {
		return z, err
	}
	durStatus, newRev, durOut, unkCode, causeErr := l.executeCommitCAS(ctx)
	l.recordCommitMeta(newRev, durOut, unkCode, causeErr)
	if err = l.finishPhase(ctx, func() (fsm.PendingEnrollInput, error) {
		return fsm.EnrollInputCommitResult(durStatus, invresolve.ErrMsg(causeErr))
	}, fsm.PendingEnrollPhaseEnrolled, causeErr); err != nil {
		return z, err
	}
	return newRev, nil
}

func (l *PendingEnrollmentLease) Cancel(ctx context.Context, reason string) error {
	if ctx == nil {
		return ErrNilContext
	}
	if err := l.driveStep(ctx, fsm.EnrollInputCancel(reason), false); err != nil {
		return err
	}
	if l.Phase() == fsm.PendingEnrollPhaseUncertain {
		return l.terminalError(nil)
	}
	return nil
}
