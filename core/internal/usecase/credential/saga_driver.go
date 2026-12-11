package credential

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type sagaRunState struct {
	cur        fsm.VaultSagaState
	events     []fsm.VaultSagaEvent
	revision   algebraic.Option[ports.Revision]
	durability algebraic.Option[ports.DurabilityOutcome]
	causeErr   error
}

func (s *Service) executeSagaAuthorized(
	ctx context.Context,
	req VaultSagaRequest,
	promptOpt algebraic.Option[ports.SecretPromptRequest],
	//xops:borrowed
	newSecret *secret.SecretBox,
) (result SagaResult, gateErr error) {
	action := credutil.SanitizeASCIICode(req.Action, "vault_saga")
	effStore := s.resolveSagaTargetStore(req.TargetStore)
	summary := req.ScopeSummary
	if summary == "" {
		targetLabel := effStore
		if req.NewRef.IsValid() {
			targetLabel = req.NewRef.String()
		}
		summary = action + " " + targetLabel
	}
	params := credutil.BuildSagaGateParams(req.NewRef, effStore, req.OldRef)
	effRisk := credutil.EnforceMinRisk(security.RiskModerate, req.Risk)
	gateReq, err := buildMutateGateRequest(action, req.NodeID, params, effRisk, summary, req.Approver, req.OperationStream)
	if err != nil {
		return SagaResult{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}

	var outcomeOpt algebraic.Option[execution.ExecutionOutcome]
	var emitter *OpEmitter
	var startedAt time.Time
	returnedNormally := false
	defer func() {
		emitter.EmitFinal(ctx, security.CapabilityMutate, startedAt, outcomeOpt, returnedNormally, "vault saga panicked", gateErr)
	}()

	gateErr = gate.WithAuthorized[security.CapMutate](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) error {
		startedAt = s.clock.Now().UTC().Round(0)
		emitter = NewOpEmitter(req.OperationStream, s.clock, toolCredential, auth.TraceID(), auth.OperationID(), req.NodeID)
		emitter.EmitStarted(authCtx, security.CapabilityMutate, action, summary)

		res, runErr := s.runAuthorizedSagaBody(authCtx, auth, req, promptOpt, newSecret, emitter)
		result = res
		if isUncertainSagaOutcome(res, runErr) {
			detail := "vault saga uncertain"
			if runErr != nil {
				detail = fmt.Sprint(runErr)
			}
			if unk := ReportOutcomeUnknown(auth, classifyOpErrorCode(toolCredential, runErr), detail); unk.IsSome() {
				outcomeOpt = unk
			}
		}
		return runErr
	})
	returnedNormally = true
	return result, gateErr
}

func isUncertainSagaOutcome(res SagaResult, runErr error) bool {
	return res.IsUncertainDurability() || res.IsFailedUncertain() ||
		errors.Is(runErr, ErrUncertainDurability) || errors.Is(runErr, ErrSagaUncertain)
}

func (s *Service) runAuthorizedSagaBody(
	authCtx context.Context,
	auth gate.Authorized[security.CapMutate],
	req VaultSagaRequest,
	promptOpt algebraic.Option[ports.SecretPromptRequest],
	//xops:borrowed
	newSecret *secret.SecretBox,
	emitter *OpEmitter,
) (SagaResult, error) {
	newRef, err := s.resolveSagaNewRef(req)
	if err != nil {
		return SagaResult{}, err
	}
	var (
		res          SagaResult
		extraOldRefs []secret.Ref
	)
	if prompt, isInteractive := promptOpt.Get(); isInteractive {
		timeoutOpt, pErr := s.checkInteractiveSagaStorePolicy(authCtx, newRef.Store())
		if pErr != nil {
			return SagaResult{}, pErr
		}
		if uErr := s.ensureSagaPrePromptStoresUnlocked(authCtx, req, newRef); uErr != nil {
			return SagaResult{}, uErr
		}
		err = s.promptSecretBounded(authCtx, timeoutOpt, prompt, func(box *secret.SecretBox) error {
			var dErr error
			res, extraOldRefs, dErr = s.resolveOldRefsAndDriveSaga(authCtx, auth, req, newRef, box, emitter, true)
			return dErr
		})
	} else {
		res, extraOldRefs, err = s.resolveOldRefsAndDriveSaga(authCtx, auth, req, newRef, newSecret, emitter, false)
	}
	if err != nil || len(extraOldRefs) == 0 || res.StateKind() != fsm.VaultSagaKindCompleted {
		return res, err
	}
	if gcErr := s.gcExtraOldRefsAfterCommit(authCtx, extraOldRefs, req.ExtraPending); gcErr != nil {
		return res, domi18n.WrapSentinel(ErrSagaUncertain, domi18n.Wrap(gcErr, domi18n.KeyUCCredOldSecretGCFailed))
	}
	return res, nil
}

func (s *Service) ensureSagaPrePromptStoresUnlocked(ctx context.Context, req VaultSagaRequest, newRef secret.Ref) error {
	if err := s.EnsureStoreUnlockedIfInteractiveControlled(ctx, newRef.Store(), req.Approver); err != nil {
		return err
	}
	if old, ok := req.OldRef.Get(); ok && old.IsValid() && old.Store() != newRef.Store() {
		return s.EnsureStoreUnlockedIfInteractiveControlled(ctx, old.Store(), req.Approver)
	}
	return nil
}

func (s *Service) ensureSagaPostResolveOldStoresUnlocked(
	ctx context.Context,
	approver ports.ApprovalPort,
	newStore string,
	oldRef algebraic.Option[secret.Ref],
	extraOldRefs []secret.Ref,
) error {
	seen := map[string]struct{}{newStore: {}}
	unlock := func(ref secret.Ref) error {
		if !ref.IsValid() {
			return nil
		}
		store := ref.Store()
		if _, dup := seen[store]; dup {
			return nil
		}
		seen[store] = struct{}{}
		return s.EnsureStoreUnlockedIfInteractiveControlled(ctx, store, approver)
	}
	if old, ok := oldRef.Get(); ok {
		if err := unlock(old); err != nil {
			return err
		}
	}
	for _, extra := range extraOldRefs {
		if err := unlock(extra); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) resolveOldRefsAndDriveSaga(
	authCtx context.Context,
	auth gate.Authorized[security.CapMutate],
	req VaultSagaRequest,
	newRef secret.Ref,
	//xops:borrowed
	newSecret *secret.SecretBox,
	emitter *OpEmitter,
	isInteractive bool,
) (SagaResult, []secret.Ref, error) {
	oldRef, extraOldRefs, effectiveReq, err := s.resolveSagaOldRefs(authCtx, req, newRef)
	if err != nil {
		return SagaResult{}, nil, err
	}
	if isInteractive {
		if uErr := s.ensureSagaPostResolveOldStoresUnlocked(authCtx, effectiveReq.Approver, newRef.Store(), oldRef, extraOldRefs); uErr != nil {
			return SagaResult{}, nil, uErr
		}
	}
	res, err := s.driveVaultSaga(authCtx, auth, effectiveReq, newRef, oldRef, newSecret, emitter)
	return res, extraOldRefs, err
}

func (s *Service) resolveSagaOldRefs(ctx context.Context, req VaultSagaRequest, newRef secret.Ref) (algebraic.Option[secret.Ref], []secret.Ref, VaultSagaRequest, error) {
	if s.store == nil {
		return req.OldRef, nil, req, nil
	}
	snap, err := s.store.Load(ctx)
	if err != nil {
		return algebraic.None[secret.Ref](), nil, req, err
	}
	pending, err := s.collectPendingRefs(req.ExtraPending)
	if err != nil {
		return algebraic.None[secret.Ref](), nil, req, err
	}
	primary, uniqExtra, nextExp, liveRefs, err := credutil.PrepareSagaPreWrite(
		ctx, snap, newRef, req.ExpectedRevision, req.OldRef, req.ResolveOldRefs, pending,
	)
	if len(liveRefs) > 0 {
		return algebraic.None[secret.Ref](), nil, req, domi18n.WrapSentinel(ErrInvalidRequest, newSecretReferencedError(newRef, liveRefs))
	}
	if err != nil {
		return algebraic.None[secret.Ref](), nil, req, err
	}
	req.ExpectedRevision = nextExp
	return primary, uniqExtra, req, nil
}

func (s *Service) gcExtraOldRefsAfterCommit(ctx context.Context, extraOldRefs []secret.Ref, extraPending []inventory.PendingSecretRef) error {
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupEffectTimeout)
	defer cancel()
	_, _, err := s.gcCandidatesAuthorized(cleanCtx, extraOldRefs, extraPending, false, nil)
	return err
}

func (s *Service) driveVaultSaga(
	ctx context.Context,
	auth gate.Authorized[security.CapMutate],
	req VaultSagaRequest,
	newRef secret.Ref,
	oldRef algebraic.Option[secret.Ref],
	//xops:borrowed
	newSecret *secret.SecretBox,
	emitter *OpEmitter,
) (SagaResult, error) {
	sagaID := auth.OperationID()
	if !sagaID.IsValid() {
		var err error
		if sagaID, err = trace.NewOpIDFrom(s.entropy); err != nil {
			return SagaResult{}, err
		}
	}
	sagaCtx, err := fsm.NewVaultSagaContext(fsm.VaultSagaContextSpec{
		SagaID:             sagaID,
		NewRef:             newRef,
		OldRef:             oldRef,
		ExpectedCASVersion: req.ExpectedCASVersion,
	})
	if err != nil {
		return SagaResult{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	initSt, err := fsm.NewVaultSagaState(sagaCtx)
	if err != nil {
		return SagaResult{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}

	baseline := auth.Baseline()
	rs := &sagaRunState{cur: initSt}
	nextIn := fsm.VaultInputStart()
	for range maxVaultSagaSteps {
		effs, stepErr := rs.applyTransition(ctx, nextIn, emitter)
		if stepErr != nil {
			return SagaResult{}, stepErr
		}
		if rs.cur.IsTerminal() {
			return rs.finalize(newRef, oldRef)
		}
		if len(effs) != 1 {
			return SagaResult{}, domi18n.WrapSentinel(
				ErrSagaUncertain,
				domi18n.E(domi18n.KeyUCCredSagaEffectCount, domi18n.Str("state", rs.cur.Kind().String()), domi18n.Int("expected", 1), domi18n.Int("actual", len(effs))),
			)
		}
		nextIn, err = s.execSagaEffect(ctx, effs[0], req, newSecret, baseline, rs)
		if err != nil {
			return SagaResult{}, err
		}
	}
	return SagaResult{}, domi18n.EF(ErrSagaUncertain, domi18n.KeyUCCredSagaStepLimit, domi18n.Int("max", maxVaultSagaSteps))
}

func (rs *sagaRunState) applyTransition(ctx context.Context, in fsm.VaultSagaInput, emitter *OpEmitter) ([]fsm.VaultSagaEffect, error) {
	fromKind := rs.cur.Kind()
	next, effs, evs, err := fsm.TransitionVaultSaga(rs.cur, in)
	if err != nil {
		return nil, err
	}
	rs.cur = next
	rs.events = append(rs.events, evs...)
	emitter.EmitVaultSagaEvents(ctx, fromKind, next.Kind(), evs, next.IsTerminal())
	return effs, nil
}

func (rs *sagaRunState) finalize(newRef secret.Ref, oldRef algebraic.Option[secret.Ref]) (SagaResult, error) {
	res := SagaResult{
		state:      rs.cur,
		newRef:     newRef,
		oldRef:     oldRef,
		revision:   rs.revision,
		durability: rs.durability,
		events:     slices.Clone(rs.events),
		valid:      true,
	}
	switch st := rs.cur.(type) {
	case *fsm.VaultSagaCompleted:
		return res, nil
	case *fsm.VaultSagaRolledBack:
		return res, credutil.WrapSagaTerminalError(ErrSagaRolledBack, st.Reason(), rs.causeErr)
	case *fsm.VaultSagaUncertainDurability:
		return res, credutil.WrapSagaTerminalError(ErrUncertainDurability, st.Reason(), rs.causeErr)
	case *fsm.VaultSagaFailedUncertain:
		return res, credutil.WrapSagaTerminalError(ErrSagaUncertain, st.Reason(), rs.causeErr)
	case *fsm.VaultSagaInit, *fsm.VaultSagaWritingNew, *fsm.VaultSagaVerifyingReadback,
		*fsm.VaultSagaCommittingConfig, *fsm.VaultSagaCheckingOldRefs,
		*fsm.VaultSagaDeletingOld, *fsm.VaultSagaCompensating:
		return SagaResult{}, domi18n.WrapSentinel(ErrSagaUncertain, domi18n.E(domi18n.KeyCommonStateForbidden, domi18n.Str("action", "finalize"), domi18n.Str("state", st.Kind().String())))
	default:
		return SagaResult{}, domi18n.WrapSentinel(
			ErrSagaUncertain,
			domi18n.E(domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "VaultSagaState"), domi18n.BoundStr("value", fmt.Sprintf("%T", rs.cur))),
		)
	}
}

func (s *Service) execSagaEffect(
	ctx context.Context,
	eff fsm.VaultSagaEffect,
	req VaultSagaRequest,
	//xops:borrowed
	newSecret *secret.SecretBox,
	baseline gate.AuthorizedBaseline,
	rs *sagaRunState,
) (fsm.VaultSagaInput, error) {
	switch eff.Kind() {
	case fsm.VaultEffectWriteNew:
		return s.runEffectWriteNew(ctx, eff.Ref(), newSecret, rs)
	case fsm.VaultEffectVerifyReadback:
		return s.runEffectVerifyReadback(ctx, eff.Ref(), newSecret, req.VerifyNewRef, rs)
	case fsm.VaultEffectCommitConfigCAS:
		return s.runEffectCommitConfigCAS(ctx, eff.Ref(), req, baseline, rs)
	case fsm.VaultEffectCheckOldRefs:
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupEffectTimeout)
		defer cancel()
		return s.runEffectCheckOldRefs(cleanCtx, eff.Ref(), req.ExtraPending, rs)
	case fsm.VaultEffectDeleteOld:
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupEffectTimeout)
		defer cancel()
		return s.runEffectDeleteVaultSecret(cleanCtx, eff.Ref(), fsm.VaultInputDeleteOldResult, rs)
	case fsm.VaultEffectCompensateDeleteNew:
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupEffectTimeout)
		defer cancel()
		return s.runEffectDeleteVaultSecret(cleanCtx, eff.Ref(), fsm.VaultInputCompensateResult, rs)
	default:
		return algebraic.Zero[fsm.VaultSagaInput](), domi18n.WrapSentinel(
			ErrSagaUncertain,
			domi18n.E(domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "VaultSagaEffectKind"), domi18n.BoundStr("value", eff.Kind().String())),
		)
	}
}
