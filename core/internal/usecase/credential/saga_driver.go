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
	targetLabel := pickIf(req.NewRef.IsValid(), req.NewRef.String(), req.TargetStore)
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, action+" "+targetLabel)
	params := credutil.BuildSagaGateParams(req.NewRef, req.TargetStore, req.OldRef)
	effRisk := credutil.EnforceMinRisk(security.RiskModerate, req.Risk)
	gateReq, err := buildMutateGateRequest(action, req.NodeID, params, effRisk, summary, req.Approval, req.OperationStream)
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
			detail := pickIf(runErr != nil, fmt.Sprint(runErr), "vault saga uncertain")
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
	oldRef, extraOldRefs, err := resolveSagaOldRefs(authCtx, req)
	if err != nil {
		return SagaResult{}, err
	}
	var res SagaResult
	if prompt, isInteractive := promptOpt.Get(); isInteractive {
		timeoutOpt, pErr := s.checkInteractiveSagaStorePolicy(authCtx, newRef.Store())
		if pErr != nil {
			return SagaResult{}, pErr
		}
		err = s.promptSecretBounded(authCtx, timeoutOpt, prompt, func(box *secret.SecretBox) error {
			var dErr error
			res, dErr = s.driveVaultSaga(authCtx, auth, req, newRef, oldRef, box, emitter)
			return dErr
		})
	} else {
		res, err = s.driveVaultSaga(authCtx, auth, req, newRef, oldRef, newSecret, emitter)
	}
	if err != nil || len(extraOldRefs) == 0 || res.StateKind() != fsm.VaultSagaKindCompleted {
		return res, err
	}
	if gcErr := s.gcExtraOldRefsAfterCommit(authCtx, extraOldRefs, req.ExtraPending); gcErr != nil {
		return res, domi18n.WrapSentinel(ErrSagaUncertain, domi18n.Wrap(gcErr, domi18n.KeyUCCredOldSecretGCFailed))
	}
	return res, nil
}

func resolveSagaOldRefs(ctx context.Context, req VaultSagaRequest) (algebraic.Option[secret.Ref], []secret.Ref, error) {
	if req.ResolveOldRefs == nil {
		return req.OldRef, nil, nil
	}
	primary, extra, err := req.ResolveOldRefs(ctx)
	if err != nil {
		return algebraic.None[secret.Ref](), nil, err
	}
	if p, ok := primary.Get(); ok && !p.IsValid() {
		return algebraic.None[secret.Ref](), nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "primary_ref"))
	}
	uniqExtra, err := credutil.CanonicalizeSecretRefs(extra, ErrInvalidRequest)
	if err != nil {
		return algebraic.None[secret.Ref](), nil, err
	}
	return primary, uniqExtra, nil
}

func (s *Service) gcExtraOldRefsAfterCommit(ctx context.Context, extraOldRefs []secret.Ref, extraPending []inventory.PendingSecretRef) error {
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupEffectTimeout)
	defer cancel()
	_, _, err := s.gcCandidatesAuthorized(cleanCtx, extraOldRefs, extraPending)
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
			return SagaResult{}, domi18n.WrapSentinel(ErrSagaUncertain, domi18n.E(domi18n.KeyUCCredSagaEffectCount, domi18n.Str("state", rs.cur.Kind().String()), domi18n.Int("expected", 1), domi18n.Int("actual", len(effs))))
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
		return SagaResult{}, domi18n.WrapSentinel(ErrSagaUncertain, domi18n.E(domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "VaultSagaState"), domi18n.BoundStr("value", fmt.Sprintf("%T", rs.cur))))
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
		// CheckOldRefs 仅在 CommitConfigCAS 持久提交后执行，须与外部取消隔离以保证正常收尾回收。
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupEffectTimeout)
		defer cancel()
		return s.runEffectCheckOldRefs(cleanCtx, eff.Ref(), req.ExtraPending, rs)
	case fsm.VaultEffectDeleteOld:
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupEffectTimeout)
		defer cancel()
		return s.runEffectDeleteVaultSecret(cleanCtx, eff.Ref(), fsm.VaultInputDeleteOldResult, rs)
	case fsm.VaultEffectCompensateDeleteNew:
		// 回滚补偿清理新写凭据必须使用有界 WithoutCancel 上下文，杜绝因外层取消/超时遗留孤儿凭据。
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupEffectTimeout)
		defer cancel()
		return s.runEffectDeleteVaultSecret(cleanCtx, eff.Ref(), fsm.VaultInputCompensateResult, rs)
	default:
		return zeroVal[fsm.VaultSagaInput](), domi18n.WrapSentinel(ErrSagaUncertain, domi18n.E(domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "VaultSagaEffectKind"), domi18n.BoundStr("value", eff.Kind().String())))
	}
}
