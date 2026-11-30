package transfer

import (
	"context"
	"errors"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

// CommitTransfer / AbortTransfer 执行受管流式传输的全量 SHA-256 校验原子提交或主动中止清理。
func (s *Service) CommitTransfer(ctx context.Context, req CommitTransferRequest) (CommitTransferResult, error) {
	return runReleasableHandleVal(ctx, s, req.CallBase, req.Handle, "commit", func(hCtx context.Context, auth gate.Authorized[security.CapTransfer], sess *managedTransferSession, emitter *xfrcore.Emitter) (CommitTransferResult, bool, error) {
		return s.driveCommitTransfer(hCtx, auth, sess, emitter, req.Handle.Binding())
	})
}
func (s *Service) AbortTransfer(ctx context.Context, req AbortTransferRequest) error {
	_, err := runReleasableHandleVal(ctx, s, req.CallBase, req.Handle, "abort", func(hCtx context.Context, _ gate.Authorized[security.CapTransfer], sess *managedTransferSession, emitter *xfrcore.Emitter) (struct{}, bool, error) {
		if _, jFail, aErr := s.advanceTransferFSM(hCtx, sess, emitter, fsm.TransferInputAbort(req.Reason), nil); aErr != nil {
			return struct{}{}, jFail, aErr
		}
		s.cleanupTransferStaging(hCtx, sess)
		return struct{}{}, true, nil
	})
	return err
}

// runReleasableHandleVal 封装提交/中止共用的句柄校验、受权加锁执行与终态句柄释放。
//
//xops:syncclosure
func runReleasableHandleVal[T any](ctx context.Context, s *Service, base CallBase, handle plan.ManagedHandle[plan.KindTransfer], action string, fn func(context.Context, gate.Authorized[security.CapTransfer], *managedTransferSession, *xfrcore.Emitter) (T, bool, error)) (T, error) {
	defer closeStream(base.OperationStream)
	hop, err := s.validateHandleCall(ctx, base, handle)
	if err != nil {
		return xfrcore.ZeroVal[T](), err
	}
	var releaseSlot bool
	var transferID security.OperationID
	out, err := runAuthorizedHandleVal(ctx, s, base, hop, handle, action, security.RiskModerate, func(hCtx context.Context, auth gate.Authorized[security.CapTransfer], sess *managedTransferSession, emitter *xfrcore.Emitter) (res T, fErr error) {
		transferID = sess.meta.TransferID()
		res, releaseSlot, fErr = fn(hCtx, auth, sess, emitter)
		return res, fErr
	})
	if releaseSlot {
		s.dropActiveHandle(transferID, handle, true)
	}
	return out, err
}
func (s *Service) driveCommitTransfer(ctx context.Context, auth gate.Authorized[security.CapTransfer], sess *managedTransferSession, emitter *xfrcore.Emitter, handleBinding security.OperationBinding) (CommitTransferResult, bool, error) {
	if sess.state.Kind() != fsm.TransferKindVerifying {
		return CommitTransferResult{}, false, domi18n.EF(fsm.ErrIllegalTransition, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "commit"), domi18n.Str("state", sess.state.Kind().String()))
	}
	out := CommitTransferResult{TransferID: sess.meta.TransferID(), Generation: sess.meta.Generation()}
	actualDig, vErr := s.verifyStagedDigest(ctx, sess)
	if vErr != nil && !errors.Is(vErr, io.ErrUnexpectedEOF) && !errors.Is(vErr, ports.ErrNotRegularFile) && !errors.Is(vErr, ports.ErrNotFound) {
		return CommitTransferResult{}, false, vErr
	}
	verifyIn, inErr := fsm.TransferInputVerifyResult(vErr == nil, actualDig, xfrcore.ErrText(vErr))
	nextSt, verifyJFail, err := s.advanceTransferFSM(ctx, sess, emitter, verifyIn, inErr)
	if err != nil {
		return CommitTransferResult{}, verifyJFail, err
	}
	if nextSt.Kind() == fsm.TransferKindAborted {
		s.cleanupTransferStaging(ctx, sess)
		out.State = nextSt
		return out, true, xfrcore.PickIf[error](vErr != nil, vErr, ErrDigestMismatch)
	}
	out.ActualDigest = algebraic.Some(actualDig)
	commitFn := xfrcore.PickIf(sess.meta.Direction() == fsm.TransferDirectionDownload, s.commitLocalScopedTransfer, s.commitRemoteSFTPTransfer)
	dur, reason, commitErr := commitFn(ctx, sess, handleBinding)
	comIn, inErr := fsm.TransferInputCommitResult(dur, reason)
	endSt, journalFailed, err := s.advanceTransferFSM(ctx, sess, emitter, comIn, inErr)
	if err != nil {
		if journalFailed {
			return transitionCommitWALFailure(ctx, auth, sess, emitter, out, dur, err)
		}
		return CommitTransferResult{}, false, err
	}
	return s.finalizeCommitState(ctx, auth, sess, out, endSt, reason, commitErr)
}
func transitionCommitWALFailure(ctx context.Context, auth gate.Authorized[security.CapTransfer], sess *managedTransferSession, emitter *xfrcore.Emitter, out CommitTransferResult, dur fsm.DurabilityStatus, walErr error) (CommitTransferResult, bool, error) {
	if uncIn, err := fsm.TransferInputCommitResult(xfrcore.PickIf(dur == fsm.DurabilityCommitted, fsm.DurabilityAppliedNotDurable, fsm.DurabilityOutcomeUnknown), walErr.Error()); err == nil {
		if uncSt, _, uncEvs, tErr := fsm.TransitionTransfer(sess.state, uncIn); tErr == nil {
			sess.state, out.State = uncSt, uncSt
			emitter.EmitFSMTransitions(ctx, fsm.TransferKindCommitting, uncSt, uncEvs)
		}
	}
	xfrcore.ReportUnknownOutcome(auth, "journal_commit_append_failed", walErr.Error())
	return out, true, domi18n.WrapSentinel(ErrUncertainCommit, walErr)
}
func (s *Service) finalizeCommitState(ctx context.Context, auth gate.Authorized[security.CapTransfer], sess *managedTransferSession, out CommitTransferResult, endSt fsm.TransferState, reason string, commitErr error) (CommitTransferResult, bool, error) {
	out.State = endSt
	switch endSt.(type) {
	case *fsm.TransferCommitted:
		return out, true, nil
	case *fsm.TransferAborted:
		s.cleanupTransferStaging(ctx, sess)
		return out, true, commitErr
	case *fsm.TransferUncertainCommit:
		xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", reason)
		return out, true, domi18n.WrapSentinel(ErrUncertainCommit, commitErr)
	case *fsm.TransferInitialized, *fsm.TransferStreaming, *fsm.TransferVerifying, *fsm.TransferCommitting:
		return out, false, fsm.ErrInvalidState
	default:
		return out, false, fsm.ErrInvalidState
	}
}

// InspectTransfer 严守 INV-E5：先经 Gate 鉴权，再查询活跃受管句柄或持久化 Journal，返回纯值只读快照。
func (s *Service) InspectTransfer(ctx context.Context, req InspectTransferRequest) (TransferStatusSnapshot, error) {
	defer closeStream(req.OperationStream)
	hop, err := s.validateBaseCall(ctx, req.CallBase)
	if h, ok := req.Handle.Get(); err != nil || !req.TransferID.IsValid() || (ok && !h.IsValid()) {
		return TransferStatusSnapshot{}, xfrcore.PickIf[error](err != nil, err, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TransferID/Handle")))
	}
	spec := authOpSpec{base: req.CallBase, targetHop: hop, tool: "transfer", action: "inspect", params: map[string]string{"transfer_id": req.TransferID.String()}, defaultRisk: security.RiskSafe, summary: "transfer inspect " + req.TransferID.String()}
	return runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(authCtx context.Context, _ gate.Authorized[security.CapTransfer], _ *xfrcore.Emitter) (TransferStatusSnapshot, error) {
		return s.inspectAuthorizedTransfer(authCtx, req)
	})
}
func (s *Service) inspectAuthorizedTransfer(ctx context.Context, req InspectTransferRequest) (TransferStatusSnapshot, error) {
	handle, hasHandle := req.Handle.Get()
	if !hasHandle {
		handle, hasHandle = s.handles.Get(req.TransferID)
	}
	if hasHandle {
		var snap TransferStatusSnapshot
		err := pool.WithManagedHandle[plan.KindTransfer, *managedTransferSession](ctx, s.pool, handle, func(hCtx context.Context, sess *managedTransferSession) error {
			return sess.mu.WithLock(hCtx, func() error {
				var ok bool
				snap, ok = sess.snapshotIfMatches(req.TransferID)
				return xfrcore.PickIf[error](ok, nil, ErrTransferHandleMismatch)
			})
		})
		if !errors.Is(err, pool.ErrHandleNotFound) || req.Handle.IsSome() {
			return snap, err
		}
		s.handles.Drop(req.TransferID, handle)
	}
	if s.journals == nil {
		return TransferStatusSnapshot{}, ErrTransferNotFound
	}
	rec, err := s.recoverFromStore(ctx, req.TransferID, false)
	if errors.Is(err, ports.ErrNotFound) || rec.State == nil || !rec.State.IsValid() {
		return TransferStatusSnapshot{}, xfrcore.PickIf[error](errors.Is(err, ports.ErrNotFound), ErrTransferNotFound, err)
	}
	off, chunks := xfrcore.TransferProgressOf(rec.State)
	return TransferStatusSnapshot{TransferID: req.TransferID, IsTerminal: rec.State.IsTerminal(), Meta: fsm.TransferMetaOf(rec.State), StateKind: rec.State.Kind(), Offset: off, ChunkCount: chunks}, err
}
func (s *Service) validateHandleCall(ctx context.Context, base CallBase, handle plan.ManagedHandle[plan.KindTransfer]) (hop plan.HopSpec, err error) {
	if hop, err = s.validateBaseCall(ctx, base); err != nil || s.journals == nil || !handle.IsValid() || !handle.MatchesPlan(base.Plan.PlanDigest()) {
		return xfrcore.ZeroVal[plan.HopSpec](), xfrcore.FirstErr(err, xfrcore.PickIf[error](s.journals == nil, ErrJournalStoreUnavailable, xfrcore.PickIf[error](!handle.IsValid(), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ManagedHandle")), domi18n.WrapSentinel(ErrTransferHandleMismatch, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ManagedHandle"))))))
	}
	return hop, nil
}

// runAuthorizedHandleVal 在门控与受管句柄槽位锁保护下执行流式传输会话操作。
//
//xops:syncclosure
func runAuthorizedHandleVal[T any](ctx context.Context, s *Service, base CallBase, hop plan.HopSpec, handle plan.ManagedHandle[plan.KindTransfer], action string, defaultRisk security.RiskLevel, fn func(context.Context, gate.Authorized[security.CapTransfer], *managedTransferSession, *xfrcore.Emitter) (T, error)) (T, error) {
	params, bParams := map[string]string{"handle_id": handle.ID().String()}, handle.Binding().Parameters()
	for _, k := range [...]string{"transfer_id", "direction", "target"} {
		if v := bParams[k]; v != "" {
			params[k] = v
		}
	}
	spec := authOpSpec{base: base, targetHop: hop, tool: "transfer", action: action, params: params, defaultRisk: defaultRisk, summary: "transfer " + action + " " + xfrcore.PickIf(params["transfer_id"] != "", params["transfer_id"], handle.ID().String())}
	return runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer], emitter *xfrcore.Emitter) (out T, err error) {
		return out, pool.WithManagedHandle[plan.KindTransfer, *managedTransferSession](authCtx, s.pool, handle, func(hCtx context.Context, sess *managedTransferSession) error {
			return sess.mu.WithLock(hCtx, func() error { out, err = fn(hCtx, auth, sess, emitter); return err })
		})
	})
}
func (s *Service) persistJournalEffects(ctx context.Context, effs []fsm.TransferEffect) error {
	for _, eff := range effs {
		if eff.Kind() == fsm.TransferEffectWriteJournal {
			if rec, ok := eff.Record().Get(); !ok || !rec.IsValid() {
				return fsm.ErrInvalidJournal
			} else if err := s.journals.Append(ctx, rec); err != nil {
				return err
			}
		}
	}
	return nil
}
