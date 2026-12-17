package transfer

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"slices"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrstream"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Service) RecoverTransfer(ctx context.Context, req RecoverTransferRequest) (TransferRecoveryResult, error) {
	defer closeStream(req.OperationStream)
	hop, err := s.validateBaseCall(ctx, req.CallBase)
	if err != nil {
		return TransferRecoveryResult{}, err
	}
	if s.journals == nil {
		return TransferRecoveryResult{}, ErrJournalStoreUnavailable
	}
	if lr, ok := req.LocalRootForClean.Get(); !req.TransferID.IsValid() || (ok && !lr.IsValid()) {
		return TransferRecoveryResult{}, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldValueInvalid,
			domi18n.Str("field", "TransferID/LocalRootForClean"),
		)
	}
	spec := authOpSpec{
		base:        req.CallBase,
		targetHop:   hop,
		tool:        "transfer",
		action:      "recover",
		params:      map[string]string{"transfer_id": req.TransferID.String()},
		defaultRisk: security.RiskSafe,
		summary:     "transfer recover " + req.TransferID.String(),
	}
	return runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer], _ *xfrcore.Emitter) (TransferRecoveryResult, error) {
		out, recErr := s.recoverFromStore(authCtx, req.TransferID, req.PruneSuperseded)
		if shouldReportUnknownRecovery(out, recErr) {
			xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", xfrcore.ErrText(recErr))
		}
		if recErr == nil {
			xfrstream.CleanAbortedDownloadStage(s.scopedFS, out.State, req.LocalRootForClean)
		}
		return out, recErr
	})
}

func (s *Service) RecoverAllTransfers(ctx context.Context, req RecoverAllRequest) (RecoverAllResult, error) {
	if err := s.checkReadyCtx(ctx); err != nil {
		return RecoverAllResult{}, err
	}
	if s.gate.IsHalted() {
		return RecoverAllResult{}, gate.ErrGateHalted
	}
	if s.journals == nil {
		return RecoverAllResult{}, ErrJournalStoreUnavailable
	}
	ids, err := s.journals.ListActive(ctx)
	if err != nil {
		return RecoverAllResult{}, err
	}
	entries := make([]TransferRecoveryEntry, len(ids))
	for i, id := range ids {
		res, rErr := s.recoverFromStore(ctx, id, req.PruneSuperseded)
		entries[i] = TransferRecoveryEntry{TransferID: id, Result: res, Err: rErr}
	}
	return RecoverAllResult{Entries: entries}, nil
}

func (s *Service) RecoverAllTransfersAuthorized(ctx context.Context, req RecoverAllAuthorizedRequest) (RecoverAllResult, error) {
	defer closeStream(req.OperationStream)
	if err := s.checkReadyCtx(ctx); err != nil {
		return RecoverAllResult{}, err
	}
	if s.journals == nil {
		return RecoverAllResult{}, ErrJournalStoreUnavailable
	}
	if rv, hasR := req.Risk.Get(); hasR && !rv.IsValid() {
		return RecoverAllResult{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	defaultRisk, summary := security.RiskSafe, "recover all transfer journals"
	if req.PruneSuperseded {
		defaultRisk, summary = security.RiskModerate, "recover and prune superseded transfer journals"
	}
	spec := authOpSpec{
		base: CallBase{Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream}, tool: "transfer", action: "recover_all",
		params:      map[string]string{"prune_superseded": strconv.FormatBool(req.PruneSuperseded)},
		defaultRisk: defaultRisk,
		summary:     summary,
	}
	return runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer], _ *xfrcore.Emitter) (RecoverAllResult, error) {
		out, err := s.RecoverAllTransfers(authCtx, RecoverAllRequest{PruneSuperseded: req.PruneSuperseded})
		if err != nil {
			if shouldReportUnknownRecovery(TransferRecoveryResult{}, err) {
				xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", xfrcore.ErrText(err))
			}
			return out, err
		}
		for _, entry := range out.Entries {
			if shouldReportUnknownRecovery(entry.Result, entry.Err) {
				xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", xfrcore.ErrText(entry.Err))
				break
			}
		}
		return out, nil
	})
}

func (s *Service) ResumeTransfer(ctx context.Context, req ResumeTransferRequest) (TransferHandleInfo, error) {
	defer closeStream(req.OperationStream)
	hop, err := s.validateBaseCall(ctx, req.CallBase)
	if err != nil {
		return TransferHandleInfo{}, err
	}
	if s.journals == nil {
		return TransferHandleInfo{}, ErrJournalStoreUnavailable
	}
	rs, hasRS := req.RemoteSource.Get()
	if !req.TransferID.IsValid() || (hasRS && !rs.IsValid()) {
		return TransferHandleInfo{}, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldValueInvalid,
			domi18n.Str("field", "TransferID/RemoteSource"),
		)
	}
	if _, ovErr := s.resolveStreamOverwritePolicy(hop, req.TransferSessionOptions, true); ovErr != nil {
		return TransferHandleInfo{}, ovErr
	}
	var specPaths []pathalg.RemotePath
	if hasRS {
		specPaths = []pathalg.RemotePath{rs}
	}
	spec := authOpSpec{
		base:        req.CallBase,
		targetHop:   hop,
		tool:        "transfer",
		action:      "resume",
		paths:       specPaths,
		params:      map[string]string{"transfer_id": req.TransferID.String(), "start_next_gen": strconv.FormatBool(req.StartNextGen)},
		defaultRisk: security.RiskModerate,
		summary:     "transfer resume " + req.TransferID.String(),
	}
	if s.strictPaths() {
		nodeID := req.NodeID
		if nodeID == "" {
			nodeID = hop.NodeID()
		}
		spec.customCanon = s.makeResumeCanonicalizer(spec, nodeID, req.TransferID)
	}
	return s.runAuthorizedTransferRegister(ctx, spec, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer], emitter *xfrcore.Emitter) (TransferHandleInfo, error) {
		return s.resumeAuthorizedTransfer(authCtx, auth, emitter, hop, req)
	})
}
func (s *Service) makeResumeCanonicalizer(spec authOpSpec, nodeID string, transferID security.OperationID) gate.CanonicalizeFunc {
	return func(ctx context.Context) (gate.CanonicalizeResult, error) {
		rpaths, extra := slices.Clone(spec.paths), slices.Clone(spec.extraPaths)
		snaps, err := s.journals.LoadGenerations(ctx, transferID)
		if err != nil && !errors.Is(err, ports.ErrNotFound) {
			return gate.CanonicalizeResult{}, err
		}
		if dest, ok := xfrcore.ExtractLatestJournalDest(snaps); ok {
			rpaths, extra = xfrcore.CollectDestPaths(dest, algebraic.None[pathalg.RemotePath](), rpaths, extra)
		}
		return s.canonicalizeRemoteTargets(ctx, security.CapabilityKindOf[security.CapTransfer](), spec, nodeID, rpaths, nil, extra)
	}
}
func (s *Service) resumeAuthorizedTransfer(
	ctx context.Context,
	auth gate.Authorized[security.CapTransfer],
	emitter *xfrcore.Emitter,
	hop plan.HopSpec,
	req ResumeTransferRequest,
) (TransferHandleInfo, error) {
	if !s.handles.TryBeginRegistration(req.TransferID) {
		return TransferHandleInfo{}, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCTransferDualActive, domi18n.BoundStr("id", req.TransferID.String()))
	}
	defer s.handles.EndRegistration(req.TransferID)

	// 先串行检查并屏蔽旧代活跃句柄，再读取 WAL：TryBeginRegistration 阻塞并发注册，
	// CommitTransfer/AbortTransfer 严格先持久化 WAL 再 dropActiveHandle，故此处读取 WAL 必然最新。
	if err := s.handleExistingLiveTransfer(ctx, auth, hop, req); err != nil {
		return TransferHandleInfo{}, err
	}
	rec, startReq, perm, renameSpec, err := s.prepareResumeTarget(ctx, auth, hop, req)
	if err != nil {
		return TransferHandleInfo{}, err
	}
	return s.registerStreamSession(ctx, auth.Binding(), emitter, startReq, perm, renameSpec, algebraic.OrZero(!req.StartNextGen, rec.State), req.StartNextGen)
}

func (s *Service) prepareResumeTarget(
	ctx context.Context,
	auth gate.Authorized[security.CapTransfer],
	hop plan.HopSpec,
	req ResumeTransferRequest,
) (rec TransferRecoveryResult, startReq StartTransferRequest, perm fs.FileMode, renameSpec ports.RemoteRenameSpec, err error) {
	rec, err = s.recoverFromStore(ctx, req.TransferID, false)
	if errors.Is(err, ports.ErrNotFound) {
		return TransferRecoveryResult{}, StartTransferRequest{}, 0, renameSpec, ErrTransferNotFound
	}
	if shouldReportUnknownRecovery(rec, err) {
		xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", xfrcore.ErrText(err))
		if rec.UncertainCommit || errors.Is(err, ErrUncertainCommit) {
			return TransferRecoveryResult{}, StartTransferRequest{}, 0, renameSpec, cmp.Or(err, ErrUncertainCommit)
		}
	}
	if err != nil || rec.State == nil || !rec.State.IsValid() {
		return TransferRecoveryResult{}, StartTransferRequest{}, 0, renameSpec, cmp.Or(err, fsm.ErrInvalidState)
	}
	if rec.State.IsTerminal() {
		return TransferRecoveryResult{}, StartTransferRequest{}, 0, renameSpec, domi18n.EF(
			fsm.ErrIllegalTransition,
			domi18n.KeyUCTransferTerminal,
			domi18n.BoundStr("id", req.TransferID.String()),
			domi18n.Str("state", rec.State.Kind().String()),
		)
	}
	startReq, perm, renameSpec, err = s.buildResumeStartRequest(hop, req, fsm.TransferMetaOf(rec.State))
	if err != nil {
		return TransferRecoveryResult{}, StartTransferRequest{}, 0, algebraic.Zero[ports.RemoteRenameSpec](), err
	}
	return rec, startReq, perm, renameSpec, nil
}

func (s *Service) buildResumeStartRequest(
	hop plan.HopSpec,
	req ResumeTransferRequest,
	meta fsm.TransferMeta,
) (startReq StartTransferRequest, perm fs.FileMode, renameSpec ports.RemoteRenameSpec, err error) {
	gen := meta.Generation()
	if req.StartNextGen {
		gen++
	}
	startReq = StartTransferRequest{
		CallBase:               req.CallBase,
		TransferSessionOptions: req.TransferSessionOptions,
		TransferID:             algebraic.Some(meta.TransferID()),
		Dest:                   meta.Dest(),
		TotalBytes:             meta.TotalBytes(),
		ExpectedDigest:         meta.ExpectedDigest(),
		JournalVersion:         meta.JournalVersion(),
		Generation:             gen,
	}
	ovPol, e0 := s.resolveStreamOverwritePolicy(hop, startReq.TransferSessionOptions, meta.Direction() == fsm.TransferDirectionUpload)
	if e0 == nil {
		startReq.OverwritePolicy = ovPol
		startReq.NoClobber = xfrcore.EffectiveNoClobber(ovPol, startReq.NoClobber)
	}
	renameSpec, e1 := s.validateStartDirectionFields(startReq)
	perm, e2 := resolvePerm(startReq.Perm, defaultTransferPerm(meta.Direction()))
	if err = cmp.Or(e0, e1, e2); err != nil {
		return StartTransferRequest{}, 0, algebraic.Zero[ports.RemoteRenameSpec](), err
	}
	return startReq, perm, renameSpec, nil
}

func (s *Service) handleExistingLiveTransfer(
	ctx context.Context,
	auth gate.Authorized[security.CapTransfer],
	hop plan.HopSpec,
	req ResumeTransferRequest,
) error {
	tid := req.TransferID
	oldEntry, hasOld := s.handles.Get(tid)
	if !hasOld {
		return nil
	}
	if !req.StartNextGen {
		_, live, hErr := s.lookupLiveHandle(ctx, tid)
		if hErr != nil {
			if errors.Is(hErr, ErrUncertainCommit) {
				xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", xfrcore.ErrText(hErr))
			}
			return hErr
		}
		if live {
			return domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCTransferDualActive, domi18n.BoundStr("id", tid.String()))
		}
		return nil
	}
	return s.fenceAndDropLiveTransfer(ctx, auth, hop, req, oldEntry)
}

// fenceAndDropLiveTransfer 串行检查并屏蔽旧代活跃会话，杜绝 StartNextGen 与在途 CommitTransfer 并发重叠引发双代脑裂。
func (s *Service) fenceAndDropLiveTransfer(
	ctx context.Context,
	auth gate.Authorized[security.CapTransfer],
	hop plan.HopSpec,
	req ResumeTransferRequest,
	oldEntry xfrcore.HandleEntry,
) error {
	tid := req.TransferID
	err := pool.WithManagedHandle[plan.KindTransfer, *xfrstream.ManagedSession](ctx, s.pool, oldEntry.Handle, func(hCtx context.Context, oldSess *xfrstream.ManagedSession) error {
		if oldSess.IsCommitInProgress() {
			if oldSess.IsCommitUncertain() {
				return ErrUncertainCommit
			}
			return domi18n.EF(fsm.ErrIllegalTransition, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "resume"), domi18n.Str("state", fsm.TransferKindCommitting.String()))
		}
		acquired := false
		lErr := oldSess.Mu().WithLock(hCtx, func() error {
			acquired = true
			return s.fenceLiveSessionLocked(hop, req, oldSess)
		})
		if !acquired {
			return s.normalizeHandleLockErr(ctx, hCtx, lErr)
		}
		return lErr
	})
	if err == nil {
		s.dropActiveHandle(tid, oldEntry.Handle, true)
		return nil
	}
	if s.isStaleHandleErr(err, ctx.Err() == nil) {
		drop, fErr := s.fenceRevokedSession(ctx, oldEntry.Fence)
		if drop {
			s.handles.Drop(tid, oldEntry.Handle)
		}
		if errors.Is(fErr, ErrUncertainCommit) {
			xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", xfrcore.ErrText(fErr))
		}
		return fErr
	}
	if errors.Is(err, ErrUncertainCommit) {
		xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", xfrcore.ErrText(err))
	}
	return err
}

func (s *Service) fenceRevokedSession(ctx context.Context, fence xfrcore.SessionFence) (bool, error) {
	if fence == nil {
		return true, nil
	}
	var drop bool
	err := fence.Mu().WithLock(ctx, func() error {
		if fence.IsCommitUncertain() {
			fence.MarkSuperseded()
			drop = true
			return ErrUncertainCommit
		}
		if fence.IsCommitInProgress() {
			return domi18n.EF(
				fsm.ErrIllegalTransition,
				domi18n.KeyCommonStateForbidden,
				domi18n.Str("action", "resume"),
				domi18n.Str("state", fsm.TransferKindCommitting.String()),
			)
		}
		if st := fence.State(); st != nil && (st.Kind() == fsm.TransferKindCommitting || st.Kind() == fsm.TransferKindUncertainCommit) {
			fence.MarkSuperseded()
			drop = true
			return ErrUncertainCommit
		}
		fence.MarkSuperseded()
		drop = true
		return nil
	})
	return drop, err
}

func (s *Service) drainRevokedSessionForInspect(ctx context.Context, fence xfrcore.SessionFence) error {
	if fence == nil {
		return nil
	}
	return fence.Mu().WithLock(ctx, func() error {
		fence.MarkSuperseded()
		return nil
	})
}

func (s *Service) fenceLiveSessionLocked(hop plan.HopSpec, req ResumeTransferRequest, oldSess *xfrstream.ManagedSession) error {
	tid := req.TransferID
	if oldSess.IsSuperseded() {
		return domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCTransferDualActive, domi18n.BoundStr("id", tid.String()))
	}
	st := oldSess.State()
	if st == nil || !st.IsValid() {
		return fsm.ErrInvalidState
	}
	if st.Kind() == fsm.TransferKindUncertainCommit || st.Kind() == fsm.TransferKindCommitting {
		return ErrUncertainCommit
	}
	if st.IsTerminal() {
		return domi18n.EF(fsm.ErrIllegalTransition, domi18n.KeyUCTransferTerminal, domi18n.BoundStr("id", tid.String()), domi18n.Str("state", st.Kind().String()))
	}
	if _, _, _, err := s.buildResumeStartRequest(hop, req, oldSess.Meta()); err != nil {
		return err
	}
	oldSess.MarkSuperseded()
	return nil
}

func shouldReportUnknownRecovery(out TransferRecoveryResult, err error) bool {
	return out.UncertainCommit ||
		errors.Is(err, ErrUncertainCommit) ||
		errors.Is(err, ErrCorruptJournal) ||
		errors.Is(err, ports.ErrCorruptData) ||
		errors.Is(err, ports.ErrRevisionConflict)
}

func (s *Service) recoverFromStore(ctx context.Context, transferID security.OperationID, pruneSuperseded bool) (TransferRecoveryResult, error) {
	canPrune := pruneSuperseded
	if canPrune {
		if !s.handles.TryBeginRegistration(transferID) {
			canPrune = false
		} else {
			defer s.handles.EndRegistration(transferID)
			if _, live, lErr := s.lookupLiveHandle(ctx, transferID); lErr != nil || live {
				if errors.Is(lErr, ErrUncertainCommit) {
					res := TransferRecoveryResult{TransferID: transferID, UncertainCommit: true}
					s.emitRecoveryDiagnostic(transferID, res, lErr)
					return res, lErr
				}
				canPrune = false
			}
		}
	}
	snaps, err := s.journals.LoadGenerations(ctx, transferID)
	if err != nil {
		return TransferRecoveryResult{TransferID: transferID}, err
	}
	res, pruneList, recErr := xfrcore.RecoverFromGenerationSnapshots(transferID, snaps)
	if recErr == nil && !res.UncertainCommit && canPrune {
		res, recErr = s.pruneSupersededList(ctx, transferID, res, pruneList)
	}
	s.emitRecoveryDiagnostic(transferID, res, recErr)
	return res, recErr
}

func (s *Service) pruneSupersededList(
	ctx context.Context,
	transferID security.OperationID,
	res TransferRecoveryResult,
	pruneList []uint64,
) (TransferRecoveryResult, error) {
	for _, g := range pruneList {
		pErr := s.pruneSupersededGeneration(ctx, transferID, g)
		if errors.Is(pErr, ports.ErrNotFound) {
			continue
		}
		if errors.Is(pErr, ports.ErrRevisionConflict) {
			if freshSnaps, lErr := s.journals.LoadGenerations(ctx, transferID); lErr == nil {
				freshRes, freshPruneList, freshErr := xfrcore.RecoverFromGenerationSnapshots(transferID, freshSnaps)
				freshRes.PrunedGenerations = res.PrunedGenerations
				if freshErr != nil {
					return freshRes, freshErr
				}
				if freshRes.SelectedGen == res.SelectedGen && !slices.Contains(freshPruneList, g) {
					continue
				}
			}
			return res, pErr
		}
		if pErr != nil {
			return res, pErr
		}
		res.PrunedGenerations = append(res.PrunedGenerations, g)
	}
	return res, nil
}

func (s *Service) pruneSupersededGeneration(ctx context.Context, transferID security.OperationID, gen uint64) error {
	return s.journals.PruneSupersededGeneration(ctx, transferID, gen)
}

func (s *Service) emitRecoveryDiagnostic(transferID security.OperationID, res TransferRecoveryResult, recErr error) {
	attrs := map[string]string{"selected_gen": strconv.FormatUint(res.SelectedGen, 10), "uncertain": strconv.FormatBool(res.UncertainCommit)}
	if recErr == nil && res.State != nil && res.State.IsValid() {
		attrs["state"] = res.State.Kind().String()
	}
	sev, diagCode, diagMsg := events.SeverityInfo, "transfer_recovered", "transfer journal recovered"
	if recErr != nil {
		sev, diagCode, diagMsg = events.SeverityError, "transfer_recovery_blocked", xfrcore.ErrText(recErr)
	}
	s.emitDiagnostic(algebraic.Some(transferID), sev, diagCode, diagMsg, attrs)
}
