package transfer

import (
	"cmp"
	"context"
	"errors"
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
		if out.UncertainCommit || errors.Is(recErr, ErrUncertainCommit) {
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
	return runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(authCtx context.Context, _ gate.Authorized[security.CapTransfer], _ *xfrcore.Emitter) (RecoverAllResult, error) {
		return s.RecoverAllTransfers(authCtx, RecoverAllRequest{PruneSuperseded: req.PruneSuperseded})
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
	rec, err := s.recoverFromStore(ctx, req.TransferID, false)
	if errors.Is(err, ports.ErrNotFound) {
		return TransferHandleInfo{}, ErrTransferNotFound
	}
	if rec.UncertainCommit || errors.Is(err, ErrUncertainCommit) {
		xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", xfrcore.ErrText(err))
		return TransferHandleInfo{}, cmp.Or(err, ErrUncertainCommit)
	}
	if err != nil || rec.State == nil || !rec.State.IsValid() {
		return TransferHandleInfo{}, cmp.Or(err, fsm.ErrInvalidState)
	}
	if rec.State.IsTerminal() {
		return TransferHandleInfo{}, domi18n.EF(
			fsm.ErrIllegalTransition,
			domi18n.KeyUCTransferTerminal,
			domi18n.BoundStr("id", req.TransferID.String()),
			domi18n.Str("state", rec.State.Kind().String()),
		)
	}
	meta := fsm.TransferMetaOf(rec.State)
	gen := meta.Generation()
	if req.StartNextGen {
		gen++
	}
	startReq := StartTransferRequest{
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
		return TransferHandleInfo{}, err
	}
	oldHandle, live, hErr := s.lookupLiveHandle(ctx, req.TransferID)
	if hErr != nil || (live && !req.StartNextGen) {
		if hErr != nil {
			return TransferHandleInfo{}, hErr
		}
		return TransferHandleInfo{}, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCTransferDualActive, domi18n.BoundStr("id", req.TransferID.String()))
	}
	if live {
		s.dropActiveHandle(req.TransferID, oldHandle, true)
	}
	return s.registerStreamSession(ctx, auth.Binding(), emitter, startReq, perm, renameSpec, algebraic.OrZero(!req.StartNextGen, rec.State), req.StartNextGen)
}
func (s *Service) recoverFromStore(ctx context.Context, transferID security.OperationID, pruneSuperseded bool) (TransferRecoveryResult, error) {
	snaps, err := s.journals.LoadGenerations(ctx, transferID)
	if err != nil {
		return TransferRecoveryResult{TransferID: transferID}, err
	}
	res, pruneList, recErr := xfrcore.RecoverFromGenerationSnapshots(transferID, snaps)
	if recErr == nil && !res.UncertainCommit && pruneSuperseded {
		for _, g := range pruneList {
			if pErr := s.journals.PruneGeneration(ctx, transferID, g); pErr != nil && !errors.Is(pErr, ports.ErrNotFound) {
				return res, pErr
			}
			res.PrunedGenerations = append(res.PrunedGenerations, g)
		}
	}
	attrs := map[string]string{"selected_gen": strconv.FormatUint(res.SelectedGen, 10), "uncertain": strconv.FormatBool(res.UncertainCommit)}
	if recErr == nil && res.State != nil && res.State.IsValid() {
		attrs["state"] = res.State.Kind().String()
	}
	sev, diagCode, diagMsg := events.SeverityInfo, "transfer_recovered", "transfer journal recovered"
	if recErr != nil {
		sev, diagCode, diagMsg = events.SeverityError, "transfer_recovery_blocked", xfrcore.ErrText(recErr)
	}
	s.emitDiagnostic(algebraic.Some(transferID), sev, diagCode, diagMsg, attrs)
	return res, recErr
}
