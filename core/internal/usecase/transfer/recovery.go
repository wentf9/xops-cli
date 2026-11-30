package transfer

import (
	"context"
	"errors"
	"slices"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

// RecoverTransfer 经能力门控执行单任务双代 Journal 崩溃恢复（ADR-016 / Plan P3-T3），严守三条铁律：
//  1. 严禁从损坏高世代回退至更低世代；
//  2. 任意损坏世代 PartialRecords() 含 CommitStarted/Committed 或健康世代悬停于 CommitStarted 时，
//     必须停留 TransferUncertainCommit、上报 OutcomeUnknown 且严格 0 副作用（禁重试、禁覆写、禁删日志）；
//  3. 空前缀高世代损坏必须 Fail-Closed 返回 ErrCorruptJournal 且严格 0 副作用。
func (s *Service) RecoverTransfer(ctx context.Context, req RecoverTransferRequest) (TransferRecoveryResult, error) {
	defer closeStream(req.OperationStream)
	hop, err := s.validateBaseCall(ctx, req.CallBase)
	if lr, ok := req.LocalRootForClean.Get(); err != nil || s.journals == nil || !req.TransferID.IsValid() || (ok && !lr.IsValid()) {
		return TransferRecoveryResult{}, xfrcore.FirstErr(err, xfrcore.PickIf[error](s.journals == nil, ErrJournalStoreUnavailable, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TransferID/LocalRootForClean"))))
	}
	spec := authOpSpec{base: req.CallBase, targetHop: hop, tool: "transfer", action: "recover", params: map[string]string{"transfer_id": req.TransferID.String()}, defaultRisk: security.RiskSafe, summary: "transfer recover " + req.TransferID.String()}
	return runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer], _ *xfrcore.Emitter) (TransferRecoveryResult, error) {
		out, recErr := s.recoverFromStore(authCtx, req.TransferID, req.PruneSuperseded)
		if out.UncertainCommit || errors.Is(recErr, ErrUncertainCommit) {
			xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", xfrcore.ErrText(recErr))
		}
		if recErr == nil {
			s.cleanAbortedDownloadStage(out.State, req.LocalRootForClean)
		}
		return out, recErr
	})
}
func (s *Service) cleanAbortedDownloadStage(st fsm.TransferState, localRoot algebraic.Option[pathalg.LocalDir]) {
	if st != nil && st.Kind() == fsm.TransferKindAborted {
		if meta := fsm.TransferMetaOf(st); meta.Direction() == fsm.TransferDirectionDownload {
			if _, localStageOpt, err := xfrcore.ComputeStreamStagePaths(meta); err == nil {
				s.removeLocalBestEffort(localRoot, localStageOpt)
			}
		}
	}
}

// RecoverAllTransfers 启动期扫描 JournalStore.ListActive 并逐条安全恢复（Gate Halted 态严格拒绝，单条异常不阻断扫描；供启动期内部对账使用）。
func (s *Service) RecoverAllTransfers(ctx context.Context, req RecoverAllRequest) (RecoverAllResult, error) {
	if err := xfrcore.FirstErr(s.checkReadyCtx(ctx), xfrcore.PickIf[error](s.gate.IsHalted(), gate.ErrGateHalted, xfrcore.PickIf[error](s.journals == nil, ErrJournalStoreUnavailable, nil))); err != nil {
		return RecoverAllResult{}, err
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

// RecoverAllTransfersAuthorized 经 gate.WithAuthorized[security.CapTransfer] 门控与审计闭环执行全量活跃传输恢复/旧代裁剪：
// 只读扫描基准风险为 RiskSafe，开启 PruneSuperseded 删除旧世代日志时升至 RiskModerate（与调用方 Risk 格并）。
func (s *Service) RecoverAllTransfersAuthorized(ctx context.Context, req RecoverAllAuthorizedRequest) (RecoverAllResult, error) {
	defer closeStream(req.OperationStream)
	rv, hasR := req.Risk.Get()
	if err := xfrcore.FirstErr(s.checkReadyCtx(ctx), xfrcore.PickIf[error](s.journals == nil, ErrJournalStoreUnavailable, xfrcore.PickIf[error](hasR && !rv.IsValid(), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel")), nil))); err != nil {
		return RecoverAllResult{}, err
	}
	spec := authOpSpec{
		base: CallBase{Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream}, tool: "transfer", action: "recover_all",
		params:      map[string]string{"prune_superseded": strconv.FormatBool(req.PruneSuperseded)},
		defaultRisk: xfrcore.PickIf(req.PruneSuperseded, security.RiskModerate, security.RiskSafe),
		summary:     xfrcore.PickIf(req.PruneSuperseded, "recover and prune superseded transfer journals", "recover all transfer journals"),
	}
	return runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(authCtx context.Context, _ gate.Authorized[security.CapTransfer], _ *xfrcore.Emitter) (RecoverAllResult, error) {
		return s.RecoverAllTransfers(authCtx, RecoverAllRequest{PruneSuperseded: req.PruneSuperseded})
	})
}

// ResumeTransfer 严守 INV-E5：全流程收口进单一 gate.WithAuthorized[CapTransfer]（鉴权前零 JournalStore 读取与零诊断发射），
// 非 DirectOperator 经 Round-2 规范化持久化目标路径，遇 UncertainCommit 上报 OutcomeUnknown 且严格 0 副作用，
// 对活跃句柄实施互斥准入（同代拒绝双活接管，StartNextGen=true 先原子释放旧句柄再登记 gen+1），审计后写失败自动回滚。
func (s *Service) ResumeTransfer(ctx context.Context, req ResumeTransferRequest) (TransferHandleInfo, error) {
	defer closeStream(req.OperationStream)
	hop, err := s.validateBaseCall(ctx, req.CallBase)
	rs, hasRS := req.RemoteSource.Get()
	if err != nil || s.journals == nil || !req.TransferID.IsValid() || (hasRS && !rs.IsValid()) {
		return TransferHandleInfo{}, xfrcore.FirstErr(err, xfrcore.PickIf[error](s.journals == nil, ErrJournalStoreUnavailable, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TransferID/RemoteSource"))))
	}
	spec := authOpSpec{base: req.CallBase, targetHop: hop, tool: "transfer", action: "resume", paths: xfrcore.PickIf(hasRS, []pathalg.RemotePath{rs}, nil), params: map[string]string{"transfer_id": req.TransferID.String(), "start_next_gen": strconv.FormatBool(req.StartNextGen)}, defaultRisk: security.RiskModerate, summary: "transfer resume " + req.TransferID.String()}
	if s.strictPaths() {
		spec.customCanon = s.makeResumeCanonicalizer(spec, xfrcore.PickIf(req.NodeID != "", req.NodeID, hop.NodeID()), req.TransferID)
	}
	return s.runAuthorizedTransferRegister(ctx, spec, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer], emitter *xfrcore.Emitter) (TransferHandleInfo, error) {
		return s.resumeAuthorizedTransfer(authCtx, auth, emitter, req)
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
func (s *Service) resumeAuthorizedTransfer(ctx context.Context, auth gate.Authorized[security.CapTransfer], emitter *xfrcore.Emitter, req ResumeTransferRequest) (TransferHandleInfo, error) {
	rec, err := s.recoverFromStore(ctx, req.TransferID, false)
	if errors.Is(err, ports.ErrNotFound) {
		return TransferHandleInfo{}, ErrTransferNotFound
	}
	if rec.UncertainCommit || errors.Is(err, ErrUncertainCommit) {
		xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", xfrcore.ErrText(err))
		return TransferHandleInfo{}, xfrcore.PickIf[error](err != nil, err, ErrUncertainCommit)
	}
	if err != nil || rec.State == nil || !rec.State.IsValid() {
		return TransferHandleInfo{}, xfrcore.PickIf[error](err != nil, err, fsm.ErrInvalidState)
	}
	if rec.State.IsTerminal() {
		return TransferHandleInfo{}, domi18n.EF(fsm.ErrIllegalTransition, domi18n.KeyUCTransferTerminal, domi18n.BoundStr("id", req.TransferID.String()), domi18n.Str("state", rec.State.Kind().String()))
	}
	meta := fsm.TransferMetaOf(rec.State)
	startReq := StartTransferRequest{CallBase: req.CallBase, TransferSessionOptions: req.TransferSessionOptions, TransferID: algebraic.Some(meta.TransferID()), Dest: meta.Dest(), TotalBytes: meta.TotalBytes(), ExpectedDigest: meta.ExpectedDigest(), JournalVersion: meta.JournalVersion(), Generation: xfrcore.PickIf(req.StartNextGen, meta.Generation()+1, meta.Generation())}
	renameSpec, e1 := s.validateStartDirectionFields(startReq)
	perm, e2 := resolvePerm(startReq.Perm, xfrcore.PickIf(meta.Direction() == fsm.TransferDirectionUpload, defaultRemoteFilePerm, defaultLocalStagePerm))
	if err = xfrcore.FirstErr(e1, e2); err != nil {
		return TransferHandleInfo{}, err
	}
	oldHandle, live, hErr := s.lookupLiveHandle(ctx, req.TransferID)
	if hErr != nil || (live && !req.StartNextGen) {
		return TransferHandleInfo{}, xfrcore.PickIf[error](hErr != nil, hErr, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCTransferDualActive, domi18n.BoundStr("id", req.TransferID.String())))
	}
	if live {
		s.dropActiveHandle(req.TransferID, oldHandle, true)
	}
	return s.registerStreamSession(ctx, auth.Binding(), emitter, startReq, perm, renameSpec, xfrcore.PickIf[fsm.TransferState](req.StartNextGen, nil, rec.State), req.StartNextGen)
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
	s.emitDiagnostic(algebraic.Some(transferID), xfrcore.PickIf(recErr != nil, events.SeverityError, events.SeverityInfo), xfrcore.PickIf(recErr != nil, "transfer_recovery_blocked", "transfer_recovered"), xfrcore.PickIf(recErr != nil, xfrcore.ErrText(recErr), "transfer journal recovered"), attrs)
	return res, recErr
}
