package transfer

import (
	"bytes"
	"context"
	"errors"
	"io/fs"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

// StartTransfer 启动最高 10 GiB 可恢复流式传输（零 OperatorReadFS 依赖，适配物理隔离 MCP 路径）：
// 门控前保持 OperationBinding 100% 由显式入参确定（不提前抽熵破坏两步审批），受权后确定 TransferID 锁定 Generation=1、
// 原子校验互斥准入并登记托管句柄，审计后写失败自动回滚释放。
func (s *Service) StartTransfer(ctx context.Context, req StartTransferRequest) (TransferHandleInfo, error) {
	defer closeStream(req.OperationStream)
	hop, perm, renameSpec, err := s.normalizeStartRequest(ctx, &req)
	if err != nil {
		return TransferHandleInfo{}, err
	}
	rpaths, extra := xfrcore.CollectDestPaths(req.Dest, req.RemoteSource, nil, nil)
	params, summary := map[string]string{"direction": req.Dest.Direction().String(), "target": req.Dest.String()}, "transfer start "+req.Dest.String()
	if explicitID, ok := req.TransferID.Get(); ok {
		params["transfer_id"], summary = explicitID.String(), "transfer start "+explicitID.String()
	}
	spec := authOpSpec{base: req.CallBase, targetHop: hop, tool: "transfer", action: "start", paths: rpaths, extraPaths: extra, params: params, defaultRisk: xfrcore.PickIf(req.Dest.Direction() == fsm.TransferDirectionUpload, security.RiskModerate, security.RiskSafe), summary: summary, canonicalize: len(rpaths) > 0}
	return s.runAuthorizedTransferRegister(ctx, spec, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer], emitter *xfrcore.Emitter) (TransferHandleInfo, error) {
		tid := req.TransferID.OrElse(auth.OperationID())
		req.TransferID = algebraic.Some(tid)
		if _, live, lErr := s.lookupLiveHandle(authCtx, tid); lErr != nil || live {
			return TransferHandleInfo{}, xfrcore.PickIf[error](lErr != nil, lErr, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCTransferDualActive, domi18n.BoundStr("id", tid.String())))
		}
		if _, lErr := s.journals.LoadGenerations(authCtx, tid); lErr == nil || !errors.Is(lErr, ports.ErrNotFound) {
			return TransferHandleInfo{}, xfrcore.PickIf[error](lErr == nil, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "transfer_id"), domi18n.BoundStr("value", tid.String())), lErr)
		}
		return s.registerStreamSession(authCtx, auth.Binding(), emitter, req, perm, renameSpec, nil, true)
	})
}

// runAuthorizedTransferRegister 统一包裹 StartTransfer/ResumeTransfer 的门控登记与 AuditPostWriteError 回滚释放。
//
//xops:syncclosure
func (s *Service) runAuthorizedTransferRegister(ctx context.Context, spec authOpSpec, fn func(context.Context, gate.Authorized[security.CapTransfer], *xfrcore.Emitter) (TransferHandleInfo, error)) (TransferHandleInfo, error) {
	var registered TransferHandleInfo
	info, err := runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer], emitter *xfrcore.Emitter) (TransferHandleInfo, error) {
		res, rErr := fn(authCtx, auth, emitter)
		if rErr == nil {
			registered = res
		}
		return res, rErr
	})
	if err != nil && registered.Handle.IsValid() {
		s.dropActiveHandle(registered.TransferID, registered.Handle, true)
	}
	return xfrcore.PickIf(err == nil, info, TransferHandleInfo{}), err
}
func (s *Service) normalizeStartRequest(ctx context.Context, req *StartTransferRequest) (hop plan.HopSpec, perm fs.FileMode, renameSpec ports.RemoteRenameSpec, err error) {
	if hop, err = s.validateBaseCall(ctx, req.CallBase); err != nil || s.journals == nil {
		return hop, 0, renameSpec, xfrcore.PickIf[error](err != nil, err, ErrJournalStoreUnavailable)
	}
	if id, ok := req.TransferID.Get(); !req.Dest.IsValid() || req.TotalBytes > fsm.MaxTransferBytes || req.Generation > 1 || (ok && !id.IsValid()) {
		return hop, 0, renameSpec, xfrcore.PickIf[error](req.TotalBytes > fsm.MaxTransferBytes, domi18n.EF(fsm.ErrTransferSizeExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "TotalBytes"), domi18n.Uint64("size", req.TotalBytes), domi18n.Uint64("limit", fsm.MaxTransferBytes)), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TransferDest/TransferID/Generation")))
	}
	renameSpec, e1 := s.validateStartDirectionFields(*req)
	perm, e2 := resolvePerm(req.Perm, xfrcore.PickIf(req.Dest.Direction() == fsm.TransferDirectionUpload, defaultRemoteFilePerm, defaultLocalStagePerm))
	req.JournalVersion, req.Generation = xfrcore.PickIf(req.JournalVersion == fsm.JournalVersionInvalid, fsm.JournalVersionV2, req.JournalVersion), 1
	return hop, perm, renameSpec, xfrcore.FirstErr(e1, e2, xfrcore.PickIf[error](req.JournalVersion.IsValid(), nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "JournalVersion"))))
}
func (s *Service) validateStartDirectionFields(req StartTransferRequest) (renameSpec ports.RemoteRenameSpec, err error) {
	if err = xfrcore.ValidateOptionalUploadAttrs(req.ModTime, req.ExpectedDigest); err != nil {
		return renameSpec, err
	}
	if req.Dest.Direction() != fsm.TransferDirectionDownload {
		return ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{ExpectedAnchor: req.ExpectedAnchor, NoClobber: req.NoClobber})
	}
	lr, okL := req.LocalRoot.Get()
	rs, okR := req.RemoteSource.Get()
	return renameSpec, xfrcore.PickIf[error](s.scopedFS == nil, ErrScopedFSUnavailable, xfrcore.PickIf[error](!okL || !lr.IsValid() || !okR || !rs.IsValid() || req.ExpectedAnchor.IsSome(), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LocalRoot/RemoteSource/ExpectedAnchor")), nil))
}
func (s *Service) dropActiveHandle(tid security.OperationID, h plan.ManagedHandle[plan.KindTransfer], release bool) {
	s.handles.Drop(tid, h)
	if release {
		_ = pool.ReleaseHandle[plan.KindTransfer](s.pool, h)
	}
}
func (s *Service) lookupLiveHandle(ctx context.Context, tid security.OperationID) (plan.ManagedHandle[plan.KindTransfer], bool, error) {
	h, ok := s.handles.Get(tid)
	if !ok {
		return xfrcore.ZeroVal[plan.ManagedHandle[plan.KindTransfer]](), false, nil
	}
	err := pool.WithManagedHandle[plan.KindTransfer, *managedTransferSession](ctx, s.pool, h, func(context.Context, *managedTransferSession) error { return nil })
	if errors.Is(err, pool.ErrHandleNotFound) {
		s.handles.Drop(tid, h)
		return xfrcore.ZeroVal[plan.ManagedHandle[plan.KindTransfer]](), false, nil
	}
	return xfrcore.PickIf(err == nil, h, xfrcore.ZeroVal[plan.ManagedHandle[plan.KindTransfer]]()), err == nil, err
}
func (s *Service) registerStreamSession(ctx context.Context, binding security.OperationBinding, emitter *xfrcore.Emitter, req StartTransferRequest, perm fs.FileMode, renameSpec ports.RemoteRenameSpec, resumedState fsm.TransferState, freshStart bool) (info TransferHandleInfo, err error) {
	tid, _ := req.TransferID.Get()
	handleBinding, err := xfrcore.EnrichHandleBinding(binding, tid, req.Dest)
	if err != nil {
		return TransferHandleInfo{}, err
	}
	var startEffs []fsm.TransferEffect
	var startEvs []fsm.TransferEvent
	if err = s.pool.WithLease(ctx, req.Plan, func(leaseCtx context.Context, lease *pool.Lease) (regErr error) {
		info.Handle, regErr = pool.RegisterLeaseHandleWith[plan.KindTransfer](s.pool, lease, handleBinding, func(revokeCtx context.Context, conn ports.TransportConn) (*managedTransferSession, error) {
			sess, effs, evs, bErr := s.buildManagedTransferSession(leaseCtx, revokeCtx, conn, req, perm, renameSpec, resumedState, freshStart, s.clock.Now().UTC().Round(0))
			if bErr == nil {
				info.TransferID, info.Meta, info.State, startEffs, startEvs = sess.meta.TransferID(), sess.meta, sess.state, effs, evs
			}
			return sess, bErr
		})
		return regErr
	}); err != nil {
		return TransferHandleInfo{}, err
	}
	if !s.handles.TryPut(info.TransferID, info.Handle) {
		_ = pool.ReleaseHandle[plan.KindTransfer](s.pool, info.Handle)
		return TransferHandleInfo{}, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCTransferDualActive, domi18n.BoundStr("id", info.TransferID.String()))
	}
	if err = s.persistJournalEffects(ctx, startEffs); err != nil {
		s.dropActiveHandle(info.TransferID, info.Handle, true)
		return TransferHandleInfo{}, err
	}
	emitter.EmitFSMTransitions(ctx, fsm.TransferKindInitialized, info.State, startEvs)
	return info, nil
}

// WriteTransferChunk / PullTransferChunk 顺序写入上传分片或拉取下载分片并同步推进 TransferFSM 与 Journal。
func (s *Service) WriteTransferChunk(ctx context.Context, req WriteTransferChunkRequest) (WriteTransferChunkResult, error) {
	defer closeStream(req.OperationStream)
	hop, err := s.validateHandleCall(ctx, req.CallBase, req.Handle)
	if err != nil || len(req.Data) == 0 || uint64(len(req.Data)) > fsm.MaxTransferChunkBytes {
		return WriteTransferChunkResult{}, xfrcore.PickIf[error](err != nil, err, domi18n.EF(fsm.ErrInvalidChunkOffset, domi18n.KeyCommonFieldRange, domi18n.Str("field", "chunk_len"), domi18n.Int("value", len(req.Data)), domi18n.Int("min", 1), domi18n.Uint64("max", fsm.MaxTransferChunkBytes)))
	}
	return runAuthorizedHandleVal(ctx, s, req.CallBase, hop, req.Handle, "write_chunk", security.RiskModerate, func(hCtx context.Context, _ gate.Authorized[security.CapTransfer], sess *managedTransferSession, emitter *xfrcore.Emitter) (WriteTransferChunkResult, error) {
		stagePath, okS := sess.remoteStagePath.Get()
		finalPath, okF := sess.meta.Dest().Remote().Get()
		if sess.meta.Direction() != fsm.TransferDirectionUpload || !okS || !okF {
			return WriteTransferChunkResult{}, xfrcore.PickIf[error](sess.meta.Direction() != fsm.TransferDirectionUpload, domi18n.EF(ErrTransferHandleMismatch, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "write_chunk"), domi18n.Str("state", sess.meta.Direction().String())), ErrInvalidRequest)
		}
		if dErr := remotecanon.VerifyPathAuthorized(hCtx, s.strictPaths(), sess.rfs, req.Handle.Binding(), finalPath, canonSentinels()); dErr != nil {
			return WriteTransferChunkResult{}, dErr
		}
		off, chunkDig, kind, aErr := s.applyChunkWithWriter(hCtx, sess, emitter, req.Offset, req.Data, "streaming", func() error {
			return sess.rfs.WriteChunk(hCtx, stagePath, int64(req.Offset), bytes.NewReader(req.Data), int64(len(req.Data)))
		})
		return xfrcore.PickIf(aErr == nil, WriteTransferChunkResult{TransferID: sess.meta.TransferID(), NextOffset: off, TotalBytes: sess.meta.TotalBytes(), ChunkDigest: chunkDig, StateKind: kind}, WriteTransferChunkResult{}), aErr
	})
}
func (s *Service) PullTransferChunk(ctx context.Context, req PullTransferChunkRequest) (PullTransferChunkResult, error) {
	defer closeStream(req.OperationStream)
	hop, err := s.validateHandleCall(ctx, req.CallBase, req.Handle)
	maxChunk := xfrcore.PickIf(req.MaxChunkBytes == 0, uint64(s.defaultChunkSize), req.MaxChunkBytes)
	if err != nil || s.scopedFS == nil || maxChunk == 0 || maxChunk > fsm.MaxTransferChunkBytes {
		return PullTransferChunkResult{}, xfrcore.FirstErr(err, xfrcore.PickIf[error](s.scopedFS == nil, ErrScopedFSUnavailable, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRange, domi18n.Str("field", "MaxChunkBytes"), domi18n.Uint64("value", maxChunk), domi18n.Int("min", 1), domi18n.Uint64("max", fsm.MaxTransferChunkBytes))))
	}
	return runAuthorizedHandleVal(ctx, s, req.CallBase, hop, req.Handle, "pull_chunk", security.RiskSafe, func(hCtx context.Context, _ gate.Authorized[security.CapTransfer], sess *managedTransferSession, emitter *xfrcore.Emitter) (PullTransferChunkResult, error) {
		return s.pullOneDownloadChunk(hCtx, sess, emitter, maxChunk, req.Handle.Binding())
	})
}
func (s *Service) pullOneDownloadChunk(ctx context.Context, sess *managedTransferSession, emitter *xfrcore.Emitter, maxChunk uint64, handleBinding security.OperationBinding) (PullTransferChunkResult, error) {
	streamSt, ok := sess.state.(*fsm.TransferStreaming)
	if sess.meta.Direction() != fsm.TransferDirectionDownload || !ok {
		return PullTransferChunkResult{}, xfrcore.PickIf(sess.meta.Direction() != fsm.TransferDirectionDownload, domi18n.EF(ErrTransferHandleMismatch, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "pull_chunk"), domi18n.Str("state", sess.meta.Direction().String())), domi18n.EF(fsm.ErrIllegalTransition, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "pull_chunk"), domi18n.Str("state", sess.state.Kind().String())))
	}
	rs, okR := sess.opts.RemoteSource.Get()
	lr, okL := sess.opts.LocalRoot.Get()
	stageDest, okS := sess.localStageDest.Get()
	if !okR || !okL || !okS {
		return PullTransferChunkResult{}, ErrInvalidRequest
	}
	if err := remotecanon.VerifyDownloadSource(ctx, s.strictPaths(), sess.rfs, handleBinding, rs, sess.sourceAnchor, int64(sess.meta.TotalBytes()), sess.sourceModTime, canonSentinels()); err != nil {
		return PullTransferChunkResult{}, err
	}
	offset, want := streamSt.Offset(), min(maxChunk, sess.meta.TotalBytes()-streamSt.Offset())
	data, err := remotecanon.ReadChunkExact(ctx, sess.rfs, rs, int64(offset), int64(want))
	if err != nil {
		return PullTransferChunkResult{}, err
	}
	off, chunkDig, kind, err := s.applyChunkWithWriter(ctx, sess, emitter, offset, data, "downloading", func() error {
		return s.scopedFS.WithRoot(lr, func(root ports.RootHandle) error {
			if e := xfrcore.EnsureParentLocalDir(root, stageDest); e != nil {
				return e
			}
			_, wErr := root.WriteChunk(stageDest, int64(offset), bytes.NewReader(data), int64(len(data)), xfrcore.SanitizeLocalDownloadPerm(sess.effectivePerm))
			return wErr
		})
	})
	return xfrcore.PickIf(err == nil, PullTransferChunkResult{TransferID: sess.meta.TransferID(), Offset: offset, BytesPulled: want, NextOffset: off, TotalBytes: sess.meta.TotalBytes(), ChunkDigest: chunkDig, StateKind: kind}, PullTransferChunkResult{}), err
}

//xops:syncclosure
func (s *Service) applyChunkWithWriter(ctx context.Context, sess *managedTransferSession, emitter *xfrcore.Emitter, offset uint64, data []byte, stage string, writeData func() error) (uint64, security.Digest, fsm.TransferStateKind, error) {
	chunkDig, prevKind := security.DigestBytes(data), sess.state.Kind()
	chunkIn, err := fsm.TransferInputChunk(offset, uint64(len(data)), chunkDig)
	if err != nil {
		return 0, xfrcore.ZeroVal[security.Digest](), fsm.TransferKindInvalid, err
	}
	nextSt, effs, evs, err := fsm.TransitionTransfer(sess.state, chunkIn)
	if err == nil {
		err = writeData()
	}
	if err == nil {
		err = s.persistJournalEffects(ctx, effs)
	}
	if err != nil {
		return 0, xfrcore.ZeroVal[security.Digest](), fsm.TransferKindInvalid, err
	}
	sess.state = nextSt
	if sess.hasher != nil {
		_, _ = sess.hasher.Write(data)
	}
	off, chunks := xfrcore.TransferProgressOf(nextSt)
	emitter.EmitFSMTransitions(ctx, prevKind, nextSt, evs)
	emitter.EmitProgress(ctx, sess.meta.TransferID(), sess.meta.Direction(), off, sess.meta.TotalBytes(), chunks, sess.startedAt, stage)
	return off, chunkDig, nextSt.Kind(), nil
}
func (s *Service) advanceTransferFSM(ctx context.Context, sess *managedTransferSession, emitter *xfrcore.Emitter, in fsm.TransferInput, inErr error) (fsm.TransferState, bool, error) {
	if inErr != nil {
		return nil, false, inErr
	}
	prevKind := sess.state.Kind()
	nextSt, effs, evs, err := fsm.TransitionTransfer(sess.state, in)
	if err != nil {
		return nil, false, err
	}
	if err = s.persistJournalEffects(ctx, effs); err != nil {
		return nil, true, err
	}
	sess.state = nextSt
	emitter.EmitFSMTransitions(ctx, prevKind, nextSt, evs)
	return nextSt, false, nil
}
