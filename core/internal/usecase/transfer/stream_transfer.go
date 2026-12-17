package transfer

import (
	"cmp"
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
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrstream"
	"github.com/wentf9/xops-cli/core/ports"
)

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
	defaultRisk := security.RiskSafe
	if req.Dest.Direction() == fsm.TransferDirectionUpload {
		defaultRisk = security.RiskModerate
	}
	spec := authOpSpec{
		base:         req.CallBase,
		targetHop:    hop,
		tool:         "transfer",
		action:       "start",
		paths:        rpaths,
		extraPaths:   extra,
		params:       params,
		defaultRisk:  defaultRisk,
		summary:      summary,
		canonicalize: len(rpaths) > 0,
	}
	return s.runAuthorizedTransferRegister(ctx, spec, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer], emitter *xfrcore.Emitter) (TransferHandleInfo, error) {
		tid := req.TransferID.OrElse(auth.OperationID())
		req.TransferID = algebraic.Some(tid)
		if !s.handles.TryBeginRegistration(tid) {
			return TransferHandleInfo{}, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCTransferDualActive, domi18n.BoundStr("id", tid.String()))
		}
		defer s.handles.EndRegistration(tid)
		if _, live, lErr := s.lookupLiveHandle(authCtx, tid); lErr != nil || live {
			if lErr != nil {
				return TransferHandleInfo{}, lErr
			}
			return TransferHandleInfo{}, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCTransferDualActive, domi18n.BoundStr("id", tid.String()))
		}
		if _, lErr := s.journals.LoadGenerations(authCtx, tid); lErr == nil || !errors.Is(lErr, ports.ErrNotFound) {
			if lErr == nil {
				return TransferHandleInfo{}, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "transfer_id"), domi18n.BoundStr("value", tid.String()))
			}
			return TransferHandleInfo{}, lErr
		}
		return s.registerStreamSession(authCtx, auth.Binding(), emitter, req, perm, renameSpec, nil, true)
	})
}

//xops:syncclosure
func (s *Service) runAuthorizedTransferRegister(
	ctx context.Context,
	spec authOpSpec,
	fn func(context.Context, gate.Authorized[security.CapTransfer], *xfrcore.Emitter) (TransferHandleInfo, error),
) (TransferHandleInfo, error) {
	var registered TransferHandleInfo
	info, err := runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(
		authCtx context.Context,
		auth gate.Authorized[security.CapTransfer],
		emitter *xfrcore.Emitter,
	) (TransferHandleInfo, error) {
		res, rErr := fn(authCtx, auth, emitter)
		if rErr == nil {
			registered = res
		}
		return res, rErr
	})
	if err != nil && registered.Handle.IsValid() {
		s.dropActiveHandle(registered.TransferID, registered.Handle, true)
	}
	if err != nil {
		return TransferHandleInfo{}, err
	}
	return info, nil
}
func (s *Service) normalizeStartRequest(ctx context.Context, req *StartTransferRequest) (hop plan.HopSpec, perm fs.FileMode, renameSpec ports.RemoteRenameSpec, err error) {
	if hop, err = s.validateBaseCall(ctx, req.CallBase); err != nil || s.journals == nil {
		return hop, 0, renameSpec, cmp.Or(err, ErrJournalStoreUnavailable)
	}
	if id, ok := req.TransferID.Get(); !req.Dest.IsValid() || req.TotalBytes > fsm.MaxTransferBytes || req.Generation > 1 || (ok && !id.IsValid()) {
		if req.TotalBytes > fsm.MaxTransferBytes {
			return hop, 0, renameSpec, domi18n.EF(
				fsm.ErrTransferSizeExceeded,
				domi18n.KeyCommonSizeLimit,
				domi18n.Str("kind", "TotalBytes"),
				domi18n.Uint64("size", req.TotalBytes),
				domi18n.Uint64("limit", fsm.MaxTransferBytes),
			)
		}
		return hop, 0, renameSpec, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TransferDest/TransferID/Generation"))
	}
	ovPol, e0 := s.resolveStreamOverwritePolicy(hop, req.TransferSessionOptions, req.Dest.Direction() == fsm.TransferDirectionUpload)
	if e0 == nil {
		req.OverwritePolicy = ovPol
		req.NoClobber = xfrcore.EffectiveNoClobber(ovPol, req.NoClobber)
	}
	renameSpec, e1 := s.validateStartDirectionFields(*req)
	perm, e2 := resolvePerm(req.Perm, defaultTransferPerm(req.Dest.Direction()))
	if req.JournalVersion == fsm.JournalVersionInvalid {
		req.JournalVersion = fsm.JournalVersionV2
	}
	req.Generation = 1
	if err := cmp.Or(e0, e1, e2); err != nil {
		return hop, perm, renameSpec, err
	}
	if !req.JournalVersion.IsValid() {
		return hop, perm, renameSpec, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldValueInvalid,
			domi18n.Str("field", "JournalVersion"),
		)
	}
	return hop, perm, renameSpec, nil
}

func defaultTransferPerm(dir fsm.TransferDirection) fs.FileMode {
	if dir == fsm.TransferDirectionUpload {
		return defaultRemoteFilePerm
	}
	return defaultLocalStagePerm
}

func (s *Service) resolveStreamOverwritePolicy(hop plan.HopSpec, opts TransferSessionOptions, allowAnchor bool) (OverwritePolicy, error) {
	ovPol, err := s.resolveWriteOverwritePolicy(hop, opts.OverwritePolicy, opts.NoClobber, allowAnchor && opts.ExpectedAnchor.IsSome())
	if err != nil {
		return OverwriteNoClobber, err
	}
	if ovPol == OverwriteAsk || ovPol == OverwriteSkip {
		return OverwriteNoClobber, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "OverwritePolicy"), domi18n.Str("value", ovPol.String()))
	}
	return ovPol, nil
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
	if s.scopedFS == nil {
		return renameSpec, ErrScopedFSUnavailable
	}
	if !okL || !lr.IsValid() || !okR || !rs.IsValid() || req.ExpectedAnchor.IsSome() {
		return renameSpec, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LocalRoot/RemoteSource/ExpectedAnchor"))
	}
	return renameSpec, nil
}
func (s *Service) dropActiveHandle(tid security.OperationID, h plan.ManagedHandle[plan.KindTransfer], release bool) {
	s.handles.Drop(tid, h)
	if release {
		_ = pool.ReleaseHandle[plan.KindTransfer](s.pool, h)
	}
}
func (s *Service) isStaleHandleErr(err error, callerAlive bool) bool {
	if err == nil || s.pool.IsClosed() || s.pool.IsHalted() ||
		errors.Is(err, pool.ErrPoolClosed) || errors.Is(err, pool.ErrGateHalted) {
		return false
	}
	if errors.Is(err, pool.ErrHandleNotFound) ||
		errors.Is(err, pool.ErrHandleRevoked) ||
		errors.Is(err, pool.ErrHopRetired) ||
		errors.Is(err, pool.ErrTeardownEscalated) {
		return true
	}
	return callerAlive && errors.Is(err, context.Canceled)
}
func (s *Service) normalizeHandleLockErr(callerCtx, hCtx context.Context, err error) error {
	if err == nil || !errors.Is(err, context.Canceled) || callerCtx.Err() != nil || hCtx.Err() == nil {
		return err
	}
	if cause := context.Cause(hCtx); cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
	}
	if s.pool.IsHalted() {
		return pool.ErrGateHalted
	}
	if s.pool.IsClosed() {
		return pool.ErrPoolClosed
	}
	return err
}
func (s *Service) lookupLiveHandle(ctx context.Context, tid security.OperationID) (plan.ManagedHandle[plan.KindTransfer], bool, error) {
	entry, ok := s.handles.Get(tid)
	if !ok {
		return algebraic.Zero[plan.ManagedHandle[plan.KindTransfer]](), false, nil
	}
	err := pool.WithManagedHandle[plan.KindTransfer, *xfrstream.ManagedSession](ctx, s.pool, entry.Handle, func(context.Context, *xfrstream.ManagedSession) error { return nil })
	if s.isStaleHandleErr(err, ctx.Err() == nil) {
		drop, fErr := s.fenceRevokedSession(ctx, entry.Fence)
		if drop {
			s.handles.Drop(tid, entry.Handle)
		}
		return algebraic.Zero[plan.ManagedHandle[plan.KindTransfer]](), false, fErr
	}
	if err != nil {
		return algebraic.Zero[plan.ManagedHandle[plan.KindTransfer]](), false, err
	}
	return entry.Handle, true, nil
}
func (s *Service) registerStreamSession(
	ctx context.Context,
	binding security.OperationBinding,
	emitter *xfrcore.Emitter,
	req StartTransferRequest,
	perm fs.FileMode,
	renameSpec ports.RemoteRenameSpec,
	resumedState fsm.TransferState,
	freshStart bool,
) (info TransferHandleInfo, err error) {
	tid, _ := req.TransferID.Get()
	handleBinding, err := xfrcore.EnrichHandleBinding(binding, tid, req.Dest)
	if err != nil {
		return TransferHandleInfo{}, err
	}
	spec := xfrstream.StartSpec{
		Opts: req.TransferSessionOptions, TransferID: tid, Dest: req.Dest, TotalBytes: req.TotalBytes,
		ExpectedDigest: req.ExpectedDigest, JournalVersion: req.JournalVersion, Generation: req.Generation,
	}
	var startEffs []fsm.TransferEffect
	var startEvs []fsm.TransferEvent
	var createdSess *xfrstream.ManagedSession
	if err = s.pool.WithLease(ctx, req.Plan, func(leaseCtx context.Context, lease *pool.Lease) (regErr error) {
		info.Handle, regErr = pool.RegisterLeaseHandleWith[plan.KindTransfer](s.pool, lease, handleBinding, func(
			revokeCtx context.Context,
			conn ports.TransportConn,
		) (*xfrstream.ManagedSession, error) {
			sess, effs, evs, bErr := xfrstream.BuildSession(leaseCtx, revokeCtx, conn, spec, perm, renameSpec, resumedState, freshStart, s.clock.Now().UTC().Round(0))
			if bErr == nil {
				createdSess = sess
				info.TransferID, info.Meta, info.State, startEffs, startEvs = sess.Meta().TransferID(), sess.Meta(), sess.State(), effs, evs
			}
			return sess, bErr
		})
		return regErr
	}); err != nil {
		return TransferHandleInfo{}, err
	}
	if err = xfrstream.PersistJournalEffects(ctx, s.journals, createdSess, startEffs); err != nil {
		createdSess.MarkSuperseded()
		_ = pool.ReleaseHandle[plan.KindTransfer](s.pool, info.Handle)
		return TransferHandleInfo{}, err
	}
	if !s.handles.TryPut(info.TransferID, info.Handle, createdSess) {
		_ = pool.ReleaseHandle[plan.KindTransfer](s.pool, info.Handle)
		return TransferHandleInfo{}, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCTransferDualActive, domi18n.BoundStr("id", info.TransferID.String()))
	}
	emitter.EmitFSMTransitions(ctx, fsm.TransferKindInitialized, info.State, startEvs)
	return info, nil
}

func (s *Service) WriteTransferChunk(ctx context.Context, req WriteTransferChunkRequest) (WriteTransferChunkResult, error) {
	defer closeStream(req.OperationStream)
	hop, err := s.validateHandleCall(ctx, req.CallBase, req.Handle)
	if err != nil || len(req.Data) == 0 || uint64(len(req.Data)) > fsm.MaxTransferChunkBytes {
		if err != nil {
			return WriteTransferChunkResult{}, err
		}
		return WriteTransferChunkResult{}, domi18n.EF(
			fsm.ErrInvalidChunkOffset,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "chunk_len"),
			domi18n.Int("value", len(req.Data)),
			domi18n.Int("min", 1),
			domi18n.Uint64("max", fsm.MaxTransferChunkBytes),
		)
	}
	var releaseSlot bool
	var transferID security.OperationID
	out, err := runAuthorizedHandleVal(ctx, s, req.CallBase, hop, req.Handle, "write_chunk", security.RiskSafe, func(
		hCtx context.Context,
		_ gate.Authorized[security.CapTransfer],
		sess *xfrstream.ManagedSession,
		emitter *xfrcore.Emitter,
	) (WriteTransferChunkResult, error) {
		transferID = sess.Meta().TransferID()
		var res WriteTransferChunkResult
		var fErr error
		res, releaseSlot, fErr = xfrstream.WriteUploadChunk(hCtx, s.streamEnv(), sess, emitter, req.Handle.Binding(), req.Offset, req.Data)
		return res, fErr
	})
	if releaseSlot {
		s.dropActiveHandle(transferID, req.Handle, true)
	}
	return out, err
}
func (s *Service) PullTransferChunk(ctx context.Context, req PullTransferChunkRequest) (PullTransferChunkResult, error) {
	defer closeStream(req.OperationStream)
	hop, err := s.validateHandleCall(ctx, req.CallBase, req.Handle)
	if err != nil {
		return PullTransferChunkResult{}, err
	}
	if s.scopedFS == nil {
		return PullTransferChunkResult{}, ErrScopedFSUnavailable
	}
	maxChunk := cmp.Or(req.MaxChunkBytes, uint64(s.defaultChunkSize))
	if maxChunk == 0 || maxChunk > fsm.MaxTransferChunkBytes {
		return PullTransferChunkResult{}, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "MaxChunkBytes"),
			domi18n.Uint64("value", maxChunk),
			domi18n.Int("min", 1),
			domi18n.Uint64("max", fsm.MaxTransferChunkBytes),
		)
	}
	var releaseSlot bool
	var transferID security.OperationID
	out, err := runAuthorizedHandleVal(ctx, s, req.CallBase, hop, req.Handle, "pull_chunk", security.RiskSafe, func(
		hCtx context.Context,
		_ gate.Authorized[security.CapTransfer],
		sess *xfrstream.ManagedSession,
		emitter *xfrcore.Emitter,
	) (PullTransferChunkResult, error) {
		transferID = sess.Meta().TransferID()
		var res PullTransferChunkResult
		var fErr error
		res, releaseSlot, fErr = xfrstream.PullDownloadChunk(hCtx, s.streamEnv(), sess, emitter, maxChunk, req.Handle.Binding())
		return res, fErr
	})
	if releaseSlot {
		s.dropActiveHandle(transferID, req.Handle, true)
	}
	return out, err
}
