package transfer

import (
	"context"
	"errors"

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

func (s *Service) streamEnv() xfrstream.Env {
	return xfrstream.Env{
		ScopedFS:         s.scopedFS,
		Journals:         s.journals,
		StrictPaths:      s.strictPaths(),
		DefaultChunkSize: s.defaultChunkSize,
		EmitDiag:         s.emitDiagnostic,
	}
}

func (s *Service) CommitTransfer(ctx context.Context, req CommitTransferRequest) (CommitTransferResult, error) {
	return runReleasableHandleVal(ctx, s, req.CallBase, req.Handle, "commit", func(
		hCtx context.Context,
		auth gate.Authorized[security.CapTransfer],
		sess *xfrstream.ManagedSession,
		emitter *xfrcore.Emitter,
	) (CommitTransferResult, bool, error) {
		return xfrstream.DriveCommit(hCtx, s.streamEnv(), auth, sess, emitter, req.Handle.Binding())
	})
}
func (s *Service) AbortTransfer(ctx context.Context, req AbortTransferRequest) error {
	_, err := runReleasableHandleVal(ctx, s, req.CallBase, req.Handle, "abort", func(
		hCtx context.Context,
		_ gate.Authorized[security.CapTransfer],
		sess *xfrstream.ManagedSession,
		emitter *xfrcore.Emitter,
	) (struct{}, bool, error) {
		release, aErr := xfrstream.AbortSession(hCtx, s.streamEnv(), sess, emitter, req.Reason)
		return struct{}{}, release, aErr
	})
	return err
}

//xops:syncclosure
func runReleasableHandleVal[T any](
	ctx context.Context,
	s *Service,
	base CallBase,
	handle plan.ManagedHandle[plan.KindTransfer],
	action string,
	fn func(context.Context, gate.Authorized[security.CapTransfer], *xfrstream.ManagedSession, *xfrcore.Emitter) (T, bool, error),
) (T, error) {
	defer closeStream(base.OperationStream)
	hop, err := s.validateHandleCall(ctx, base, handle)
	if err != nil {
		return algebraic.Zero[T](), err
	}
	var releaseSlot bool
	var transferID security.OperationID
	out, err := runAuthorizedHandleVal(ctx, s, base, hop, handle, action, security.RiskSafe, func(
		hCtx context.Context,
		auth gate.Authorized[security.CapTransfer],
		sess *xfrstream.ManagedSession,
		emitter *xfrcore.Emitter,
	) (res T, fErr error) {
		transferID = sess.Meta().TransferID()
		res, releaseSlot, fErr = fn(hCtx, auth, sess, emitter)
		return res, fErr
	})
	if releaseSlot {
		s.dropActiveHandle(transferID, handle, true)
	}
	return out, err
}

func (s *Service) InspectTransfer(ctx context.Context, req InspectTransferRequest) (TransferStatusSnapshot, error) {
	defer closeStream(req.OperationStream)
	hop, err := s.validateInspectCall(ctx, req)
	if err != nil {
		return TransferStatusSnapshot{}, err
	}
	spec := authOpSpec{
		base:        req.CallBase,
		targetHop:   hop,
		tool:        "transfer",
		action:      "inspect",
		params:      map[string]string{"transfer_id": req.TransferID.String()},
		defaultRisk: security.RiskSafe,
		summary:     "transfer inspect " + req.TransferID.String(),
	}
	return runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer], _ *xfrcore.Emitter) (TransferStatusSnapshot, error) {
		return s.inspectAuthorizedTransfer(authCtx, auth, req)
	})
}

func (s *Service) validateInspectCall(ctx context.Context, req InspectTransferRequest) (plan.HopSpec, error) {
	hop, err := s.validateBaseCall(ctx, req.CallBase)
	if err != nil {
		return algebraic.Zero[plan.HopSpec](), err
	}
	if !req.TransferID.IsValid() {
		return algebraic.Zero[plan.HopSpec](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TransferID"))
	}
	if h, ok := req.Handle.Get(); ok {
		if !h.IsValid() {
			return algebraic.Zero[plan.HopSpec](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ManagedHandle"))
		}
		if !h.MatchesPlan(req.Plan.PlanDigest()) {
			return algebraic.Zero[plan.HopSpec](), domi18n.WrapSentinel(ErrTransferHandleMismatch, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ManagedHandle")))
		}
	}
	return hop, nil
}

func (s *Service) inspectAuthorizedTransfer(ctx context.Context, auth gate.Authorized[security.CapTransfer], req InspectTransferRequest) (TransferStatusSnapshot, error) {
	handle, hasHandle := req.Handle.Get()
	var fence xfrcore.SessionFence
	if !hasHandle {
		if entry, ok := s.handles.Get(req.TransferID); ok {
			handle, fence, hasHandle = entry.Handle, entry.Fence, true
		}
	}
	if hasHandle {
		if !handle.MatchesPlan(req.Plan.PlanDigest()) {
			return TransferStatusSnapshot{}, domi18n.WrapSentinel(ErrTransferHandleMismatch, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ManagedHandle")))
		}
		var snap TransferStatusSnapshot
		err := pool.WithManagedHandle[plan.KindTransfer, *xfrstream.ManagedSession](ctx, s.pool, handle, func(hCtx context.Context, sess *xfrstream.ManagedSession) error {
			acquired := false
			lErr := sess.Mu().WithLock(hCtx, func() error {
				acquired = true
				var ok bool
				snap, ok = sess.SnapshotIfMatches(req.TransferID)
				if !ok {
					return ErrTransferHandleMismatch
				}
				return nil
			})
			if !acquired {
				return s.normalizeHandleLockErr(ctx, hCtx, lErr)
			}
			return lErr
		})
		if !s.isStaleHandleErr(err, ctx.Err() == nil) || req.Handle.IsSome() {
			return snap, err
		}
		if fErr := s.drainRevokedSessionForInspect(ctx, fence); fErr != nil {
			return TransferStatusSnapshot{}, fErr
		}
		s.handles.Drop(req.TransferID, handle)
	}
	if s.journals == nil {
		return TransferStatusSnapshot{}, ErrTransferNotFound
	}
	rec, err := s.recoverFromStore(ctx, req.TransferID, false)
	if errors.Is(err, ports.ErrNotFound) {
		return TransferStatusSnapshot{}, ErrTransferNotFound
	}
	if shouldReportUnknownRecovery(rec, err) {
		xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", xfrcore.ErrText(err))
	}
	if rec.State == nil || !rec.State.IsValid() {
		return TransferStatusSnapshot{}, err
	}
	off, chunks := xfrcore.TransferProgressOf(rec.State)
	return TransferStatusSnapshot{
		TransferID: req.TransferID,
		IsTerminal: rec.State.IsTerminal(),
		Meta:       fsm.TransferMetaOf(rec.State),
		StateKind:  rec.State.Kind(),
		Offset:     off,
		ChunkCount: chunks,
	}, err
}
func (s *Service) validateHandleCall(ctx context.Context, base CallBase, handle plan.ManagedHandle[plan.KindTransfer]) (hop plan.HopSpec, err error) {
	if hop, err = s.validateBaseCall(ctx, base); err != nil {
		return algebraic.Zero[plan.HopSpec](), err
	}
	if s.journals == nil {
		return algebraic.Zero[plan.HopSpec](), ErrJournalStoreUnavailable
	}
	if !handle.IsValid() {
		return algebraic.Zero[plan.HopSpec](), domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldValueInvalid,
			domi18n.Str("field", "ManagedHandle"),
		)
	}
	if !handle.MatchesPlan(base.Plan.PlanDigest()) {
		return algebraic.Zero[plan.HopSpec](), domi18n.WrapSentinel(
			ErrTransferHandleMismatch,
			domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ManagedHandle")),
		)
	}
	return hop, nil
}

//xops:syncclosure
func runAuthorizedHandleVal[T any](
	ctx context.Context,
	s *Service,
	base CallBase,
	hop plan.HopSpec,
	handle plan.ManagedHandle[plan.KindTransfer],
	action string,
	defaultRisk security.RiskLevel,
	fn func(context.Context, gate.Authorized[security.CapTransfer], *xfrstream.ManagedSession, *xfrcore.Emitter) (T, error),
) (T, error) {
	params, bParams := map[string]string{"handle_id": handle.ID().String()}, handle.Binding().Parameters()
	for _, k := range [...]string{"transfer_id", "direction", "target"} {
		if v := bParams[k]; v != "" {
			params[k] = v
		}
	}
	summaryID := params["transfer_id"]
	if summaryID == "" {
		summaryID = handle.ID().String()
	}
	spec := authOpSpec{
		base:        base,
		targetHop:   hop,
		tool:        "transfer",
		action:      action,
		params:      params,
		defaultRisk: defaultRisk,
		summary:     "transfer " + action + " " + summaryID,
	}
	return runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer], emitter *xfrcore.Emitter) (out T, err error) {
		return out, pool.WithManagedHandle[plan.KindTransfer, *xfrstream.ManagedSession](authCtx, s.pool, handle, func(hCtx context.Context, sess *xfrstream.ManagedSession) error {
			acquired := false
			lErr := sess.Mu().WithLock(hCtx, func() error {
				acquired = true
				out, err = fn(hCtx, auth, sess, emitter)
				return err
			})
			if !acquired {
				return s.normalizeHandleLockErr(authCtx, hCtx, lErr)
			}
			return lErr
		})
	})
}
