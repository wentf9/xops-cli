package transfer

import (
	"cmp"
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrsess"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Service) OpenSFTPSession(ctx context.Context, req OpenSFTPSessionRequest) (SFTPSessionLease, error) {
	defer closeStream(req.OperationStream)
	if err := s.checkReadyCtx(ctx); err != nil {
		return algebraic.Zero[SFTPSessionLease](), err
	}
	if s.disallowLocalFsOp || !req.ExplicitCLI {
		return algebraic.Zero[SFTPSessionLease](), domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "open_sftp_session"))
	}
	if req.SessionHandle.IsSome() {
		return algebraic.Zero[SFTPSessionLease](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SessionHandle"))
	}
	hop, e1 := s.validateBaseCall(ctx, req.CallBase)
	resolvedPriv, e2 := xfrcore.ResolveTransferPrivilege(s.privPorts(), req.Privilege)
	kaInterval, kaCount, e3 := xfrsess.ResolveKeepAlive(hop, req.KeepAliveInterval, req.KeepAliveCountMax)
	if err := cmp.Or(e1, e2, e3); err != nil {
		return algebraic.Zero[SFTPSessionLease](), err
	}
	nodeID := req.NodeID
	if nodeID == "" {
		nodeID = hop.NodeID()
	}
	spec := authOpSpec{
		base: req.CallBase, targetHop: hop, tool: "sftp", action: "open_session",
		defaultRisk: security.RiskSafe, summary: "sftp open_session " + nodeID,
	}
	var openedLease SFTPSessionLease
	lease, err := runAuthorizedVal[security.CapFileRead](ctx, s, spec, func(authCtx context.Context, auth gate.Authorized[security.CapFileRead], _ *xfrcore.Emitter) (SFTPSessionLease, error) {
		l, openErr := xfrsess.Open(authCtx, s.pool, s.privPorts(), s.clock, auth.Binding(), xfrsess.OpenParams{
			Plan: req.Plan, TargetHop: hop, NodeID: nodeID, Privilege: resolvedPriv,
			KeepAliveInterval: kaInterval, KeepAliveCountMax: kaCount,
			OnVerifiedSecret: xfrcore.BuildVerifiedPrivilegeCallback(s.verifiedPrivHook, nodeID, resolvedPriv.StreamReq.TargetUser()),
		})
		if openErr == nil {
			openedLease = l
		}
		return l, openErr
	})
	if err != nil {
		if openedLease.IsValid() {
			_ = pool.ReleaseHandle[plan.KindSession](s.pool, openedLease.Handle())
		}
		return algebraic.Zero[SFTPSessionLease](), err
	}
	return lease, nil
}

func (s *Service) CloseSFTPSession(ctx context.Context, handle SFTPSessionHandle) error {
	if s == nil || !s.valid {
		return ErrServiceNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if !handle.IsValid() {
		return pool.ErrInvalidHandle
	}
	_ = pool.WithManagedHandle[plan.KindSession, *xfrsess.SessionResource](
		context.WithoutCancel(ctx), s.pool, handle,
		func(_ context.Context, res *xfrsess.SessionResource) error {
			res.MarkClosed()
			return nil
		},
	)
	err := pool.ReleaseHandle[plan.KindSession](s.pool, handle)
	if errors.Is(err, pool.ErrHandleNotFound) {
		return nil
	}
	return err
}
