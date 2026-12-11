package session

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sesspriv"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	OpenPTYRequest = sessapi.OpenPTYRequest
	PTYReadRequest = sessapi.PTYReadRequest
	PTYReadResult  = sessapi.PTYReadResult
	PTYStatus      = sessapi.PTYStatus
)

type ptyResource interface {
	pool.ManagedResource
	baseline() gate.AuthorizedBaseline
	read(ctx context.Context, maxBytes int, wait bool) (PTYReadResult, error)
	write(ctx context.Context, data []byte) (int, error)
	resize(ctx context.Context, sz ports.TerminalSize) error
	signal(ctx context.Context, sig string) error
}

type managedPTYAdapter struct {
	inner *sessrt.ManagedPTY
	base  gate.AuthorizedBaseline
}

func (a *managedPTYAdapter) IsValid() bool { return a != nil && a.inner.IsValid() }
func (a *managedPTYAdapter) baseline() gate.AuthorizedBaseline {
	if a == nil {
		return algebraic.Zero[gate.AuthorizedBaseline]()
	}
	return a.base
}
func (a *managedPTYAdapter) Close() error {
	if a == nil {
		return nil
	}
	return a.inner.Close()
}
func (a *managedPTYAdapter) read(ctx context.Context, maxBytes int, wait bool) (PTYReadResult, error) {
	snap, err := a.inner.Read(ctx, maxBytes, wait)
	if err != nil {
		return algebraic.Zero[PTYReadResult](), err
	}
	return sessapi.NewPTYReadResult(snap.Data, snap.EOF, snap.DroppedBytes), nil
}
func (a *managedPTYAdapter) write(ctx context.Context, data []byte) (int, error) {
	return a.inner.Write(ctx, data)
}
func (a *managedPTYAdapter) resize(ctx context.Context, sz ports.TerminalSize) error {
	return a.inner.Resize(ctx, sz)
}
func (a *managedPTYAdapter) signal(ctx context.Context, sig string) error {
	return a.inner.Signal(ctx, sig)
}
func (a *managedPTYAdapter) snapshot(hs pool.HandleStatus) PTYStatus {
	st := a.inner.StateSnapshot(hs.Active())
	return sessapi.NewPTYStatus(hs, st.Term, st.Size, st.BufferedBytes, st.DroppedBytes, st.EOF, st.Active)
}

func (s *Service) OpenPTY(ctx context.Context, req OpenPTYRequest) (plan.ManagedHandle[plan.KindPTY], error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); err != nil {
		return algebraic.Zero[plan.ManagedHandle[plan.KindPTY]](), err
	}
	targetHop, nodeID, ptyReq, maxBuf, err := sessrt.PrepareOpenPTY(req.Plan, req.NodeID, req.Term, req.Size, req.MaxBufferBytes, s.cfg.Env)
	if err != nil {
		return algebraic.Zero[plan.ManagedHandle[plan.KindPTY]](), err
	}
	gateReq, err := sesspriv.BuildOpenPTYGateReq(req.Plan, targetHop, nodeID, ptyReq, req.Risk, req.Approver, req.OperationStream)
	if err != nil {
		return algebraic.Zero[plan.ManagedHandle[plan.KindPTY]](), err
	}
	sendEnv := sessplan.FilterSendEnv(targetHop, s.cfg.Env)
	return registerAuthorizedHandle[security.CapExecute, plan.KindPTY](ctx, s, req.Plan, nodeID, "pty_open", gateReq, req.OperationStream,
		func(leaseCtx, revokeCtx context.Context, conn ports.TransportConn, baseline gate.AuthorizedBaseline) (*managedPTYAdapter, error) {
			mp, mErr := sessrt.StartManagedPTY(leaseCtx, revokeCtx, conn, ptyReq, sendEnv, maxBuf)
			if mErr != nil {
				return nil, mErr
			}
			return &managedPTYAdapter{inner: mp, base: baseline}, nil
		})
}

func (s *Service) ReadPTY(ctx context.Context, req PTYReadRequest) (res PTYReadResult, err error) {
	if err = s.validateActiveHandleOp(ctx, req.Handle.IsValid()); err != nil {
		return res, err
	}
	maxBytes, err := sesspriv.NormalizePTYReadMaxBytes(req.MaxBytes)
	if err != nil {
		return res, err
	}
	return res, pool.WithManagedHandle[plan.KindPTY, ptyResource](ctx, s.cfg.Pool, req.Handle, func(hCtx context.Context, pty ptyResource) error {
		res, err = pty.read(hCtx, maxBytes, req.Wait)
		return err
	})
}
func (s *Service) WritePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], data []byte) (int, error) {
	if err := s.validateActiveHandleOp(ctx, handle.IsValid()); err != nil {
		return 0, err
	}
	var base gate.AuthorizedBaseline
	if err := pool.WithManagedHandle[plan.KindPTY, ptyResource](ctx, s.cfg.Pool, handle, func(_ context.Context, pty ptyResource) error { base = pty.baseline(); return nil }); err != nil {
		return 0, err
	}
	return sesspriv.RunAuditedPTYWrite(ctx, s.cfg.Gate, base, handle.String(), data, func(subCtx context.Context) (n int, err error) {
		return n, pool.WithManagedHandle[plan.KindPTY, ptyResource](subCtx, s.cfg.Pool, handle, func(hCtx context.Context, pty ptyResource) error { n, err = pty.write(hCtx, data); return err })
	})
}
func (s *Service) ResizePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], size ports.TerminalSize) error {
	if err := s.validateActiveHandleOp(ctx, handle.IsValid()); err != nil {
		return err
	}
	if !size.IsValid() {
		return domi18n.WrapSentinel(ErrInvalidRequest, ports.ErrInvalidTTYSize)
	}
	return pool.WithManagedHandle[plan.KindPTY, ptyResource](ctx, s.cfg.Pool, handle, func(hCtx context.Context, pty ptyResource) error { return pty.resize(hCtx, size) })
}
func (s *Service) SignalPTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], sig string) error {
	if err := s.validateActiveHandleOp(ctx, handle.IsValid()); err != nil {
		return err
	}
	if sig == "" {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "Signal"))
	}
	return pool.WithManagedHandle[plan.KindPTY, ptyResource](ctx, s.cfg.Pool, handle, func(hCtx context.Context, pty ptyResource) error { return pty.signal(hCtx, sig) })
}
func (s *Service) InspectPTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY]) (PTYStatus, error) {
	return inspectManagedHandle[plan.KindPTY, PTYStatus](ctx, s, handle)
}
func (s *Service) ClosePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY]) error {
	return releaseManagedHandle[plan.KindPTY](ctx, s, handle)
}
