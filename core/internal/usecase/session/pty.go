package session

import (
	"context"
	"strconv"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

// OpenPTYRequest / PTYReadRequest / PTYReadResult / PTYStatus 重导出持久 PTY 强类型请求与结果快照。
type (
	OpenPTYRequest = sessapi.OpenPTYRequest
	PTYReadRequest = sessapi.PTYReadRequest
	PTYReadResult  = sessapi.PTYReadResult
	PTYStatus      = sessapi.PTYStatus
)

type ptyResource interface {
	pool.ManagedResource
	read(ctx context.Context, maxBytes int, wait bool) (PTYReadResult, error)
	write(ctx context.Context, data []byte) (int, error)
	resize(ctx context.Context, sz ports.TerminalSize) error
	signal(ctx context.Context, sig string) error
}

// managedPTYAdapter 将 sessrt.ManagedPTY 适配为连接池托管资源接口（ptyResource / snapshotResource）。
type managedPTYAdapter struct {
	inner *sessrt.ManagedPTY
}

func (a *managedPTYAdapter) IsValid() bool { return a != nil && a.inner.IsValid() }
func (a *managedPTYAdapter) Close() error {
	if a == nil {
		return nil
	}
	return a.inner.Close()
}
func (a *managedPTYAdapter) read(ctx context.Context, maxBytes int, wait bool) (PTYReadResult, error) {
	snap, err := a.inner.Read(ctx, maxBytes, wait)
	if err != nil {
		return sessplan.ZeroVal[PTYReadResult](), err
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

// OpenPTY 在连接池世代 SlotMap 上创建跨请求持久 PTY 会话并返回强类型 ManagedHandle[plan.KindPTY]：
// 严格遵循 gate.WithAuthorized[security.CapExecute] 包裹 pool.WithLease 与 pool.RegisterLeaseHandleWith。
func (s *Service) OpenPTY(ctx context.Context, req OpenPTYRequest) (plan.ManagedHandle[plan.KindPTY], error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); err != nil {
		return sessplan.ZeroVal[plan.ManagedHandle[plan.KindPTY]](), err
	}
	targetHop, nodeID, ptyReq, maxBuf, err := sessrt.PrepareOpenPTY(req.Plan, req.NodeID, req.Term, req.Size, req.MaxBufferBytes, s.cfg.Env)
	if err != nil {
		return sessplan.ZeroVal[plan.ManagedHandle[plan.KindPTY]](), err
	}
	gateReq, err := sessplan.BuildGateReq[security.CapExecute](sessplan.GateReqInput{
		Plan: req.Plan, TargetHop: targetHop, NodeID: nodeID, Action: "pty_open",
		Summary:  "open persistent PTY on " + nodeID + " (" + ptyReq.Term() + ")",
		Risk:     security.RiskModerate.Join(req.Risk.OrElse(security.RiskSafe)),
		Params:   map[string]string{"user": targetHop.Username().String(), "term": ptyReq.Term(), "cols": strconv.FormatUint(uint64(ptyReq.Size().Cols()), 10), "rows": strconv.FormatUint(uint64(ptyReq.Size().Rows()), 10)},
		Approval: req.Approval, Stream: req.OperationStream,
	})
	if err != nil {
		return sessplan.ZeroVal[plan.ManagedHandle[plan.KindPTY]](), err
	}
	sendEnv := sessplan.FilterSendEnv(targetHop, s.cfg.Env)
	return registerAuthorizedHandle[security.CapExecute, plan.KindPTY](ctx, s, req.Plan, nodeID, "pty_open", gateReq, req.OperationStream,
		func(leaseCtx, revokeCtx context.Context, conn ports.TransportConn) (*managedPTYAdapter, error) {
			mp, mErr := sessrt.StartManagedPTY(leaseCtx, revokeCtx, conn, ptyReq, sendEnv, maxBuf)
			if mErr != nil {
				return nil, mErr
			}
			return &managedPTYAdapter{inner: mp}, nil
		})
}

// ReadPTY / WritePTY / ResizePTY / SignalPTY / InspectPTY / ClosePTY 提供跨请求持久 PTY 句柄操作（陈旧世代/吊销/熔断均失败关闭）。
func (s *Service) ReadPTY(ctx context.Context, req PTYReadRequest) (res PTYReadResult, err error) {
	if err = s.validateActiveHandleOp(ctx, req.Handle.IsValid()); err != nil {
		return res, err
	}
	if req.MaxBytes < 0 {
		return res, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "MaxBytes"))
	}
	if req.MaxBytes == 0 {
		req.MaxBytes = sessplan.DefaultPTYReadBytes
	}
	return res, pool.WithManagedHandle[plan.KindPTY, ptyResource](ctx, s.cfg.Pool, req.Handle, func(hCtx context.Context, pty ptyResource) error {
		res, err = pty.read(hCtx, req.MaxBytes, req.Wait)
		return err
	})
}

func (s *Service) WritePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], data []byte) (n int, err error) {
	if err = s.validateActiveHandleOp(ctx, handle.IsValid()); err != nil {
		return 0, err
	}
	return n, pool.WithManagedHandle[plan.KindPTY, ptyResource](ctx, s.cfg.Pool, handle, func(hCtx context.Context, pty ptyResource) error {
		n, err = pty.write(hCtx, data)
		return err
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
