package session

import (
	"bytes"
	"context"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

// OpenPTYRequest 描述在连接池世代 SlotMap 上创建跨请求持久 PTY 会话的强类型输入（ADR-009 / P3-T2）。
type OpenPTYRequest struct {
	Plan            plan.SealedConnectionPlan
	NodeID, Term    string
	Size            algebraic.Option[ports.TerminalSize]
	MaxBufferBytes  int
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// PTYReadRequest 描述从指定世代 PTY 句柄读取缓冲输出的请求参数。
type PTYReadRequest struct {
	Handle   plan.ManagedHandle[plan.KindPTY]
	MaxBytes int  // 0 默认 64 KiB
	Wait     bool // true 时事件驱动等待新输出、EOF 或取消/吊销
}

// PTYReadResult 封装单次 ReadPTY 的不可变输出快照；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type PTYReadResult struct {
	data         []byte
	eof, valid   bool
	droppedBytes uint64
}

func (r PTYReadResult) IsValid() bool        { return r.valid }
func (r PTYReadResult) IsZero() bool         { return !r.valid }
func (r PTYReadResult) Data() []byte         { return bytes.Clone(r.data) }
func (r PTYReadResult) EOF() bool            { return r.valid && r.eof }
func (r PTYReadResult) DroppedBytes() uint64 { return r.droppedBytes }

// PTYStatus 表示持久 PTY 句柄的不可变只读状态快照；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type PTYStatus struct {
	handleStatus     pool.HandleStatus
	term             string
	size             ports.TerminalSize
	bufferedBytes    int
	droppedBytes     uint64
	eof, active, val bool
}

func (st PTYStatus) IsValid() bool                   { return st.val && st.handleStatus.IsValid() }
func (st PTYStatus) IsZero() bool                    { return !st.IsValid() }
func (st PTYStatus) HandleStatus() pool.HandleStatus { return st.handleStatus }
func (st PTYStatus) Term() string                    { return st.term }
func (st PTYStatus) Size() ports.TerminalSize        { return st.size }
func (st PTYStatus) BufferedBytes() int              { return st.bufferedBytes }
func (st PTYStatus) DroppedBytes() uint64            { return st.droppedBytes }
func (st PTYStatus) EOF() bool                       { return st.val && st.eof }
func (st PTYStatus) Active() bool                    { return st.IsValid() && st.active }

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
		return PTYReadResult{}, err
	}
	return PTYReadResult{data: snap.Data, eof: snap.EOF, droppedBytes: snap.DroppedBytes, valid: true}, nil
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
	return PTYStatus{
		handleStatus: hs, term: st.Term, size: st.Size, bufferedBytes: st.BufferedBytes,
		droppedBytes: st.DroppedBytes, eof: st.EOF, active: st.Active, val: true,
	}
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
