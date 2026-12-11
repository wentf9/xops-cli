package session

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	StartForwardRequest = sessapi.StartForwardRequest
	ForwardInfo         = sessapi.ForwardInfo
	ForwardStatus       = sessapi.ForwardStatus
)

type forwardResource interface {
	pool.ManagedResource
	view() ports.ForwardHandle
}

type managedForwardAdapter struct {
	inner *sessrt.ManagedForward
}

func (a *managedForwardAdapter) IsValid() bool { return a != nil && a.inner.IsValid() }
func (a *managedForwardAdapter) Close() error {
	if a == nil {
		return nil
	}
	return a.inner.Close()
}
func (a *managedForwardAdapter) view() ports.ForwardHandle { return a.inner.Handle() }
func (a *managedForwardAdapter) snapshot(hs pool.HandleStatus) ForwardStatus {
	return sessapi.NewForwardStatus(hs, a.inner.Spec(), a.inner.BoundAddr(), hs.Active() && a.inner.IsActive(), a.inner.Err())
}

func (s *Service) StartForward(ctx context.Context, req StartForwardRequest) (ForwardInfo, error) {
	info, _, err := s.startForwardTracked(ctx, req)
	return info, err
}

func (s *Service) startForwardTracked(ctx context.Context, req StartForwardRequest) (ForwardInfo, bool, error) {
	defer sessplan.CloseStream(req.OperationStream)
	zero := algebraic.Zero[ForwardInfo]()
	bindOpts, err := s.validateStartForwardCall(ctx, req)
	if err != nil {
		return zero, false, err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return zero, false, err
	}
	gateReq, err := sessplan.BuildGateReq[security.CapTunnel](sessplan.GateReqInput{
		Plan: req.Plan, TargetHop: targetHop, NodeID: nodeID, Action: "forward_start",
		Summary: formatForwardSummary(req.Spec, nodeID),
		Risk:    sessplan.DefaultForwardRisk(req.Spec, bindOpts).Join(req.Risk.OrElse(security.RiskSafe)), Params: sessplan.BuildForwardBindingParams(req.Spec, targetHop, bindOpts),
		Approver: req.Approver, Stream: req.OperationStream,
	})
	if err != nil {
		return zero, false, err
	}
	var mfRef *sessrt.ManagedForward
	var enteredLease bool
	h, err := registerAuthorizedHandle[security.CapTunnel, plan.KindTunnel](ctx, s, req.Plan, nodeID, "forward_start", gateReq, req.OperationStream,
		func(leaseCtx, revokeCtx context.Context, conn ports.TransportConn, _ gate.AuthorizedBaseline) (*managedForwardAdapter, error) {
			enteredLease = true
			mf, sErr := sessrt.StartManagedForward(leaseCtx, revokeCtx, s.cfg.Forwarder, conn, req.Spec, bindOpts)
			if sErr != nil {
				return nil, sErr
			}
			mfRef = mf
			return &managedForwardAdapter{inner: mf}, nil
		})
	if err != nil {
		return zero, enteredLease, err
	}
	return sessapi.NewForwardInfo(h, req.Spec, mfRef.BoundAddr(), mfRef.Done(), mfRef.Err), true, nil
}

func (s *Service) validateStartForwardCall(ctx context.Context, req StartForwardRequest) (ports.ForwardBindOptions, error) {
	if err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); err != nil {
		return algebraic.Zero[ports.ForwardBindOptions](), err
	}
	return sessplan.ValidateForwardSpecAndBindOpts(req.Spec, req.BindOptions, s.cfg.Forwarder != nil)
}

func formatForwardSummary(spec ports.ForwardSpec, nodeID string) string {
	dir := spec.Direction().String()
	bindAddr := spec.BindAddr()
	if targetAddr := spec.TargetAddr(); targetAddr != "" {
		return "forward " + dir + " " + bindAddr + " -> " + targetAddr + " on " + nodeID
	}
	return "forward " + dir + " " + bindAddr + " on " + nodeID
}

func (s *Service) InspectForward(ctx context.Context, handle plan.ManagedHandle[plan.KindTunnel]) (ForwardStatus, error) {
	return inspectManagedHandle[plan.KindTunnel, ForwardStatus](ctx, s, handle)
}

//xops:syncclosure
//xops:borrowed
func (s *Service) WithForwardHandle(ctx context.Context, handle plan.ManagedHandle[plan.KindTunnel], fn func(ctx context.Context, fh ports.ForwardHandle) error) error {
	if err := s.validateActiveHandleOp(ctx, handle.IsValid()); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return pool.WithManagedHandle[plan.KindTunnel, forwardResource](ctx, s.cfg.Pool, handle, func(hCtx context.Context, mf forwardResource) error { return fn(hCtx, mf.view()) })
}
func (s *Service) StopForward(ctx context.Context, handle plan.ManagedHandle[plan.KindTunnel]) error {
	return releaseManagedHandle[plan.KindTunnel](ctx, s, handle)
}
