package session

import (
	"cmp"
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Service) runBatchMuxForwards(
	ctx context.Context,
	req MuxControlRequest,
	specs []ports.ForwardSpec,
	extra map[string]string,
	defaultRisk security.RiskLevel,
) (ports.MuxControlResponse, error) {
	targetHop, nodeID, sockPath, effMaster, err := s.prepareMuxOp(ctx, req.Target)
	if err != nil {
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	actionName := "mux_" + req.Action.String()
	effRisk := defaultRisk.Join(req.Target.Risk.OrElse(security.RiskSafe))
	gateReq, err := sessplan.BuildMuxGateReq[security.CapTunnel](req.Target.Plan, targetHop, nodeID, actionName, sockPath, effMaster, effRisk, extra, req.Target.Approver, req.Target.OperationStream)
	if err != nil {
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	var lastResp ports.MuxControlResponse
	var entered bool
	var emitter *sessplan.OperationEmitter
	startedAt := s.cfg.Clock.Now().UTC().Round(0)
	panicked := true
	var gateErr error
	defer func() {
		if entered {
			errToEmit := gateErr
			if panicked {
				errToEmit = gate.ErrOperationPanicked
			}
			emitter.EmitCompleted(ctx, startedAt, nil, errToEmit)
		}
	}()
	gateErr = gate.WithAuthorized[security.CapTunnel](ctx, s.cfg.Gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapTunnel]) error {
		entered, startedAt = true, s.cfg.Clock.Now().UTC().Round(0)
		emitter = sessplan.NewOperationEmitterFor(req.Target.OperationStream, s.cfg.Clock, auth.TraceID(), auth.OperationID(), nodeID, auth.Capability())
		emitter.EmitStarted(authCtx, actionName, req.Target.Plan.PlanDigest(), gateReq.ScopeSummary())
		var bErr error
		lastResp, bErr = sessrt.ExecuteBatchMuxItems(authCtx, s.cfg.MuxSocket, auth, req.Target.Plan, targetHop, nodeID, sockPath, req.Action, specs, req.ExitOnForwardFailure)
		return bErr
	})
	panicked = false
	if gateErr != nil {
		return lastResp, gateErr
	}
	if !lastResp.IsValid() {
		return algebraic.Zero[ports.MuxControlResponse](), ErrMuxMasterUnavailable
	}
	return lastResp, nil
}

//xops:syncclosure
func runMuxAuthorized[C security.Capability](
	ctx context.Context,
	s *Service,
	req MuxRequest,
	action string,
	defaultRisk security.RiskLevel,
	extra map[string]string,
	run func(authCtx context.Context, targetHop plan.HopSpec, nodeID string, sockPath pathalg.LocalSourcePath, effMaster option.ControlMasterMode) error,
) error {
	targetHop, nodeID, sockPath, effMaster, err := s.prepareMuxOp(ctx, req)
	if err != nil {
		return err
	}
	effRisk := defaultRisk.Join(req.Risk.OrElse(security.RiskSafe))
	gateReq, err := sessplan.BuildMuxGateReq[C](req.Plan, targetHop, nodeID, action, sockPath, effMaster, effRisk, extra, req.Approver, req.OperationStream)
	if err != nil {
		return err
	}
	_, _, gateErr := runAuthorized[C](ctx, s, req.Plan.PlanDigest(), nodeID, action, gateReq, req.OperationStream, false,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return nil, run(authCtx, targetHop, nodeID, sockPath, effMaster)
		})
	return gateErr
}

func runMuxControl[C security.Capability](
	ctx context.Context,
	s *Service,
	req MuxRequest,
	action string,
	defaultRisk security.RiskLevel,
	extra map[string]string,
	call func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error),
) (ports.MuxControlResponse, error) {
	var resp ports.MuxControlResponse
	if err := runMuxAuthorized[C](ctx, s, req, action, defaultRisk, extra, func(
		authCtx context.Context,
		_ plan.HopSpec,
		_ string,
		sockPath pathalg.LocalSourcePath,
		_ option.ControlMasterMode,
	) error {
		r, rErr := call(authCtx, sockPath)
		if rErr != nil || !r.IsValid() {
			return cmp.Or(rErr, ErrMuxMasterUnavailable)
		}
		resp = r
		return nil
	}); err != nil {
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	return resp, nil
}
