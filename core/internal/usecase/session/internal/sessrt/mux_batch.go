package sessrt

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// ExecuteBatchMuxItems 在已获批 CapTunnel 授权闭包内按确定性顺序逐条执行批量 ControlMaster forward/cancel 控制项，
// 每条提交与 ExitOnForwardFailure 触发的 LIFO 回滚均独立经 auth.WithSubAudit 记录逐条审计（ADR-019 D2）。
func ExecuteBatchMuxItems(
	authCtx context.Context,
	muxPort ports.MuxSocketPort,
	//xops:borrowed
	auth gate.Authorized[security.CapTunnel],
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID string,
	sockPath pathalg.LocalSourcePath,
	action ports.MuxControlAction,
	specs []ports.ForwardSpec,
	exitOnFailure bool,
) (ports.MuxControlResponse, error) {
	committed := make([]ports.ForwardSpec, 0, len(specs))
	var lastResp ports.MuxControlResponse
	var partialErrs []error
	for i, sp := range specs {
		resp, itemErr := runAuditedMuxItem(authCtx, muxPort, auth, connPlan, targetHop, nodeID, sockPath, action, "mux_"+action.String()+"_item", i, sp)
		if itemErr == nil {
			committed = append(committed, sp)
			lastResp = resp
			continue
		}
		if action == ports.MuxActionForward && exitOnFailure {
			rbErr := rollbackBatchMuxForwards(authCtx, muxPort, auth, connPlan, targetHop, nodeID, sockPath, committed)
			return sessplan.ZeroVal[ports.MuxControlResponse](), errors.Join(itemErr, rbErr)
		}
		if gate.IsGateError(itemErr) || authCtx.Err() != nil {
			return lastResp, itemErr
		}
		partialErrs = append(partialErrs, itemErr)
	}
	return lastResp, errors.Join(partialErrs...)
}

func rollbackBatchMuxForwards(
	authCtx context.Context,
	muxPort ports.MuxSocketPort,
	auth gate.Authorized[security.CapTunnel],
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID string,
	sockPath pathalg.LocalSourcePath,
	committed []ports.ForwardSpec,
) error {
	cleanCtx := context.WithoutCancel(authCtx)
	var errs []error
	for i := len(committed) - 1; i >= 0; i-- {
		_, rbErr := runAuditedMuxItem(cleanCtx, muxPort, auth, connPlan, targetHop, nodeID, sockPath, ports.MuxActionCancel, "mux_forward_rollback_item", i, committed[i])
		if rbErr != nil {
			errs = append(errs, rbErr)
		}
	}
	return errors.Join(errs...)
}

func runAuditedMuxItem(
	ctx context.Context,
	muxPort ports.MuxSocketPort,
	auth gate.Authorized[security.CapTunnel],
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID string,
	sockPath pathalg.LocalSourcePath,
	wireAction ports.MuxControlAction,
	auditAction string,
	idx int,
	spec ports.ForwardSpec,
) (ports.MuxControlResponse, error) {
	binding, err := sessplan.BuildBatchMuxItemBinding(connPlan, targetHop, nodeID, sockPath, wireAction, auditAction, idx, spec)
	if err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	var resp ports.MuxControlResponse
	subErr := auth.WithSubAudit(ctx, binding, auditAction, func(subCtx context.Context) error {
		muxReq, mErr := ports.NewMuxControlRequest(wireAction, sockPath, algebraic.Some(spec))
		if mErr != nil {
			return domi18n.WrapSentinel(sessplan.ErrInvalidRequest, mErr)
		}
		r, cErr := muxPort.Control(subCtx, muxReq)
		if cErr != nil || !r.IsValid() {
			return sessplan.FirstNonNilErr(cErr, sessplan.ErrMuxMasterUnavailable)
		}
		resp = r
		return nil
	})
	return resp, subErr
}
