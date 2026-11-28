package engine

import (
	"context"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
)

// WithPendingEnrollment 在同步借用闭包内驱动首连「先验证后入库」暂存租约（RFC §3.6.3 #5），退出后自动清理独占暂存凭据。
//
//xops:syncclosure
//xops:borrowed
func (e *Engine) WithPendingEnrollment(ctx context.Context, req PendingEnrollmentRequest, fn func(ctx context.Context, lease *PendingEnrollmentLease) error) (PendingEnrollmentResult, error) {
	defer closeStreamIfNonNil(req.OperationStream)
	if fn == nil {
		return zeroVal[PendingEnrollmentResult](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonNilCallback)
	}
	return runOp(e, ctx, func(c context.Context) (PendingEnrollmentResult, error) {
		return e.inventory.WithPendingEnrollment(c, req, func(lCtx context.Context, lease *PendingEnrollmentLease) error { return fn(lCtx, lease) })
	})
}

// ResolvePendingEnrollmentTarget 基于活跃首连暂存租约的未落盘资产快照编译多跳连接计划（零写盘）。
func (e *Engine) ResolvePendingEnrollmentTarget(ctx context.Context,
	//xops:borrowed
	lease *PendingEnrollmentLease,
	cliOpts option.OptionLayer,
) (ResolvedTarget, error) {
	return runOp(e, ctx, func(c context.Context) (ResolvedTarget, error) {
		return e.inventory.ResolvePendingEnrollmentTarget(c, lease, cliOpts)
	})
}

// ProbePendingEnrollmentTarget 经 gate.WithAuthorized[CapInspect] 包裹 pool.WithLease 对未落盘暂存目标执行真实建连握手，
// 并返回经 HostTrustObserver 核验的真实服务端主机密钥指纹（INV-F2 零伪造闭环）。
func (e *Engine) ProbePendingEnrollmentTarget(ctx context.Context,
	//xops:borrowed
	lease *PendingEnrollmentLease,
	req ProbePendingEnrollmentRequest,
) (inventory.KeyFingerprint, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (inventory.KeyFingerprint, error) {
		return e.probePendingEnrollment(c, lease, req)
	})
}

// probePendingEnrollment 在 core/engine 门面层独占执行首连暂存探测的能力门控与连接池嵌套编排（ADR-008 / ADR-009）：
// gate.WithAuthorized[CapInspect] 严格外包 pool.WithLease，从 HostTrustObserver 读回真实握手服务端指纹。
func (e *Engine) probePendingEnrollment(ctx context.Context,
	//xops:borrowed
	lease *PendingEnrollmentLease,
	req ProbePendingEnrollmentRequest,
) (zeroFP inventory.KeyFingerprint, err error) {
	if r, ok := req.Risk.Get(); ok && !r.IsValid() {
		return zeroFP, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Risk"))
	}
	if e.hostTrustObs == nil {
		return zeroFP, domi18n.EF(ErrUnsupported, domi18n.KeyEngineHostKeyObserverUnsup)
	}
	res, err := e.inventory.ResolvePendingEnrollmentTarget(ctx, lease, req.CLIOptions)
	if err != nil {
		return zeroFP, err
	}
	targetHop, ok := res.Plan().Target()
	if !ok {
		return zeroFP, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "pending_connection_plan"))
	}
	ep := targetHop.Endpoint()
	gateReq, err := uccred.BuildGateRequest[security.CapInspect](
		security.CapabilityInspect, "inventory", "probe_pending_enrollment", res.NodeID(),
		map[string]string{"endpoint": ep.String(), "plan_digest": res.Plan().PlanDigest().String()},
		req.Risk.OrElse(security.RiskSafe), "probe pending enrollment "+res.NodeID(), req.Approval, req.OperationStream,
	)
	if err != nil {
		return zeroFP, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var verified inventory.KeyFingerprint
	err = gate.WithAuthorized[security.CapInspect](ctx, e.gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		return e.pool.WithLease(authCtx, res.Plan(), func(context.Context, *pool.Lease) error {
			fp, found := e.hostTrustObs.Lookup(ep)
			if !found {
				return domi18n.EF(ErrHostKeyUnknown, domi18n.KeyEngineHostKeyUnobs, domi18n.BoundStr("endpoint", ep.String()))
			}
			verified = fp
			return nil
		})
	})
	return verified, err
}
