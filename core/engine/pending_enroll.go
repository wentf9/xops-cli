package engine

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
)

//xops:syncclosure
//xops:borrowed
func (f *InventoryFacade) WithPendingEnrollment(ctx context.Context, req PendingEnrollmentRequest, fn func(ctx context.Context, lease *PendingEnrollmentLease) error) (PendingEnrollmentResult, error) {
	defer closeStreamIfNonNil(req.OperationStream)
	e := f.engine()
	if e == nil || !e.initialized {
		return algebraic.Zero[PendingEnrollmentResult](), ErrEngineNotInitialized
	}
	if fn == nil {
		return algebraic.Zero[PendingEnrollmentResult](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonNilCallback)
	}
	return runOp(e, ctx, func(c context.Context) (PendingEnrollmentResult, error) {
		return e.inventory.WithPendingEnrollment(c, req, func(lCtx context.Context, lease *PendingEnrollmentLease) error { return fn(lCtx, lease) })
	})
}

func (f *InventoryFacade) ResolvePendingEnrollmentTarget(ctx context.Context,
	//xops:borrowed
	lease *PendingEnrollmentLease,
	cliOpts option.OptionLayer,
) (ResolvedTarget, error) {
	e := f.engine()
	return runOp(e, ctx, func(c context.Context) (ResolvedTarget, error) {
		return e.inventory.ResolvePendingEnrollmentTarget(c, lease, cliOpts)
	})
}

func (f *InventoryFacade) ProbePendingEnrollmentTarget(ctx context.Context,
	//xops:borrowed
	lease *PendingEnrollmentLease,
	req ProbePendingEnrollmentRequest,
) (inventory.KeyFingerprint, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (inventory.KeyFingerprint, error) {
		return e.probePendingEnrollment(c, lease, req)
	})
}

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
	if uErr := e.ensureTargetVaultsUnlockedInteractive(ctx, res, false, req.Approver); uErr != nil {
		return zeroFP, uErr
	}
	targetHop, ok := res.Plan().Target()
	if !ok {
		return zeroFP, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "pending_connection_plan"))
	}
	ep := targetHop.Endpoint()
	gateReq, err := uccred.BuildGateRequest[security.CapInspect](
		security.CapabilityInspect, "inventory", "probe_pending_enrollment", res.NodeID(),
		map[string]string{"endpoint": ep.String(), "plan_digest": res.Plan().PlanDigest().String()},
		req.Risk.OrElse(security.RiskSafe), "probe pending enrollment "+res.NodeID(), req.Approver, req.OperationStream,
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
