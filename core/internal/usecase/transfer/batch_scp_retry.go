package transfer

import (
	"cmp"
	"context"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrrelay"
	"github.com/wentf9/xops-cli/core/ports"
	"time"
)

type deferredSCPOutcome struct {
	res      BatchSCPNodeResult
	deferred xfrrelay.DeferredBatchTarget
	needDef  bool
}

func finishBatchSCPNode(
	ctx context.Context,
	guard *xfrrelay.BatchNodeStreamGuard,
	nodeID inventory.NodeID,
	upRes SCPUploadResult,
	runErr error,
) BatchSCPNodeResult {
	errMsg := ""
	if runErr != nil {
		errMsg = xfrcore.ErrText(runErr)
	}
	return BatchSCPNodeResult{
		NodeID:   nodeID,
		Result:   upRes,
		Duration: guard.Finish(ctx, runErr),
		Err:      runErr,
		ErrMsg:   errMsg,
	}
}

func (s *Service) tryDeferredBatchSCPNode(
	ctx context.Context,
	req BatchSCPUploadRequest,
	prep preparedBatchSCP,
	idx int,
	binding security.OperationBinding,
	traceID security.TraceID,
	opID security.OperationID,
) deferredSCPOutcome {
	t := prep.targets[idx]
	guard := xfrrelay.NewBatchNodeStreamGuard(ctx, s.clock, req.NodeStreams[t.NodeID], t, req.RemoteDest, traceID, opID)
	handedOff := false
	defer func() {
		if !handedOff {
			guard.FinishOnPanic(ctx)
		}
	}()
	if ctx.Err() != nil {
		err := cmp.Or(context.Cause(ctx), ctx.Err())
		return deferredSCPOutcome{res: finishBatchSCPNode(ctx, guard, t.NodeID, SCPUploadResult{}, err)}
	}
	var upRes SCPUploadResult
	execOnRFS := s.makeBatchSCPExecFn(req, prep.baseParams, binding, guard.Emitter(), opID, guard.StartedAt(), &upRes)
	execRes := xfrcore.WithResolvedRemoteFSPolicy(ctx, s.pool, s.privPorts(), t.Plan, t.Priv, t.NodeID.String(), true, execOnRFS)
	if execRes.NeedsPromptRetry {
		handedOff = true
		return deferredSCPOutcome{
			deferred: xfrrelay.DeferredBatchTarget{
				Idx:         idx,
				Guard:       guard,
				MethodLabel: execRes.MethodLabel,
				Group:       execRes.RetryGroup,
			},
			needDef: true,
		}
	}
	return deferredSCPOutcome{res: finishBatchSCPNode(ctx, guard, t.NodeID, upRes, execRes.Err)}
}

func (s *Service) retryDeferredBatchSCPNodes(
	ctx, runCtx context.Context,
	cancelRun context.CancelCauseFunc,
	req BatchSCPUploadRequest,
	prep preparedBatchSCP,
	deferred []xfrrelay.DeferredBatchTarget,
	results []BatchSCPNodeResult,
	binding security.OperationBinding,
	traceID security.TraceID,
	opID security.OperationID,
) error {
	upResults := make([]SCPUploadResult, len(prep.targets))
	return xfrrelay.RunDeferredBatchRetry(
		ctx, runCtx, cancelRun, s.pool, s.privPorts(), prep.targets, deferred, req.FailFast,
		xfrrelay.DeferredBatchHooks{
			EnsureGuard: func(gCtx context.Context, _ xfrrelay.DeferredBatchTarget, t xfrrelay.PreparedBatchTarget) *xfrrelay.BatchNodeStreamGuard {
				return xfrrelay.NewBatchNodeStreamGuard(gCtx, s.clock, req.NodeStreams[t.NodeID], t, req.RemoteDest, traceID, opID)
			},
			OnExec: func(rfsCtx context.Context, d xfrrelay.DeferredBatchTarget, _ xfrrelay.PreparedBatchTarget, rfs ports.RemoteFSPort) error {
				execOnRFS := s.makeBatchSCPExecFn(req, prep.baseParams, binding, d.Guard.Emitter(), opID, d.Guard.StartedAt(), &upResults[d.Idx])
				return execOnRFS(rfsCtx, rfs)
			},
			OnFinish: func(d xfrrelay.DeferredBatchTarget, runErr error) {
				results[d.Idx] = finishBatchSCPNode(ctx, d.Guard, prep.targets[d.Idx].NodeID, upResults[d.Idx], runErr)
			},
		},
	)
}

func (s *Service) makeBatchSCPExecFn(
	req BatchSCPUploadRequest,
	base uploadExecParams,
	binding security.OperationBinding,
	emitter *xfrcore.Emitter,
	opID security.OperationID,
	startedAt time.Time,
	upRes *SCPUploadResult,
) func(context.Context, ports.RemoteFSPort) error {
	params := base
	params.transferID, params.startedAt = opID, startedAt
	return func(rfsCtx context.Context, rfs ports.RemoteFSPort) error {
		var err error
		if req.Recursive {
			*upRes, err = s.executeRecursiveSCPUpload(rfsCtx, binding, rfs, emitter, params)
		} else {
			*upRes, err = s.executeSingleSCPUpload(rfsCtx, binding, rfs, emitter, params)
		}
		return err
	}
}
