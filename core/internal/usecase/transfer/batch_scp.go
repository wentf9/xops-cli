package transfer

import (
	"cmp"
	"context"
	"io/fs"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrrelay"
	"github.com/wentf9/xops-cli/core/ports"
)

const defaultBatchNodeConcurrency = 5

type BatchSCPTarget = xfrrelay.BatchSCPTarget

type BatchSCPUploadRequest struct {
	Targets                                                                  []BatchSCPTarget
	Source                                                                   LocalUploadSource
	RemoteDest                                                               pathalg.RemotePath
	Recursive, ExpandIntoDir, NoClobber, Resume, PreserveMode, PreserveTimes bool
	OverwritePolicy                                                          OverwritePolicy
	OverwritePrompt                                                          OverwritePromptFunc
	SymlinkPolicy                                                            pathalg.SymlinkPolicy
	Perm                                                                     algebraic.Option[fs.FileMode]
	ModTime                                                                  algebraic.Option[time.Time]
	ChunkSize                                                                int64
	Concurrency, NodeConcurrency, MaxFiles                                   int
	MaxTotalBytes                                                            uint64
	ExpectedDigest                                                           algebraic.Option[security.Digest]
	FailFast                                                                 bool
	Privilege                                                                PrivilegeOptions
	Risk                                                                     algebraic.Option[security.RiskLevel]
	Approver                                                                 ports.ApprovalPort
	OperationStream                                                          *events.OperationStream
	NodeStreams                                                              map[inventory.NodeID]*events.OperationStream
}

type BatchSCPNodeResult struct {
	NodeID   inventory.NodeID
	Result   SCPUploadResult
	Duration algebraic.Duration
	Err      error
	ErrMsg   string
}

type BatchSCPUploadReport struct {
	Results        []BatchSCPNodeResult
	SucceededCount int
	FailedCount    int
	Duration       algebraic.Duration
}

type preparedBatchSCP struct {
	targets         []xfrrelay.PreparedBatchTarget
	nodeConcurrency int
	baseParams      uploadExecParams
	hasPrivilege    bool
	nonForcedIdx    []int
	forcedGroups    []xfrrelay.ForcedBatchGroup
}

func (s *Service) BatchSCPUpload(ctx context.Context, req BatchSCPUploadRequest) (BatchSCPUploadReport, error) {
	defer closeBatchNodeStreams(req.OperationStream, req.NodeStreams)
	prep, err := s.validateBatchSCPUpload(ctx, req)
	if err != nil {
		return BatchSCPUploadReport{}, err
	}
	gateReq, err := xfrrelay.BuildBatchSCPGateReq(xfrrelay.BatchGateInput{
		Targets: prep.targets, RemoteDest: req.RemoteDest, Recursive: req.Recursive, FailFast: req.FailFast,
		NodeConcurrency: prep.nodeConcurrency, HasPrivilege: prep.hasPrivilege, ReqPrivilege: req.Privilege,
		Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
	}, s.strictPaths(), func(mkBinding func(cp, rp []string) (security.OperationBinding, error)) gate.CanonicalizeFunc {
		expandBase := ""
		if req.ExpandIntoDir {
			expandBase = req.Source.BaseName()
		}
		return func(c context.Context) (gate.CanonicalizeResult, error) {
			return s.canonicalizeBatchSCP(c, req, prep, expandBase, mkBinding)
		}
	})
	if err != nil {
		return BatchSCPUploadReport{}, err
	}
	return s.executeBatchSCP(ctx, req, prep, gateReq)
}

func (s *Service) validateBatchSCPUpload(ctx context.Context, req BatchSCPUploadRequest) (preparedBatchSCP, error) {
	if err := s.checkReadyCtx(ctx); err != nil {
		return preparedBatchSCP{}, err
	}
	if !req.RemoteDest.IsValid() || !req.Source.IsValid() {
		return preparedBatchSCP{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Source/RemoteDest"))
	}
	if req.Source.Kind() == LocalUploadSourceOperator && s.operatorReadFS == nil {
		return preparedBatchSCP{}, ErrOperatorReadUnavailable
	}
	if req.Source.Kind() == LocalUploadSourceScoped && s.scopedFS == nil {
		return preparedBatchSCP{}, ErrScopedFSUnavailable
	}
	if r, ok := req.Risk.Get(); ok && !r.IsValid() {
		return preparedBatchSCP{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	nodeConc := cmp.Or(req.NodeConcurrency, defaultBatchNodeConcurrency)
	if nodeConc < 1 || nodeConc > maxConcurrency {
		return preparedBatchSCP{}, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "NodeConcurrency"),
			domi18n.Int("value", req.NodeConcurrency),
			domi18n.Int("min", 1),
			domi18n.Int("max", maxConcurrency),
		)
	}
	sampleReq := SCPUploadRequest{
		Source: req.Source, RemoteDest: req.RemoteDest, Recursive: req.Recursive, ExpandIntoDir: req.ExpandIntoDir,
		NoClobber: req.NoClobber, OverwritePolicy: req.OverwritePolicy, OverwritePrompt: req.OverwritePrompt,
		Resume: req.Resume, PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes,
		SymlinkPolicy: req.SymlinkPolicy, Perm: req.Perm, ModTime: req.ModTime, ChunkSize: req.ChunkSize,
		Concurrency: req.Concurrency, MaxFiles: req.MaxFiles, MaxTotalBytes: req.MaxTotalBytes, ExpectedDigest: req.ExpectedDigest,
	}
	maxFiles, maxBytes, e0 := validateUploadSymlinkAndLimits(sampleReq, s.mcpSandbox)
	e1 := xfrcore.ValidateOptionalUploadAttrs(req.ModTime, req.ExpectedDigest)
	cs, chunkConc, e2 := s.resolveChunkAndConcurrency(req.ChunkSize, req.Concurrency)
	perm, e3 := resolvePerm(req.Perm, defaultRemoteFilePerm)
	ovPol, e4 := s.resolveBatchOverwritePolicy(req.OverwritePolicy, req.NoClobber)
	renameSpec, e5 := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: xfrcore.EffectiveNoClobber(ovPol, req.NoClobber)})
	targets, hasPriv, e6 := xfrrelay.PrepareBatchTargets(s.privPorts(), req.Targets, req.Privilege)
	e7 := xfrcore.ValidateTransferPrivilegeOptions(req.Privilege)
	if err := cmp.Or(e0, e1, e2, e3, e4, e5, e6, e7); err != nil {
		return preparedBatchSCP{}, err
	}
	nonForcedIdx, forcedGroups := xfrrelay.PartitionForcedBatchTargets(targets)
	return preparedBatchSCP{
		targets: targets, nodeConcurrency: nodeConc, hasPrivilege: hasPriv,
		nonForcedIdx: nonForcedIdx, forcedGroups: forcedGroups,
		baseParams: uploadExecParams{
			req: sampleReq, renameSpec: renameSpec, overwritePolicy: ovPol, perm: perm, applyPerm: req.PreserveMode || req.Perm.IsSome(),
			chunkSize: cs, concurrency: chunkConc, maxFiles: maxFiles, maxBytes: maxBytes,
		},
	}, nil
}

func (s *Service) resolveBatchOverwritePolicy(policy OverwritePolicy, noClobber bool) (OverwritePolicy, error) {
	ovPol, err := xfrcore.ResolveOverwritePolicy(policy, noClobber)
	if err != nil {
		return OverwriteNoClobber, err
	}
	if s.mcpSandbox && ovPol == OverwriteUnset && !noClobber {
		ovPol = OverwriteNoClobber
	}
	if ovPol == OverwriteAsk {
		return OverwriteNoClobber, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "OverwritePolicy"), domi18n.Str("value", ovPol.String()))
	}
	return ovPol, nil
}

func (s *Service) canonicalizeBatchSCP(
	ctx context.Context,
	req BatchSCPUploadRequest,
	prep preparedBatchSCP,
	expandBase string,
	mkBinding func(cp, rp []string) (security.OperationBinding, error),
) (gate.CanonicalizeResult, error) {
	pathSet := map[string]struct{}{}
	if err := xfrrelay.CanonicalizeBatchTargets(ctx, s.pool, s.privPorts(), req.RemoteDest, prep.targets, expandBase, pathSet, canonSentinels()); err != nil {
		return gate.CanonicalizeResult{}, err
	}
	all := slices.Sorted(maps.Keys(pathSet))
	var cp, rp []string
	if req.Recursive {
		rp = all
	} else {
		cp = all
	}
	canBind, err := mkBinding(cp, rp)
	return gate.CanonicalizeResult{Binding: canBind, Paths: cp, RecursivePaths: rp}, err
}

func (s *Service) executeBatchSCP(ctx context.Context, req BatchSCPUploadRequest, prep preparedBatchSCP, gateReq gate.GateRequest[security.CapTransfer]) (BatchSCPUploadReport, error) {
	var report BatchSCPUploadReport
	var emitter *xfrcore.Emitter
	startedAt, entered := s.clock.Now().UTC().Round(0), false
	finalErr := gate.ErrOperationPanicked
	defer func() {
		if entered {
			emitter.EmitCompleted(ctx, startedAt, finalErr)
		}
	}()
	finalErr = gate.WithAuthorized[security.CapTransfer](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer]) error {
		entered, startedAt = true, s.clock.Now().UTC().Round(0)
		emitter = xfrcore.NewEmitter(req.OperationStream, s.clock, auth.TraceID(), auth.OperationID(), security.CapabilityTransfer, "")
		emitter.EmitBuilt(authCtx, func(m events.EventMeta) (events.Event, error) {
			return events.NewOperationStartedEvent(events.OperationStartedSpec{
				Meta:       m,
				Capability: security.CapabilityTransfer,
				Tool:       "scp",
				Action:     "batch_upload",
				Summary:    gateReq.ScopeSummary(),
			})
		})
		results, runErr := s.dispatchBatchSCPWorkers(authCtx, req, prep, auth.Binding(), auth.TraceID(), auth.OperationID())
		report = foldBatchSCPReport(results, algebraic.FromStdDuration(max(s.clock.Since(startedAt), 0)))
		if runErr != nil {
			return runErr
		}
		if report.FailedCount > 0 {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCTransferBatchFailed, domi18n.Int("succeeded", report.SucceededCount), domi18n.Int("failed", report.FailedCount))
		}
		return nil
	})
	return report, finalErr
}

func (s *Service) dispatchBatchSCPWorkers(
	ctx context.Context,
	req BatchSCPUploadRequest,
	prep preparedBatchSCP,
	binding security.OperationBinding,
	traceID security.TraceID,
	opID security.OperationID,
) ([]BatchSCPNodeResult, error) {
	results := make([]BatchSCPNodeResult, len(prep.targets))
	runCtx, cancelRun := context.WithCancelCause(ctx)
	defer cancelRun(nil)
	var runErr error
	if len(prep.forcedGroups) > 0 {
		runErr = s.dispatchBatchSCPSequential(ctx, runCtx, cancelRun, req, prep, results, binding, traceID, opID)
	} else {
		runErr = s.dispatchBatchSCPConcurrent(ctx, runCtx, cancelRun, req, prep, results, binding, traceID, opID)
	}
	fillMissingBatchSCPResults(prep.targets, results, runCtx, runErr)
	return results, runErr
}

func (s *Service) dispatchBatchSCPSequential(
	ctx, runCtx context.Context,
	cancelRun context.CancelCauseFunc,
	req BatchSCPUploadRequest,
	prep preparedBatchSCP,
	results []BatchSCPNodeResult,
	binding security.OperationBinding,
	traceID security.TraceID,
	opID security.OperationID,
) error {
	deferred := make([]xfrrelay.DeferredBatchTarget, 0, len(prep.targets))
	defer func() {
		xfrrelay.FinishDeferredOnPanic(ctx, deferred)
	}()
	for _, idx := range prep.nonForcedIdx {
		if runCtx.Err() != nil {
			abortErr := cmp.Or(context.Cause(runCtx), runCtx.Err())
			results[idx] = BatchSCPNodeResult{NodeID: prep.targets[idx].NodeID, Err: abortErr, ErrMsg: xfrcore.ErrText(abortErr)}
			continue
		}
		out := s.tryDeferredBatchSCPNode(runCtx, req, prep, idx, binding, traceID, opID)
		if out.needDef {
			deferred = append(deferred, out.deferred)
			continue
		}
		results[idx] = out.res
		if req.FailFast && out.res.Err != nil {
			cancelRun(out.res.Err)
		}
	}
	deferred = xfrrelay.AppendForcedBatchTargets(deferred, prep.forcedGroups)
	return s.retryDeferredBatchSCPNodes(ctx, runCtx, cancelRun, req, prep, deferred, results, binding, traceID, opID)
}

func (s *Service) dispatchBatchSCPConcurrent(
	ctx, runCtx context.Context,
	cancelRun context.CancelCauseFunc,
	req BatchSCPUploadRequest,
	prep preparedBatchSCP,
	results []BatchSCPNodeResult,
	binding security.OperationBinding,
	traceID security.TraceID,
	opID security.OperationID,
) error {
	idxCh := make(chan int, len(prep.targets))
	for i := range prep.targets {
		idxCh <- i
	}
	close(idxCh)
	var defMu sync.Mutex
	var deferred []xfrrelay.DeferredBatchTarget
	defer func() {
		defMu.Lock()
		snap := slices.Clone(deferred)
		defMu.Unlock()
		xfrrelay.FinishDeferredOnPanic(ctx, snap)
	}()
	runErr := conc.RunWait(runCtx, func(_ context.Context, n *conc.Nursery) error {
		for range min(prep.nodeConcurrency, len(prep.targets)) {
			if gErr := n.Go(func(wCtx context.Context) error {
				s.consumeBatchSCPIndices(wCtx, req, prep, idxCh, results, binding, traceID, opID, cancelRun, &defMu, &deferred)
				return nil
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	if runErr != nil {
		cancelRun(runErr)
	}
	if len(deferred) > 0 {
		promptErr := s.retryDeferredBatchSCPNodes(ctx, runCtx, cancelRun, req, prep, deferred, results, binding, traceID, opID)
		runErr = cmp.Or(runErr, promptErr)
	}
	return runErr
}

func (s *Service) consumeBatchSCPIndices(
	wCtx context.Context,
	req BatchSCPUploadRequest,
	prep preparedBatchSCP,
	idxCh <-chan int,
	results []BatchSCPNodeResult,
	binding security.OperationBinding,
	traceID security.TraceID,
	opID security.OperationID,
	cancelRun context.CancelCauseFunc,
	defMu *sync.Mutex,
	deferred *[]xfrrelay.DeferredBatchTarget,
) {
	for idx := range idxCh {
		out := s.tryDeferredBatchSCPNode(wCtx, req, prep, idx, binding, traceID, opID)
		if out.needDef {
			defMu.Lock()
			*deferred = append(*deferred, out.deferred)
			defMu.Unlock()
			continue
		}
		results[idx] = out.res
		if req.FailFast && out.res.Err != nil {
			cancelRun(out.res.Err)
		}
	}
}

func fillMissingBatchSCPResults(targets []xfrrelay.PreparedBatchTarget, results []BatchSCPNodeResult, runCtx context.Context, runErr error) {
	fillErr := cmp.Or(runErr, context.Cause(runCtx), runCtx.Err(), ports.ErrClosed)
	errMsg := xfrcore.ErrText(fillErr)
	for i, t := range targets {
		if !results[i].NodeID.IsValid() {
			results[i] = BatchSCPNodeResult{NodeID: t.NodeID, Err: fillErr, ErrMsg: errMsg}
		}
	}
}

func foldBatchSCPReport(results []BatchSCPNodeResult, dur algebraic.Duration) BatchSCPUploadReport {
	var succ, fail int
	for _, r := range results {
		if r.NodeID.IsValid() && r.Err == nil {
			succ++
		} else {
			fail++
		}
	}
	return BatchSCPUploadReport{Results: results, SucceededCount: succ, FailedCount: fail, Duration: dur}
}

func closeBatchNodeStreams(mainStream *events.OperationStream, nodeStreams map[inventory.NodeID]*events.OperationStream) {
	closeStream(mainStream)
	for _, st := range nodeStreams {
		closeStream(st)
	}
}
