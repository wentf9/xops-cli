package transfer

import (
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

// BatchSCPTarget 重导出批量 SCP 单目标节点规格。
type BatchSCPTarget = xfrrelay.BatchSCPTarget

// BatchSCPUploadRequest 描述多目标批量 SCP 上传用例的强类型输入（ADR-020）。
type BatchSCPUploadRequest struct {
	Targets                                                                  []BatchSCPTarget
	Source                                                                   LocalUploadSource
	RemoteDest                                                               pathalg.RemotePath
	Recursive, ExpandIntoDir, NoClobber, Resume, PreserveMode, PreserveTimes bool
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
	Approval                                                                 algebraic.Option[gate.ApprovalSubmission]
	OperationStream                                                          *events.OperationStream
	NodeStreams                                                              map[inventory.NodeID]*events.OperationStream
}

// BatchSCPNodeResult 描述批量 SCP 上传单个目标节点的执行结果。
type BatchSCPNodeResult struct {
	NodeID   inventory.NodeID
	Result   SCPUploadResult
	Duration algebraic.Duration
	Err      error
	ErrMsg   string
}

// BatchSCPUploadReport 聚合批量 SCP 上传全部节点的确定性排序汇总报告。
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

// BatchSCPUpload 在单份聚合 gate.WithAuthorized[CapTransfer] 授权下并发向多个节点上传同一本地源（ADR-020）：
//   - 常规/PasswordRef/免密/按需提权模式经 conc.RunWait 有界并发执行（需交互目标延迟至主协程按 PromptGroup 分组重试），支持 --fail-fast；
//   - 含显式 PrivilegePromptForce（无 PasswordRef 且非 NonInteractive）时，非强制目标先置于 PromptSecret 之外以 deferPrompt=true 执行，
//     并将需交互口令的按需目标与同 PromptGroup 强制目标合并，每组仅在单次 PromptSecret 同步闭包内严格单协程顺序循环（0 n.Go），严守 SecretBox 不变量。
func (s *Service) BatchSCPUpload(ctx context.Context, req BatchSCPUploadRequest) (BatchSCPUploadReport, error) {
	defer closeBatchNodeStreams(req.OperationStream, req.NodeStreams)
	prep, err := s.validateBatchSCPUpload(ctx, req)
	if err != nil {
		return BatchSCPUploadReport{}, err
	}
	gateReq, err := xfrrelay.BuildBatchSCPGateReq(xfrrelay.BatchGateInput{
		Targets: prep.targets, RemoteDest: req.RemoteDest, Recursive: req.Recursive, FailFast: req.FailFast,
		NodeConcurrency: prep.nodeConcurrency, HasPrivilege: prep.hasPrivilege, ReqPrivilege: req.Privilege,
		Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	}, s.strictPaths(), func(mkBinding func(cp, rp []string) (security.OperationBinding, error)) gate.CanonicalizeFunc {
		expandBase := xfrcore.PickIf(req.ExpandIntoDir, req.Source.BaseName(), "")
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
	if (req.Source.Kind() == LocalUploadSourceOperator && s.operatorReadFS == nil) || (req.Source.Kind() == LocalUploadSourceScoped && s.scopedFS == nil) {
		return preparedBatchSCP{}, xfrcore.PickIf[error](req.Source.Kind() == LocalUploadSourceOperator, ErrOperatorReadUnavailable, ErrScopedFSUnavailable)
	}
	if r, ok := req.Risk.Get(); ok && !r.IsValid() {
		return preparedBatchSCP{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	nodeConc := xfrcore.PickIf(req.NodeConcurrency == 0, defaultBatchNodeConcurrency, req.NodeConcurrency)
	if nodeConc < 1 || nodeConc > maxConcurrency {
		return preparedBatchSCP{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRange, domi18n.Str("field", "NodeConcurrency"), domi18n.Int("value", req.NodeConcurrency), domi18n.Int("min", 1), domi18n.Int("max", maxConcurrency))
	}
	sampleReq := SCPUploadRequest{
		Source: req.Source, RemoteDest: req.RemoteDest, Recursive: req.Recursive, ExpandIntoDir: req.ExpandIntoDir,
		NoClobber: req.NoClobber, Resume: req.Resume, PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes,
		SymlinkPolicy: req.SymlinkPolicy, Perm: req.Perm, ModTime: req.ModTime, ChunkSize: req.ChunkSize,
		Concurrency: req.Concurrency, MaxFiles: req.MaxFiles, MaxTotalBytes: req.MaxTotalBytes, ExpectedDigest: req.ExpectedDigest,
	}
	maxFiles, maxBytes, e0 := validateRecursiveUploadParams(sampleReq)
	e1 := xfrcore.ValidateOptionalUploadAttrs(req.ModTime, req.ExpectedDigest)
	cs, chunkConc, e2 := s.resolveChunkAndConcurrency(req.ChunkSize, req.Concurrency)
	perm, e3 := resolvePerm(req.Perm, defaultRemoteFilePerm)
	renameSpec, e4 := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: req.NoClobber})
	targets, hasPriv, e5 := xfrrelay.PrepareBatchTargets(s.privPorts(), req.Targets, req.Privilege)
	e6 := xfrcore.ValidateTransferPrivilegeOptions(req.Privilege)
	if err := xfrcore.FirstErr(e0, e1, e2, e3, e4, e5, e6); err != nil {
		return preparedBatchSCP{}, err
	}
	nonForcedIdx, forcedGroups := xfrrelay.PartitionForcedBatchTargets(targets)
	return preparedBatchSCP{
		targets: targets, nodeConcurrency: nodeConc, hasPrivilege: hasPriv,
		nonForcedIdx: nonForcedIdx, forcedGroups: forcedGroups,
		baseParams: uploadExecParams{
			req: sampleReq, renameSpec: renameSpec, perm: perm, applyPerm: req.PreserveMode || req.Perm.IsSome(),
			chunkSize: cs, concurrency: chunkConc, maxFiles: maxFiles, maxBytes: maxBytes,
		},
	}, nil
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
	cp, rp := xfrcore.PickIf(req.Recursive, nil, all), xfrcore.PickIf(req.Recursive, all, nil)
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
			return events.NewOperationStartedEvent(events.OperationStartedSpec{Meta: m, Capability: security.CapabilityTransfer, Tool: "scp", Action: "batch_upload", Summary: gateReq.ScopeSummary()})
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
	// 非强制目标先在 PromptSecret 闭包之外以 deferPrompt=true 执行，避免 SecretBox 在非提权/免密目标上滞留；
	// 需交互口令的按需目标收集至 deferred，与同认证域 PrivilegePromptForce 目标合并后统一单次提示并顺序执行。
	deferred := make([]xfrrelay.DeferredBatchTarget, 0, len(prep.targets))
	defer func() {
		xfrrelay.FinishDeferredOnPanic(ctx, deferred)
	}()
	for _, idx := range prep.nonForcedIdx {
		if runCtx.Err() != nil {
			abortErr := xfrcore.FirstErr(context.Cause(runCtx), runCtx.Err())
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
		runErr = xfrcore.FirstErr(runErr, promptErr)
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

// fillMissingBatchSCPResults 在顺序或并发调度收口后回填任何未落盘的零值槽位（如提示取消、FailFast 中止或并发协程 panic），
// 防止未填充槽位流向 foldBatchSCPReport 被误计为成功或导致下游 --json 序列化失败。
func fillMissingBatchSCPResults(targets []xfrrelay.PreparedBatchTarget, results []BatchSCPNodeResult, runCtx context.Context, runErr error) {
	fillErr := xfrcore.FirstErr(runErr, context.Cause(runCtx), runCtx.Err(), ports.ErrClosed)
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
