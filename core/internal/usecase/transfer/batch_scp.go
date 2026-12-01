package transfer

import (
	"context"
	"io/fs"
	"maps"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrrelay"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/remotecanon"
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
	seqPromptPriv   xfrcore.ResolvedTransferPrivilege
	useSeqPrompt    bool
}

// BatchSCPUpload 在单份聚合 gate.WithAuthorized[CapTransfer] 授权下并发向多个节点上传同一本地源（ADR-020）：
//   - 常规/PasswordRef/免密提权模式经 conc.RunWait 有界并发执行，支持 --fail-fast；
//   - 交互式 --prompt-password（无 PasswordRef）在 PromptSecret 回调内严格单协程顺序循环（0 n.Go），严守 SecretBox 不变量。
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
	reqPriv, e6 := xfrcore.ResolveTransferPrivilege(s.privPorts(), req.Privilege)
	if err := xfrcore.FirstErr(e0, e1, e2, e3, e4, e5, e6); err != nil {
		return preparedBatchSCP{}, err
	}
	seqPriv, useSeq := resolveBatchSeqPrompt(reqPriv, targets)
	return preparedBatchSCP{
		targets: targets, nodeConcurrency: nodeConc, hasPrivilege: hasPriv,
		seqPromptPriv: seqPriv, useSeqPrompt: useSeq,
		baseParams: uploadExecParams{
			req: sampleReq, renameSpec: renameSpec, perm: perm, applyPerm: req.PreserveMode || req.Perm.IsSome(),
			chunkSize: cs, concurrency: chunkConc, maxFiles: maxFiles, maxBytes: maxBytes,
		},
	}, nil
}

func needsInteractivePrompt(p xfrcore.ResolvedTransferPrivilege) bool {
	return p.Active && p.PromptPassword && p.PasswordRef.IsNone() && !p.NonInteractive
}

func resolveBatchSeqPrompt(reqPriv xfrcore.ResolvedTransferPrivilege, targets []xfrrelay.PreparedBatchTarget) (xfrcore.ResolvedTransferPrivilege, bool) {
	if needsInteractivePrompt(reqPriv) {
		return reqPriv, true
	}
	for _, t := range targets {
		if needsInteractivePrompt(t.Priv) {
			return t.Priv, true
		}
	}
	return xfrcore.ResolvedTransferPrivilege{}, false
}

func (s *Service) canonicalizeBatchSCP(
	ctx context.Context,
	req BatchSCPUploadRequest,
	prep preparedBatchSCP,
	expandBase string,
	mkBinding func(cp, rp []string) (security.OperationBinding, error),
) (gate.CanonicalizeResult, error) {
	pathSet := map[string]struct{}{}
	var canonErr error
	if prep.useSeqPrompt {
		canonErr = xfrcore.WithTransferPrivilegePassword(ctx, s.privPorts(), prep.seqPromptPriv, "batch", func(passBox *secret.SecretBox) error {
			return s.canonicalizeBatchSCPTargets(ctx, req.RemoteDest, prep.targets, expandBase, pathSet, passBox, true)
		})
	} else {
		canonErr = s.canonicalizeBatchSCPTargets(ctx, req.RemoteDest, prep.targets, expandBase, pathSet, nil, false)
	}
	if canonErr != nil {
		return gate.CanonicalizeResult{}, canonErr
	}
	all := slices.Sorted(maps.Keys(pathSet))
	cp, rp := xfrcore.PickIf(req.Recursive, nil, all), xfrcore.PickIf(req.Recursive, all, nil)
	canBind, err := mkBinding(cp, rp)
	return gate.CanonicalizeResult{Binding: canBind, Paths: cp, RecursivePaths: rp}, err
}

func (s *Service) canonicalizeBatchSCPTargets(
	ctx context.Context,
	remoteDest pathalg.RemotePath,
	targets []xfrrelay.PreparedBatchTarget,
	expandBase string,
	pathSet map[string]struct{},
	//xops:borrowed
	sharedPass *secret.SecretBox,
	useShared bool,
) error {
	sent := canonSentinels()
	for _, t := range targets {
		collectFn := func(leaseCtx context.Context, rfs ports.RemoteFSPort) error {
			res, rErr := remotecanon.ResolveCanonicalList(leaseCtx, rfs, []pathalg.RemotePath{remoteDest}, expandBase, nil, sent)
			for _, p := range res {
				pathSet[p] = struct{}{}
			}
			return rErr
		}
		var err error
		if useShared && needsInteractivePrompt(t.Priv) {
			err = s.pool.WithLease(ctx, t.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
				return xfrcore.OpenRemoteFSOnLease(leaseCtx, s.privRemoteFS, lease, t.Priv, sharedPass, collectFn)
			})
		} else {
			err = xfrcore.WithResolvedRemoteFS(ctx, s.pool, s.privPorts(), t.Plan, t.Priv, t.NodeID.String(), collectFn)
		}
		if err != nil {
			return err
		}
	}
	return nil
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
	if prep.useSeqPrompt {
		return s.dispatchBatchSCPSequential(ctx, req, prep, binding, traceID, opID)
	}
	return s.dispatchBatchSCPConcurrent(ctx, req, prep, binding, traceID, opID)
}

func (s *Service) dispatchBatchSCPSequential(
	ctx context.Context,
	req BatchSCPUploadRequest,
	prep preparedBatchSCP,
	binding security.OperationBinding,
	traceID security.TraceID,
	opID security.OperationID,
) ([]BatchSCPNodeResult, error) {
	results := make([]BatchSCPNodeResult, len(prep.targets))
	// 严格遵守 SecretBox 单协程不变量与 linearlease：在 PromptSecret 同步闭包内 0 n.Go 顺序循环。
	err := xfrcore.WithTransferPrivilegePassword(ctx, s.privPorts(), prep.seqPromptPriv, "batch", func(passBox *secret.SecretBox) error {
		var abortErr error
		for i, t := range prep.targets {
			if abortErr != nil {
				results[i] = BatchSCPNodeResult{NodeID: t.NodeID, Err: abortErr, ErrMsg: xfrcore.ErrText(abortErr)}
				continue
			}
			results[i] = s.runOneBatchSCPNode(ctx, req, prep, t, binding, traceID, opID, passBox, true)
			if req.FailFast && results[i].Err != nil {
				abortErr = results[i].Err
			}
		}
		return nil
	})
	return results, err
}

func (s *Service) dispatchBatchSCPConcurrent(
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
	idxCh := make(chan int, len(prep.targets))
	for i := range prep.targets {
		idxCh <- i
	}
	close(idxCh)
	worker := func(wCtx context.Context) error {
		for idx := range idxCh {
			results[idx] = s.runOneBatchSCPNode(wCtx, req, prep, prep.targets[idx], binding, traceID, opID, nil, false)
			if req.FailFast && results[idx].Err != nil {
				cancelRun(results[idx].Err)
			}
		}
		return nil
	}
	runErr := conc.RunWait(runCtx, func(_ context.Context, n *conc.Nursery) error {
		for range min(prep.nodeConcurrency, len(prep.targets)) {
			if gErr := n.Go(worker); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	return results, runErr
}

func (s *Service) runOneBatchSCPNode(
	ctx context.Context,
	req BatchSCPUploadRequest,
	prep preparedBatchSCP,
	t xfrrelay.PreparedBatchTarget,
	binding security.OperationBinding,
	traceID security.TraceID,
	opID security.OperationID,
	//xops:borrowed
	sharedPass *secret.SecretBox,
	useSharedPass bool,
) BatchSCPNodeResult {
	nodeStream := req.NodeStreams[t.NodeID]
	defer closeStream(nodeStream)
	startedAt := s.clock.Now().UTC().Round(0)
	emitter := xfrcore.NewEmitter(nodeStream, s.clock, traceID, opID, security.CapabilityTransfer, t.NodeID.String())
	emitter.EmitBuilt(ctx, func(m events.EventMeta) (events.Event, error) {
		return events.NewOperationStartedEvent(events.OperationStartedSpec{Meta: m, Capability: security.CapabilityTransfer, Tool: "scp", Action: "upload", PlanDigest: algebraic.Some(t.Plan.PlanDigest()), Summary: "scp upload -> " + req.RemoteDest.String()})
	})
	var upRes SCPUploadResult
	var runErr error
	defer func() { emitter.EmitCompleted(ctx, startedAt, runErr) }()
	if ctx.Err() != nil {
		runErr = xfrcore.FirstErr(context.Cause(ctx), ctx.Err())
		return BatchSCPNodeResult{NodeID: t.NodeID, Duration: algebraic.FromStdDuration(max(s.clock.Since(startedAt), 0)), Err: runErr, ErrMsg: xfrcore.ErrText(runErr)}
	}
	params := prep.baseParams
	params.transferID, params.startedAt = opID, startedAt
	execOnRFS := func(rfsCtx context.Context, rfs ports.RemoteFSPort) error {
		if req.Recursive {
			upRes, runErr = s.executeRecursiveSCPUpload(rfsCtx, binding, rfs, emitter, params)
		} else {
			upRes, runErr = s.executeSingleSCPUpload(rfsCtx, binding, rfs, emitter, params)
		}
		return runErr
	}
	if useSharedPass && needsInteractivePrompt(t.Priv) {
		runErr = s.pool.WithLease(ctx, t.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
			return xfrcore.OpenRemoteFSOnLease(leaseCtx, s.privRemoteFS, lease, t.Priv, sharedPass, execOnRFS)
		})
	} else {
		runErr = xfrcore.WithResolvedRemoteFS(ctx, s.pool, s.privPorts(), t.Plan, t.Priv, t.NodeID.String(), execOnRFS)
	}
	return BatchSCPNodeResult{
		NodeID: t.NodeID, Result: upRes, Duration: algebraic.FromStdDuration(max(s.clock.Since(startedAt), 0)),
		Err: runErr, ErrMsg: xfrcore.PickIf(runErr != nil, xfrcore.ErrText(runErr), ""),
	}
}

func foldBatchSCPReport(results []BatchSCPNodeResult, dur algebraic.Duration) BatchSCPUploadReport {
	var succ, fail int
	for _, r := range results {
		if r.Err == nil {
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
