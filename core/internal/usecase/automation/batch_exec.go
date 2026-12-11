package automation

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

type batchJob struct {
	index  int
	target TargetNode
	stream *events.OperationStream
}

type batchRunContext struct {
	svc         *Service
	req         BatchExecRequest
	results     []BatchNodeResult
	fileLabels  map[inventory.NodeID]string
	concurrency int
	maxOut      uint64
	summary     string
	authBinding security.OperationBinding
	traceID     security.TraceID
	opID        security.OperationID
	cancelRun   context.CancelCauseFunc
}

func (s *Service) BatchExec(ctx context.Context, req BatchExecRequest) (BatchExecReport, error) {
	defer autoplan.CloseAllStreams(req.OperationStream, req.NodeStreams)
	targets, baseTarget, concurrency, maxOut, err := s.validateAndPrepareBatch(ctx, &req)
	if err != nil {
		return BatchExecReport{}, err
	}
	gateReq, err := s.buildBatchGateRequest(req, baseTarget, targets, concurrency)
	if err != nil {
		return BatchExecReport{}, err
	}
	return s.executeAuthorizedBatch(ctx, req, baseTarget, gateReq, targets, concurrency, maxOut)
}

func (s *Service) validateAndPrepareBatch(ctx context.Context, req *BatchExecRequest) ([]TargetNode, cmdbind.Target, int, uint64, error) {
	baseTarget, err := s.validateBatchRequestFields(ctx, *req)
	if err != nil {
		return nil, algebraic.Zero[cmdbind.Target](), 0, 0, err
	}
	concurrency, err := s.resolveConcurrency(req.Concurrency)
	if err != nil {
		return nil, algebraic.Zero[cmdbind.Target](), 0, 0, err
	}
	maxOut := req.MaxOutputBytes
	if maxOut == 0 {
		maxOut = baseTarget.MaxOutputBytes()
	}
	if maxOut == 0 || maxOut > execution.MaxAllowedOutputBytes {
		return nil, algebraic.Zero[cmdbind.Target](), 0, 0, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "max_output_bytes"),
			domi18n.Uint64("value", maxOut),
			domi18n.Uint64("min", 1),
			domi18n.Uint64("max", execution.MaxAllowedOutputBytes),
		)
	}
	targets, err := s.resolveBatchTargets(ctx, *req)
	if err != nil {
		return nil, algebraic.Zero[cmdbind.Target](), 0, 0, err
	}
	targets = normalizeBatchTargetPrivileges(targets, req)
	metas := toTargetMetas(targets)
	hasPriv := autoplan.BatchUsesPrivilege(metas, req.Privilege)
	if !hasPriv && (req.PrivilegeTargetUser.IsSome() || req.PrivilegePasswordRef.IsSome() || req.PrivilegePromptMode == ports.PrivilegePromptForce) {
		return nil, algebraic.Zero[cmdbind.Target](), 0, 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Privilege"))
	}
	if err := s.validateBatchPrivilegePorts(*req, metas, hasPriv); err != nil {
		return nil, algebraic.Zero[cmdbind.Target](), 0, 0, err
	}
	return targets, baseTarget, concurrency, maxOut, nil
}

func normalizeBatchTargetPrivileges(targets []TargetNode, req *BatchExecRequest) []TargetNode {
	normalized := slices.Clone(targets)
	if !req.UseNodePrivilegeFallback {
		for i := range normalized {
			normalized[i].privilege = algebraic.None[inventory.PrivilegePolicy]()
		}
		return normalized
	}
	for i := range normalized {
		normalized[i].privilege = inventory.ResolveNodeOrAutoPrivilegePolicy(req.Privilege, true, normalized[i].privilege)
	}
	req.Privilege = algebraic.None[inventory.PrivilegePolicy]()
	return normalized
}

func (s *Service) validateBatchRequestFields(ctx context.Context, req BatchExecRequest) (cmdbind.Target, error) {
	if err := s.checkReady(ctx); err != nil {
		return algebraic.Zero[cmdbind.Target](), err
	}
	baseTarget, err := autoplan.ValidateBatchTarget(req.Command, req.CommandIntent)
	if err != nil {
		return algebraic.Zero[cmdbind.Target](), err
	}
	if prof, ok := req.ExecutionOverride.Get(); ok && !prof.IsValid() {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExecutionOverride"))
	}
	if r, ok := req.Risk.Get(); ok && !r.IsValid() {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	if err := autoplan.ValidateBatchPrivilegeOptionals(req.Privilege, req.PrivilegeTargetUser, req.PrivilegePasswordRef, req.PrivilegePromptMode); err != nil {
		return algebraic.Zero[cmdbind.Target](), err
	}
	if outDir, hasOut := req.OutputDir.Get(); hasOut {
		if !outDir.IsValid() {
			return algebraic.Zero[cmdbind.Target](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "OutputDir"))
		}
		if s.scopedFS == nil {
			return algebraic.Zero[cmdbind.Target](), ErrScopedFSUnavailable
		}
	}
	return baseTarget, nil
}

func buildBatchBinding(req BatchExecRequest, targets []TargetNode, concurrency int, cmdDigest security.Digest, paths []string) (security.OperationBinding, error) {
	return autoplan.BuildBatchBinding(autoplan.BatchBindingInput{
		Targets: toTargetMetas(targets), Concurrency: concurrency, FailFast: req.FailFast,
		OutputDir: req.OutputDir, ExecutionOverride: req.ExecutionOverride, CommandDigest: cmdDigest,
		CLIPrivilege: req.Privilege, TargetUser: req.PrivilegeTargetUser,
		PasswordRef: req.PrivilegePasswordRef, PromptMode: req.PrivilegePromptMode,
	}, paths)
}

func (s *Service) buildBatchGateRequest(req BatchExecRequest, baseTarget cmdbind.Target, targets []TargetNode, concurrency int) (gate.GateRequest[security.CapExecute], error) {
	cmdDigest, err := baseTarget.Digest(ErrInvalidRequest)
	if err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapExecute]](), err
	}
	var paths []string
	var canonFn gate.CanonicalizeFunc
	if wd, ok := baseTarget.WorkDir().Get(); ok && wd.IsValid() {
		paths = []string{wd.String()}
		if s.enforceStrictPaths() {
			canonFn = s.makeBatchWorkDirCanonicalizer(req, targets, concurrency, cmdDigest, wd)
		}
	}
	binding, err := buildBatchBinding(req, targets, concurrency, cmdDigest, paths)
	if err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapExecute]](), err
	}
	effRisk := security.RiskModerate.Join(req.Risk.OrElse(security.RiskSafe))
	if autoplan.BatchUsesPrivilege(toTargetMetas(targets), req.Privilege) {
		effRisk = effRisk.Join(security.RiskDangerous)
	}
	return gate.NewGateRequest[security.CapExecute](gate.GateRequestSpec[security.CapExecute]{
		Binding: binding, Risk: effRisk,
		ScopeSummary: fmt.Sprintf("batch exec (%d nodes): %s", len(targets), baseTarget.RedactedSummary()),
		AuditCommand: baseTarget.AuditCommandPayload(),
		Paths:        paths, CommandTexts: baseTarget.CommandTexts(),
		Canonicalize: canonFn, Approver: req.Approver, OperationStream: req.OperationStream,
	})
}

func (s *Service) makeBatchWorkDirCanonicalizer(req BatchExecRequest, targets []TargetNode, concurrency int, cmdDigest security.Digest, wd pathalg.RemotePath) gate.CanonicalizeFunc {
	return func(ctx context.Context) (gate.CanonicalizeResult, error) {
		if err := s.preUnlockTargetStores(ctx, targets, req.PrivilegePasswordRef, req.Approver); err != nil {
			return gate.CanonicalizeResult{}, err
		}
		pathSet := map[string]struct{}{wd.String(): {}}
		wdSlice := []pathalg.RemotePath{wd}
		for _, target := range targets {
			if err := s.canonicalizeNodeRemotePaths(ctx, target.plan, wdSlice, pathSet); err != nil {
				return gate.CanonicalizeResult{}, err
			}
		}
		allPaths := slices.Sorted(maps.Keys(pathSet))
		canBind, err := buildBatchBinding(req, targets, concurrency, cmdDigest, allPaths)
		if err != nil {
			return gate.CanonicalizeResult{}, err
		}
		return gate.CanonicalizeResult{Binding: canBind, Paths: allPaths}, nil
	}
}

func (s *Service) executeAuthorizedBatch(
	ctx context.Context,
	req BatchExecRequest,
	baseTarget cmdbind.Target,
	gateReq gate.GateRequest[security.CapExecute],
	targets []TargetNode,
	concurrency int,
	maxOut uint64,
) (BatchExecReport, error) {
	var report BatchExecReport
	var emitter *autoplan.StreamEmitter
	var firstUnknown execution.ExecutionOutcome
	var gateErr error
	startedAt, entered, panicked := s.clock.Now().UTC().Round(0), false, true
	defer func() {
		if entered {
			out, ok, code, msg := autoplan.BatchCompletedFields(firstUnknown, gateErr, panicked, report.failedCount)
			emitter.EmitCompleted(ctx, startedAt, out, ok, code, msg)
		}
	}()
	gateErr = gate.WithAuthorized[security.CapExecute](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapExecute]) error {
		entered, startedAt = true, s.clock.Now().UTC().Round(0)
		emitter = autoplan.NewStreamEmitter(req.OperationStream, s.clock, auth.TraceID(), auth.OperationID(), algebraic.None[inventory.NodeID](), security.CapabilityExecute)
		emitter.EmitStarted(authCtx, "batch_exec", algebraic.None[plan.PlanDigest](), gateReq.ScopeSummary())
		if uErr := s.preUnlockTargetStores(authCtx, targets, req.PrivilegePasswordRef, req.Approver); uErr != nil {
			return uErr
		}
		if outDir, hasOut := req.OutputDir.Get(); hasOut {
			if eErr := s.scopedFS.EnsureRoot(outDir, defaultOutDirPerm); eErr != nil {
				return eErr
			}
		}
		results, runErr := s.runBatchWorkers(authCtx, req, baseTarget.RedactedSummary(), targets, concurrency, maxOut, auth.Binding(), auth.TraceID(), auth.OperationID())
		report = foldBatchExecReport(results, algebraic.FromStdDuration(max(s.clock.Since(startedAt), 0)))
		firstUnknown = findFirstUnknownBatchOutcome(results)
		if firstUnknown != nil {
			_ = auth.ReportOutcome(firstUnknown)
		}
		return autoplan.ClassifyBatchRunError(firstUnknown, runErr, s.gate.IsHalted(), report.succeededCount, report.failedCount)
	})
	panicked = false
	return report, gateErr
}

func (s *Service) runBatchWorkers(
	ctx context.Context,
	req BatchExecRequest,
	summary string,
	targets []TargetNode,
	concurrency int,
	maxOut uint64,
	authBinding security.OperationBinding,
	traceID security.TraceID,
	opID security.OperationID,
) ([]BatchNodeResult, error) {
	labelMap, fileLabels := resolveBatchTargetLabelsAndFiles(targets)
	if req.OnTargetsResolved != nil {
		req.OnTargetsResolved(labelMap)
	}
	jobs, factoryStreams, err := prepareBatchJobs(targets, req.NodeStreams, req.NodeStreamFactory, traceID, opID)
	defer func() {
		for _, st := range factoryStreams {
			autoplan.CloseStream(st)
		}
	}()
	if err != nil {
		return nil, err
	}
	results := make([]BatchNodeResult, len(targets))
	runCtx, cancelRun := context.WithCancelCause(ctx)
	defer cancelRun(nil)
	rc := &batchRunContext{
		svc: s, req: req, results: results, fileLabels: fileLabels,
		concurrency: concurrency, maxOut: maxOut, summary: summary,
		authBinding: authBinding, traceID: traceID, opID: opID, cancelRun: cancelRun,
	}
	var runErr error
	if autoplan.BatchNeedsForcedPrompt(toTargetMetas(targets), req.Privilege, req.PrivilegePasswordRef, req.PrivilegePromptMode) {
		runErr = rc.runForcedPrompt(ctx, runCtx, jobs)
	} else {
		runErr = rc.runConcurrentWorkers(ctx, runCtx, jobs)
	}
	fillMissingBatchResults(targets, results, runCtx, runErr, s.gate.IsHalted())
	return results, runErr
}

func (rc *batchRunContext) runConcurrentWorkers(ctx, runCtx context.Context, jobs []batchJob) error {
	jobsCh := make(chan batchJob, len(jobs))
	for _, job := range jobs {
		jobsCh <- job
	}
	close(jobsCh)
	var defMu sync.Mutex
	var deferred []deferredBatchJob
	runErr := conc.RunWait(runCtx, func(_ context.Context, n *conc.Nursery) error {
		for range min(rc.concurrency, len(jobs)) {
			if gErr := n.Go(func(workerCtx context.Context) error {
				return rc.consumeJobs(workerCtx, jobsCh, &defMu, &deferred)
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	if runErr != nil {
		rc.cancelRun(runErr)
	}
	if len(deferred) > 0 {
		promptErr := rc.runGroupedPromptJobs(ctx, runCtx, deferred)
		runErr = cmp.Or(runErr, promptErr)
	}
	return runErr
}

func prepareBatchJobs(
	targets []TargetNode,
	prebound map[inventory.NodeID]*events.OperationStream,
	factory NodeStreamFactory,
	traceID security.TraceID,
	opID security.OperationID,
) ([]batchJob, []*events.OperationStream, error) {
	jobs := make([]batchJob, len(targets))
	var created []*events.OperationStream
	for i, target := range targets {
		st := prebound[target.nodeID]
		if st == nil && factory != nil {
			var err error
			if st, err = factory(target.nodeID, traceID, opID); err != nil {
				return nil, created, domi18n.Wrap(err, domi18n.KeyUCAutoNodeStreamFailed, domi18n.BoundStr("target", target.nodeID.String()))
			}
			if st != nil {
				created = append(created, st)
			}
		}
		jobs[i] = batchJob{index: i, target: target, stream: st}
	}
	return jobs, created, nil
}

func (s *Service) startBatchNodeStream(ctx context.Context, job batchJob, summary string, traceID security.TraceID, opID security.OperationID) *autoplan.BatchNodeStreamGuard {
	return autoplan.StartBatchNodeStream(ctx, job.stream, s.clock, job.target.nodeID, job.target.plan.PlanDigest(), summary, traceID, opID)
}

func finishBatchNodeStream(ctx context.Context, guard *autoplan.BatchNodeStreamGuard, res BatchNodeResult) BatchNodeResult {
	guard.Finish(ctx, res.outcome, res.IsValid(), res.Succeeded(), res.IsOutcomeUnknown(), res.errMsg)
	return res
}

type concurrentBatchOutcome struct {
	res      BatchNodeResult
	deferred deferredBatchJob
	needDef  bool
}

type batchNodeAttempt struct {
	res          BatchNodeResult
	needPrompt   bool
	methodLabel  string
	retryGroup   privpass.PromptGroup
	probedMethod ports.PrivilegeMethod
}

func (rc *batchRunContext) consumeJobs(ctx context.Context, jobsCh <-chan batchJob, defMu *sync.Mutex, deferred *[]deferredBatchJob) error {
	for job := range jobsCh {
		out := rc.tryConcurrentNode(ctx, job)
		if out.needDef {
			defMu.Lock()
			*deferred = append(*deferred, out.deferred)
			defMu.Unlock()
			continue
		}
		rc.results[job.index] = out.res
		rc.maybeCancel(out.res)
	}
	return nil
}

func (rc *batchRunContext) tryConcurrentNode(ctx context.Context, job batchJob) concurrentBatchOutcome {
	guard := rc.svc.startBatchNodeStream(ctx, job, rc.summary, rc.traceID, rc.opID)
	handedOff := false
	defer func() {
		if !handedOff {
			guard.FinishOnPanic(ctx)
		}
	}()
	att := rc.runSingleNode(ctx, job.target, guard.Emitter(), guard.StartedAt(), nil, false, ports.PrivilegeMethodInvalid)
	if att.needPrompt {
		handedOff = true
		return concurrentBatchOutcome{
			deferred: deferredBatchJob{
				job: job, guard: guard, methodLabel: att.methodLabel,
				retryGroup: att.retryGroup, forcedMethod: att.probedMethod,
			},
			needDef: true,
		}
	}
	return concurrentBatchOutcome{res: finishBatchNodeStream(ctx, guard, att.res)}
}

func (rc *batchRunContext) execNodeWithPass(ctx, runCtx context.Context, job batchJob,
	//xops:borrowed
	sharedPass *secret.SecretBox, useSharedPass bool, forcedMethod ports.PrivilegeMethod,
) BatchNodeResult {
	guard := rc.svc.startBatchNodeStream(ctx, job, rc.summary, rc.traceID, rc.opID)
	defer guard.FinishOnPanic(ctx)
	att := rc.runSingleNode(runCtx, job.target, guard.Emitter(), guard.StartedAt(), sharedPass, useSharedPass, forcedMethod)
	return finishBatchNodeStream(ctx, guard, att.res)
}

func (rc *batchRunContext) runSingleNode(ctx context.Context, target TargetNode, emitter *autoplan.StreamEmitter, startedAt time.Time,
	//xops:borrowed
	sharedPass *secret.SecretBox, useSharedPass bool, forcedMethod ports.PrivilegeMethod,
) batchNodeAttempt {
	s, req := rc.svc, rc.req
	if s.gate.IsHalted() {
		return batchNodeAttempt{res: makeNotStartedBatchResult(target, execution.StartPhaseAuthorize, "gate_halted", gate.ErrGateHalted, s.clock.Since(startedAt))}
	}
	if err := ctx.Err(); err != nil {
		return batchNodeAttempt{res: makeNotStartedBatchResult(target, execution.StartPhaseValidate, "canceled", cmp.Or(context.Cause(ctx), err), s.clock.Since(startedAt))}
	}
	nodeTarget, err := autoplan.ResolveBatchNodeCommand(req.Command, req.CommandIntent, req.ExecutionOverride, target.defaultProfile, s.defaultExecution, s.shellProbe != nil)
	if err != nil {
		return batchNodeAttempt{res: makeNotStartedBatchResult(target, execution.StartPhaseValidate, "invalid_node_profile", err, s.clock.Since(startedAt))}
	}
	execCtx, cancel := autoplan.ApplyOptionalTimeout(ctx, nodeTarget.Timeout())
	defer cancel()
	outW := autoplan.NewBoundedCaptureWriterWithTransform(execCtx, emitter, events.OutputStreamStdout, rc.maxOut, req.OutputTransform)
	errW := autoplan.NewBoundedCaptureWriterWithTransform(execCtx, emitter, events.OutputStreamStderr, rc.maxOut, req.OutputTransform)
	var outcome execution.ExecutionOutcome
	var execErr error
	effPriv := autoplan.ResolveBatchNodePrivilege(req.Privilege, target.privilege)
	if pol, hasPriv := effPriv.Get(); hasPriv && autoplan.HasActivePrivilege(effPriv) {
		privRes := s.execBatchPrivilegedWithLease(execCtx, req, target, nodeTarget, pol, rc.authBinding, s.enforceStrictPaths(), outW, errW, sharedPass, useSharedPass, forcedMethod)
		if privRes.needPrompt {
			return batchNodeAttempt{
				needPrompt:   true,
				methodLabel:  privRes.methodLabel,
				retryGroup:   privRes.retryGroup,
				probedMethod: privRes.probedMethod,
			}
		}
		outcome, execErr = privRes.outcome, privRes.err
	} else {
		outcome, execErr = s.execCommandWithLease(execCtx, target.plan, nodeTarget, rc.authBinding, s.enforceStrictPaths(), outW, errW)
	}
	outW.Flush()
	errW.Flush()
	stdout, outTrunc := outW.Snapshot()
	stderr, errTrunc := errW.Snapshot()
	stdoutFile, stderrFile, writeErr := autoplan.WriteBatchNodeOutputsWithLabel(s.scopedFS, req.OutputDir, defaultOutFilePerm, rc.fileLabels[target.nodeID], target.nodeID, stdout, stderr)
	finalErr := cmp.Or(execErr, writeErr)
	return batchNodeAttempt{res: BatchNodeResult{
		nodeID: target.nodeID, displayTarget: target.displayTarget, outcome: outcome, stdout: stdout, stderr: stderr,
		truncated:       outTrunc || errTrunc || autoplan.OutcomeTruncated(outcome),
		stdoutTruncated: outTrunc, stderrTruncated: errTrunc,
		duration:   algebraic.FromStdDuration(max(s.clock.Since(startedAt), 0)),
		stdoutFile: stdoutFile, stderrFile: stderrFile,
		errMsg: autoplan.ErrString(finalErr, ""), err: finalErr, valid: true,
	}}
}
