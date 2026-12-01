package automation

import (
	"context"
	"fmt"
	"maps"
	"slices"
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
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
)

type batchJob struct {
	index  int
	target TargetNode
	stream *events.OperationStream
}

// BatchExec 在 core/conc.Nursery（RunWait）有界并发监督下对多节点执行同一不可变 CommandPlan：
//   - 严格遵循 gate.WithAuthorized[security.CapExecute] 外包 pool.WithLease 嵌套序（ADR-008 / ADR-009）；
//   - 非 DirectOperator 配置档下对 Command.WorkDir 执行 Round-2 软链规范化与执行前 TOCTOU 复核；
//   - 两步审批绑定完全由排序后目标节点、连接计划摘要、命令摘要与显式参数确定（零门控前抽熵漂移）；
//   - 支持单节点独立隔离 OperationStream（确定性 EOF + panic defer 终态事件）与 ScopedRootFS --out-dir 原子落盘；
//   - 严分 OutcomeNotStarted 与 OutcomeUnknown，任一节点出现 OutcomeUnknown 时绝不重试并忠实上报 AuditOutcomeUnknown。
func (s *Service) BatchExec(ctx context.Context, req BatchExecRequest) (BatchExecReport, error) {
	defer autoplan.CloseAllStreams(req.OperationStream, req.NodeStreams)
	targets, concurrency, maxOut, err := s.validateAndPrepareBatch(ctx, req)
	if err != nil {
		return BatchExecReport{}, err
	}
	gateReq, err := s.buildBatchGateRequest(req, targets, concurrency)
	if err != nil {
		return BatchExecReport{}, err
	}
	return s.executeAuthorizedBatch(ctx, req, gateReq, targets, concurrency, maxOut)
}

func (s *Service) validateAndPrepareBatch(ctx context.Context, req BatchExecRequest) ([]TargetNode, int, uint64, error) {
	if err := s.validateBatchRequestFields(ctx, req); err != nil {
		return nil, 0, 0, err
	}
	concurrency, err := s.resolveConcurrency(req.Concurrency)
	if err != nil {
		return nil, 0, 0, err
	}
	maxOut := autoplan.PickIf(req.MaxOutputBytes == 0, req.Command.MaxOutputBytes(), req.MaxOutputBytes)
	if maxOut == 0 || maxOut > execution.MaxAllowedOutputBytes {
		return nil, 0, 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRange, domi18n.Str("field", "max_output_bytes"), domi18n.Uint64("value", maxOut), domi18n.Uint64("min", 1), domi18n.Uint64("max", execution.MaxAllowedOutputBytes))
	}
	targets, err := s.resolveBatchTargets(ctx, req)
	if err != nil {
		return nil, 0, 0, err
	}
	hasPriv := autoplan.BatchUsesPrivilege(toTargetMetas(targets), req.Privilege)
	if err := s.validateBatchPrivilegePorts(req, targets, hasPriv); err != nil {
		return nil, 0, 0, err
	}
	return targets, concurrency, maxOut, nil
}

func (s *Service) validateBatchRequestFields(ctx context.Context, req BatchExecRequest) error {
	if err := s.checkReady(ctx); err != nil {
		return err
	}
	if err := autoplan.ValidateBatchCommandPlan(req.Command); err != nil {
		return err
	}
	if prof, ok := req.ExecutionOverride.Get(); ok && !prof.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExecutionOverride"))
	}
	if r, ok := req.Risk.Get(); ok && !r.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	if err := autoplan.ValidateBatchPrivilegeOptionals(req.Privilege, req.PrivilegeTargetUser, req.PrivilegePasswordRef, req.PromptPrivilegePassword); err != nil {
		return err
	}
	if outDir, hasOut := req.OutputDir.Get(); hasOut {
		if !outDir.IsValid() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "OutputDir"))
		}
		if s.scopedFS == nil {
			return ErrScopedFSUnavailable
		}
	}
	return nil
}

// buildBatchBinding 将批量请求与排序目标投影为显式绑定入参，经 autoplan.BuildBatchBinding 编译两步审批操作绑定。
func buildBatchBinding(req BatchExecRequest, targets []TargetNode, concurrency int, cmdDigest security.Digest, paths []string) (security.OperationBinding, error) {
	return autoplan.BuildBatchBinding(autoplan.BatchBindingInput{
		Targets: toTargetMetas(targets), Concurrency: concurrency, FailFast: req.FailFast,
		OutputDir: req.OutputDir, ExecutionOverride: req.ExecutionOverride, CommandDigest: cmdDigest,
		CLIPrivilege: req.Privilege, TargetUser: req.PrivilegeTargetUser,
		PasswordRef: req.PrivilegePasswordRef, PromptPassword: req.PromptPrivilegePassword,
	}, paths)
}

func (s *Service) buildBatchGateRequest(req BatchExecRequest, targets []TargetNode, concurrency int) (gate.GateRequest[security.CapExecute], error) {
	cmdDigest, err := req.Command.Digest()
	if err != nil {
		return autoplan.ZeroVal[gate.GateRequest[security.CapExecute]](), err
	}
	var paths []string
	var canonFn gate.CanonicalizeFunc
	if wd, ok := req.Command.WorkDir().Get(); ok && wd.IsValid() {
		paths = []string{wd.String()}
		if s.enforceStrictPaths() {
			canonFn = s.makeBatchWorkDirCanonicalizer(req, targets, concurrency, cmdDigest, wd)
		}
	}
	binding, err := buildBatchBinding(req, targets, concurrency, cmdDigest, paths)
	if err != nil {
		return autoplan.ZeroVal[gate.GateRequest[security.CapExecute]](), err
	}
	effRisk := security.RiskModerate.Join(req.Risk.OrElse(security.RiskSafe))
	if autoplan.BatchUsesPrivilege(toTargetMetas(targets), req.Privilege) {
		effRisk = effRisk.Join(security.RiskDangerous)
	}
	return gate.NewGateRequest[security.CapExecute](gate.GateRequestSpec[security.CapExecute]{
		Binding: binding, Risk: effRisk,
		ScopeSummary: fmt.Sprintf("batch exec (%d nodes): %s", len(targets), req.Command.RedactedSummary()),
		Paths:        paths, CommandTexts: cmdtexts.FromCommandPlan(req.Command),
		Canonicalize: canonFn, Approval: req.Approval, OperationStream: req.OperationStream,
	})
}

func (s *Service) makeBatchWorkDirCanonicalizer(req BatchExecRequest, targets []TargetNode, concurrency int, cmdDigest security.Digest, wd pathalg.RemotePath) gate.CanonicalizeFunc {
	return func(ctx context.Context) (gate.CanonicalizeResult, error) {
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

func (s *Service) executeAuthorizedBatch(ctx context.Context, req BatchExecRequest, gateReq gate.GateRequest[security.CapExecute], targets []TargetNode, concurrency int, maxOut uint64) (BatchExecReport, error) {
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
		if outDir, hasOut := req.OutputDir.Get(); hasOut {
			if eErr := s.scopedFS.EnsureRoot(outDir, defaultOutDirPerm); eErr != nil {
				return eErr
			}
		}
		results, runErr := s.runBatchWorkers(authCtx, req, targets, concurrency, maxOut, auth.Binding(), auth.TraceID(), auth.OperationID())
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

func (s *Service) runBatchWorkers(ctx context.Context, req BatchExecRequest, targets []TargetNode, concurrency int, maxOut uint64, authBinding security.OperationBinding, traceID security.TraceID, opID security.OperationID) ([]BatchNodeResult, error) {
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
	hasPriv := autoplan.BatchUsesPrivilege(toTargetMetas(targets), req.Privilege)
	var runErr error
	if hasPriv && req.PromptPrivilegePassword && req.PrivilegePasswordRef.IsNone() {
		runErr = s.runBatchSequentialPrompt(runCtx, req, jobs, results, maxOut, authBinding, traceID, opID, cancelRun)
	} else {
		jobsCh := make(chan batchJob, len(jobs))
		for _, job := range jobs {
			jobsCh <- job
		}
		close(jobsCh)
		runErr = conc.RunWait(runCtx, func(_ context.Context, n *conc.Nursery) error {
			for range min(concurrency, len(targets)) {
				if gErr := n.Go(func(workerCtx context.Context) error {
					return s.consumeBatchJobs(workerCtx, req, jobsCh, results, maxOut, authBinding, traceID, opID, cancelRun)
				}); gErr != nil {
					return gErr
				}
			}
			return nil
		})
	}
	fillMissingBatchResults(targets, results, runCtx, runErr, s.gate.IsHalted())
	return results, runErr
}

func prepareBatchJobs(targets []TargetNode, prebound map[inventory.NodeID]*events.OperationStream, factory NodeStreamFactory, traceID security.TraceID, opID security.OperationID) ([]batchJob, []*events.OperationStream, error) {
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

func (s *Service) consumeBatchJobs(ctx context.Context, req BatchExecRequest, jobsCh <-chan batchJob, results []BatchNodeResult, maxOut uint64, authBinding security.OperationBinding, traceID security.TraceID, opID security.OperationID, cancelRun context.CancelCauseFunc) error {
	for job := range jobsCh {
		res := s.execBatchNode(ctx, req, job, maxOut, authBinding, traceID, opID)
		results[job.index] = res
		if s.gate.IsHalted() {
			cancelRun(gate.ErrGateHalted)
		} else if req.FailFast && !res.Succeeded() {
			cancelRun(autoplan.FirstErr(res.err, ErrBatchFailed))
		}
	}
	return nil
}

func (s *Service) execBatchNode(ctx context.Context, req BatchExecRequest, job batchJob, maxOut uint64, authBinding security.OperationBinding, traceID security.TraceID, opID security.OperationID) BatchNodeResult {
	return s.execBatchNodeWithPass(ctx, req, job, maxOut, authBinding, traceID, opID, nil, false)
}

func (s *Service) execBatchNodeWithPass(
	ctx context.Context,
	req BatchExecRequest,
	job batchJob,
	maxOut uint64,
	authBinding security.OperationBinding,
	traceID security.TraceID,
	opID security.OperationID,
	//xops:borrowed
	sharedPass *secret.SecretBox,
	useSharedPass bool,
) BatchNodeResult {
	// LIFO 顺序：先注册 CloseStream，再注册 EmitCompleted，确保节点回调 panic 时仍先发射终态事件再确定性 EOF。
	defer autoplan.CloseStream(job.stream)
	startedAt := s.clock.Now().UTC().Round(0)
	emitter := autoplan.NewStreamEmitter(job.stream, s.clock, traceID, opID, algebraic.Some(job.target.nodeID), security.CapabilityExecute)
	emitter.EmitStarted(ctx, "batch_exec_node", algebraic.Some(job.target.plan.PlanDigest()), req.Command.RedactedSummary())

	var res BatchNodeResult
	panicked := true
	defer func() {
		if panicked {
			emitter.EmitCompleted(ctx, startedAt, nil, false, "operation_panicked", "batch node execution panicked")
			return
		}
		code, msg := autoplan.BatchNodeCompletedMeta(res.IsValid(), res.Succeeded(), res.IsOutcomeUnknown(), res.errMsg)
		emitter.EmitCompleted(ctx, startedAt, res.outcome, res.Succeeded(), code, msg)
	}()

	res = s.runSingleNodeCommand(ctx, req, job.target, maxOut, authBinding, emitter, startedAt, sharedPass, useSharedPass)
	panicked = false
	return res
}

func (s *Service) runSingleNodeCommand(
	ctx context.Context,
	req BatchExecRequest,
	target TargetNode,
	maxOut uint64,
	authBinding security.OperationBinding,
	emitter *autoplan.StreamEmitter,
	startedAt time.Time,
	//xops:borrowed
	sharedPass *secret.SecretBox,
	useSharedPass bool,
) BatchNodeResult {
	if s.gate.IsHalted() {
		return makeNotStartedBatchResult(target.nodeID, execution.StartPhaseAuthorize, "gate_halted", gate.ErrGateHalted, s.clock.Since(startedAt))
	}
	if err := ctx.Err(); err != nil {
		return makeNotStartedBatchResult(target.nodeID, execution.StartPhaseValidate, "canceled", autoplan.FirstErr(context.Cause(ctx), err), s.clock.Since(startedAt))
	}
	cmdPlan, err := autoplan.EffectiveBatchCommand(req.Command, req.ExecutionOverride, target.defaultProfile, s.defaultExecution)
	if err != nil {
		return makeNotStartedBatchResult(target.nodeID, execution.StartPhaseValidate, "invalid_node_profile", err, s.clock.Since(startedAt))
	}
	execCtx, cancel := autoplan.ApplyOptionalTimeout(ctx, cmdPlan.Timeout())
	defer cancel()
	outW := autoplan.NewBoundedCaptureWriter(execCtx, emitter, events.OutputStreamStdout, maxOut)
	errW := autoplan.NewBoundedCaptureWriter(execCtx, emitter, events.OutputStreamStderr, maxOut)
	var outcome execution.ExecutionOutcome
	var execErr error
	effPriv := autoplan.ResolveBatchNodePrivilege(req.Privilege, target.privilege)
	if pol, hasPriv := effPriv.Get(); hasPriv && autoplan.HasActivePrivilege(effPriv) {
		outcome, execErr = s.execBatchPrivilegedWithLease(execCtx, req, target, cmdPlan, pol, authBinding, s.enforceStrictPaths(), outW, errW, sharedPass, useSharedPass)
	} else {
		outcome, execErr = s.execCommandWithLease(execCtx, target.plan, cmdPlan, authBinding, s.enforceStrictPaths(), outW, errW)
	}
	stdout, outTrunc := outW.Snapshot()
	stderr, errTrunc := errW.Snapshot()
	stdoutFile, stderrFile, writeErr := s.writeNodeOutputsIfConfigured(req.OutputDir, target.nodeID, stdout, stderr)
	finalErr := autoplan.FirstErr(execErr, writeErr)
	return BatchNodeResult{
		nodeID: target.nodeID, outcome: outcome, stdout: stdout, stderr: stderr,
		truncated:  outTrunc || errTrunc || autoplan.OutcomeTruncated(outcome),
		duration:   algebraic.FromStdDuration(max(s.clock.Since(startedAt), 0)),
		stdoutFile: stdoutFile, stderrFile: stderrFile,
		errMsg: autoplan.ErrString(finalErr, ""), err: finalErr, valid: true,
	}
}
