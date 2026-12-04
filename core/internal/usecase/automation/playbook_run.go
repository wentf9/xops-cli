package automation

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
)

// playbookRunContext 封装单次已授权 Playbook 运行的共享不可变快照与中止协调状态。
//
//xops:failclosed
type playbookRunContext struct {
	svc          *Service
	req          PlaybookRequest
	prep         playbookPrepared
	sources      map[string][]byte
	authBinding  security.OperationBinding
	traceID      security.TraceID
	opID         security.OperationID
	batchEmitter *autoplan.StreamEmitter
	probedPrivMu sync.Mutex
	probedPriv   map[inventory.NodeID]probedNodePrivilege
	promptMu     *conc.CtxMutex
	aborted      atomic.Bool
	valid        bool
}

func (rc *playbookRunContext) runAllNodes(ctx context.Context) ([]playbook.StepExecutionRecord, bool, error) {
	jobs, factoryStreams, err := prepareBatchJobs(rc.prep.targets, rc.req.NodeStreams, rc.req.NodeStreamFactory, rc.traceID, rc.opID)
	defer func() {
		for _, st := range factoryStreams {
			autoplan.CloseStream(st)
		}
	}()
	if err != nil {
		return nil, false, err
	}
	steps := rc.req.Playbook.StepSlice()
	jobsCh := make(chan batchJob, len(jobs))
	for _, job := range jobs {
		jobsCh <- job
	}
	close(jobsCh)
	var recMu sync.Mutex
	completedNodes := make(map[inventory.NodeID]bool, len(jobs))
	allRecords := make([]playbook.StepExecutionRecord, 0, len(jobs)*len(steps))
	runCtx, cancelRun := context.WithCancelCause(ctx)
	defer cancelRun(nil)
	runErr := conc.RunWait(runCtx, func(_ context.Context, n *conc.Nursery) error {
		for range min(rc.prep.concurrency, len(jobs)) {
			if gErr := n.Go(func(workerCtx context.Context) error {
				for job := range jobsCh {
					nodeRecs := rc.runPlaybookNode(workerCtx, job, steps, cancelRun)
					recMu.Lock()
					completedNodes[job.target.nodeID] = true
					allRecords = append(allRecords, nodeRecs...)
					recMu.Unlock()
				}
				return nil
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	allRecords = rc.backfillMissingNodeRecords(runCtx, allRecords, completedNodes, steps, runErr)
	return allRecords, rc.aborted.Load(), runErr
}

func (rc *playbookRunContext) backfillMissingNodeRecords(ctx context.Context, records []playbook.StepExecutionRecord, completed map[inventory.NodeID]bool, steps []playbook.Step, runErr error) []playbook.StepExecutionRecord {
	reason := autoplan.AbortReasonForContext(rc.svc.gate.IsHalted(), rc.aborted.Load(), autoplan.FirstErr(runErr, context.Cause(ctx), ctx.Err()))
	for _, target := range rc.prep.targets {
		if completed[target.nodeID] {
			continue
		}
		for _, st := range steps {
			records = append(records, autoplan.BuildSimpleStepRecord(target.nodeID, st.ID(), playbook.StepStatusAborted, algebraic.None[execution.ExecutionOutcome](), algebraic.ZeroDuration(), reason))
		}
	}
	return records
}

func (rc *playbookRunContext) runPlaybookNode(ctx context.Context, job batchJob, steps []playbook.Step, cancelRun context.CancelCauseFunc) []playbook.StepExecutionRecord {
	defer autoplan.CloseStream(job.stream)
	startedAt := rc.svc.clock.Now().UTC().Round(0)
	nodeEmitter := autoplan.NewStreamEmitter(job.stream, rc.svc.clock, rc.traceID, rc.opID, algebraic.Some(job.target.nodeID), security.CapabilityExecute)
	nodeEmitter.EmitStarted(ctx, "playbook_node", algebraic.Some(job.target.plan.PlanDigest()), rc.req.Playbook.Name())

	var records []playbook.StepExecutionRecord
	panicked := true
	defer func() {
		if panicked {
			nodeEmitter.EmitCompleted(ctx, startedAt, nil, false, "operation_panicked", "playbook node execution panicked")
			return
		}
		out, ok, code, msg := autoplan.SummarizeNodePlaybookTerminal(records)
		nodeEmitter.EmitCompleted(ctx, startedAt, out, ok, code, msg)
	}()

	records = rc.executeNodeSteps(ctx, job.target, steps, nodeEmitter, cancelRun)
	panicked = false
	return records
}

func (rc *playbookRunContext) executeNodeSteps(ctx context.Context, target TargetNode, steps []playbook.Step, nodeEmitter *autoplan.StreamEmitter, cancelRun context.CancelCauseFunc) []playbook.StepExecutionRecord {
	records := make([]playbook.StepExecutionRecord, 0, len(steps))
	nodeStopped, stopReason := false, ""
	for _, st := range steps {
		if nodeStopped || rc.aborted.Load() || rc.svc.gate.IsHalted() || ctx.Err() != nil {
			reason := autoplan.PickIf(stopReason != "", stopReason, autoplan.AbortReasonForContext(rc.svc.gate.IsHalted(), rc.aborted.Load(), ctx.Err()))
			rec := autoplan.BuildSimpleStepRecord(target.nodeID, st.ID(), playbook.StepStatusAborted, algebraic.None[execution.ExecutionOutcome](), algebraic.ZeroDuration(), reason)
			records = append(records, rec)
			rc.emitStepToBoth(ctx, nodeEmitter, rec)
			continue
		}
		if !st.MatchesTags(target.tags) {
			rec := autoplan.BuildSimpleStepRecord(target.nodeID, st.ID(), playbook.StepStatusSkipped, algebraic.None[execution.ExecutionOutcome](), algebraic.ZeroDuration(), "step tags not matched")
			records = append(records, rec)
			rc.emitStepToBoth(ctx, nodeEmitter, rec)
			continue
		}
		rec := rc.executeSingleStep(ctx, target, st, nodeEmitter)
		records = append(records, rec)
		rc.emitStepToBoth(ctx, nodeEmitter, rec)
		// OutcomeUnknown 严禁在 OnErrorContinue 下继续向不确定主机执行后续变更（ADR-016）：
		// 除 OnErrorAbort 升级为全盘中止外，均强制停止当前节点后续步骤且不影响独立兄弟节点。
		if unknown := rec.Status() == playbook.StepStatusOutcomeUnknown; unknown || rec.Status() == playbook.StepStatusFailed {
			nodeStopped, stopReason = rc.applyStopDecision(rc.req.Playbook.EffectiveOnError(st), st.ID(), unknown, cancelRun)
		}
	}
	return records
}

// applyStopDecision 经 autoplan.PlaybookStopDecision 计算节点停止决策；全盘中止时置位中止标记并以 ErrPlaybookAborted 取消全部兄弟节点。
func (rc *playbookRunContext) applyStopDecision(pol playbook.OnErrorPolicy, stepID playbook.StepID, outcomeUnknown bool, cancelRun context.CancelCauseFunc) (bool, string) {
	stop, abort, reason := autoplan.PlaybookStopDecision(pol, stepID, outcomeUnknown)
	if abort {
		rc.aborted.Store(true)
		cancelRun(ErrPlaybookAborted)
	}
	return stop, reason
}

func (rc *playbookRunContext) emitStepToBoth(ctx context.Context, nodeEmitter *autoplan.StreamEmitter, rec playbook.StepExecutionRecord) {
	pbID := rc.req.Playbook.ID()
	nodeEmitter.EmitStep(ctx, pbID, rec)
	rc.batchEmitter.EmitStep(ctx, pbID, rec)
}
