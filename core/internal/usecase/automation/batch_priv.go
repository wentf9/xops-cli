package automation

import (
	"context"
	"io"
	"slices"
	"sync"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Service) validateBatchPrivilegePorts(req BatchExecRequest, metas []autoplan.TargetMeta, hasPrivilege bool) error {
	if !hasPrivilege {
		return nil
	}
	if s.escalator == nil {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
	}
	if autoplan.BatchNeedsVault(metas, req.Privilege, req.PrivilegePasswordRef, req.PrivilegePromptMode) && s.vault == nil {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
	}
	if autoplan.BatchNeedsForcedPrompt(metas, req.Privilege, req.PrivilegePasswordRef, req.PrivilegePromptMode) && (s.interaction == nil || !s.interaction.CanInteract()) {
		return domi18n.EF(ports.ErrInteractionUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InteractionPort"))
	}
	return nil
}

// runForcedPrompt 在显式强制交互提示模式（PrivilegePromptForce && PasswordRef.IsNone）下执行严格分流：
//  1. 非提权与节点级 NonInteractive 节点在任何 PromptSecret 闭包外并发运行（0 SecretBox 驻留内存）；
//  2. method=auto 且非 NonInteractive 节点在提示前于并发 Nursery 中只读探测具体提权工具（sudo > doas > su），
//     归属明确认证域后与具体 sudo/doas/su 节点合并按 job.index 排序；
//  3. 按 privpass.PromptGroup（PromptGroupUser 先于 PromptGroupTarget）独立提示并在单协程顺序循环（0 n.Go）中执行，
//     从结构上保证 su 绝不会收到 sudo/doas 口令，且 FailFast / GateHalted / ErrInteractionCanceled / panic 兜底跨全部分区一致。
func (rc *batchRunContext) runForcedPrompt(ctx, runCtx context.Context, jobs []batchJob) error {
	nonForced, forcedAuto, forcedJobs := partitionForcedBatchJobs(rc.req, jobs)
	var runErr error
	if len(nonForced) > 0 {
		runErr = rc.runConcurrentWorkers(ctx, runCtx, nonForced)
	}
	if len(forcedAuto) > 0 && rc.stopErr(runCtx) == nil {
		probed, probeErr := rc.probeForcedAutoJobs(ctx, runCtx, forcedAuto)
		forcedJobs = append(forcedJobs, probed...)
		runErr = autoplan.FirstErr(runErr, probeErr)
	}
	if len(forcedJobs) > 0 {
		promptErr := rc.runGroupedPromptJobs(ctx, runCtx, forcedJobs)
		runErr = autoplan.FirstErr(runErr, promptErr)
	}
	return runErr
}

func partitionForcedBatchJobs(req BatchExecRequest, jobs []batchJob) (nonForced, forcedAuto []batchJob, forcedConcrete []deferredBatchJob) {
	for _, job := range jobs {
		p := autoplan.ClassifyBatchForcedTarget(req.Privilege, job.target.privilege, req.PrivilegePasswordRef, req.PrivilegePromptMode)
		switch p.Kind {
		case autoplan.ForcedBatchTargetConcrete:
			forcedConcrete = append(forcedConcrete, deferredBatchJob{
				job: job, methodLabel: p.MethodLabel, retryGroup: p.Group, forcedMethod: p.Method,
			})
		case autoplan.ForcedBatchTargetAuto:
			forcedAuto = append(forcedAuto, job)
		default:
			nonForced = append(nonForced, job)
		}
	}
	return nonForced, forcedAuto, forcedConcrete
}

func (rc *batchRunContext) probeForcedAutoJobs(ctx, runCtx context.Context, autoJobs []batchJob) ([]deferredBatchJob, error) {
	jobsCh := make(chan batchJob, len(autoJobs))
	for _, job := range autoJobs {
		jobsCh <- job
	}
	close(jobsCh)
	var mu sync.Mutex
	var probed []deferredBatchJob
	probeErr := conc.RunWait(runCtx, func(_ context.Context, n *conc.Nursery) error {
		for range min(rc.concurrency, len(autoJobs)) {
			if gErr := n.Go(func(workerCtx context.Context) error {
				return rc.consumeForcedAutoProbes(ctx, workerCtx, jobsCh, &mu, &probed)
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	if probeErr != nil {
		rc.cancelRun(probeErr)
	}
	return probed, probeErr
}

func (rc *batchRunContext) consumeForcedAutoProbes(ctx, workerCtx context.Context, jobsCh <-chan batchJob, mu *sync.Mutex, probed *[]deferredBatchJob) error {
	for job := range jobsCh {
		out := rc.probeForcedAutoNode(ctx, workerCtx, job)
		if out.needDef {
			mu.Lock()
			*probed = append(*probed, out.deferred)
			mu.Unlock()
			continue
		}
		rc.results[job.index] = out.res
		rc.maybeCancel(out.res)
	}
	return nil
}

func (rc *batchRunContext) probeForcedAutoNode(ctx, workerCtx context.Context, job batchJob) concurrentBatchOutcome {
	s := rc.svc
	guard := s.startBatchNodeStream(ctx, job, rc.req.Command.RedactedSummary(), rc.traceID, rc.opID)
	handedOff := false
	defer func() {
		if !handedOff {
			guard.FinishOnPanic(ctx)
		}
	}()
	if s.gate.IsHalted() {
		res := makeNotStartedBatchResult(job.target.nodeID, execution.StartPhaseAuthorize, "gate_halted", gate.ErrGateHalted, s.clock.Since(guard.StartedAt()))
		return concurrentBatchOutcome{res: finishBatchNodeStream(ctx, guard, res)}
	}
	if err := workerCtx.Err(); err != nil {
		res := makeNotStartedBatchResult(job.target.nodeID, execution.StartPhaseValidate, "canceled", autoplan.FirstErr(context.Cause(workerCtx), err), s.clock.Since(guard.StartedAt()))
		return concurrentBatchOutcome{res: finishBatchNodeStream(ctx, guard, res)}
	}
	var method ports.PrivilegeMethod
	var enteredLease bool
	leaseErr := s.pool.WithLease(workerCtx, job.target.plan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		var err error
		method, err = autoplan.ProbeAutoPrivilegeMethod(leaseCtx, lease)
		return err
	})
	if leaseErr != nil || !method.IsValid() {
		err := autoplan.FirstErr(leaseErr, domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto")))
		phase := autoplan.PickIf(enteredLease, execution.StartPhaseSessionOpen, execution.StartPhaseDial)
		code := autoplan.PickIf(enteredLease, "privilege_method_failed", "lease_failed")
		res := makeNotStartedBatchResult(job.target.nodeID, phase, code, err, s.clock.Since(guard.StartedAt()))
		return concurrentBatchOutcome{res: finishBatchNodeStream(ctx, guard, res)}
	}
	handedOff = true
	return concurrentBatchOutcome{
		deferred: deferredBatchJob{
			job: job, guard: guard, methodLabel: method.String(),
			retryGroup: privpass.PromptGroupForMethod(method), forcedMethod: method,
		},
		needDef: true,
	}
}

type deferredBatchJob struct {
	job          batchJob
	guard        *autoplan.BatchNodeStreamGuard
	methodLabel  string
	retryGroup   privpass.PromptGroup
	forcedMethod ports.PrivilegeMethod
}

// runGroupedPromptJobs 在并发阶段汇合后的主协程内按提权认证域分组（PromptGroupUser 先于 PromptGroupTarget）
// 执行单次提示并顺序循环执行（0 n.Go），统一服务按需延迟重试（guard 已启动）与强制交互分组（guard 按需启动），
// 杜绝异构 sudo/su 批量混用口令，并经 batchNodeStreamGuard 在正常完成、失败中止与 panic 全路径保障确定性终态。
func (rc *batchRunContext) runGroupedPromptJobs(ctx, runCtx context.Context, jobs []deferredBatchJob) error {
	defer func() {
		for _, d := range jobs {
			d.guard.FinishOnPanic(ctx)
		}
	}()
	slices.SortFunc(jobs, func(a, b deferredBatchJob) int { return a.job.index - b.job.index })
	groups := autoplan.PartitionByPromptGroup(jobs, func(d deferredBatchJob) privpass.PromptGroup { return d.retryGroup })
	var firstPromptErr error
	for _, group := range groups {
		if len(group) == 0 {
			continue
		}
		if rc.stopErr(runCtx) != nil {
			rc.abortPendingPromptJobs(ctx, runCtx, group)
			continue
		}
		if err := rc.runPromptBatchGroup(ctx, runCtx, group); err != nil {
			firstPromptErr = autoplan.FirstErr(firstPromptErr, err)
			if autoplan.ShouldCancelAfterPromptErr(rc.req.FailFast, err) {
				rc.cancelRun(err)
			}
		}
	}
	return firstPromptErr
}

func (rc *batchRunContext) stopErr(runCtx context.Context) error {
	if rc.svc.gate.IsHalted() {
		return gate.ErrGateHalted
	}
	return runCtx.Err()
}

func (rc *batchRunContext) runPromptBatchGroup(ctx, runCtx context.Context, group []deferredBatchJob) error {
	promptErr := privpass.PromptSecret(ctx, rc.svc.interaction, group[0].methodLabel, "batch", func(passBox *secret.SecretBox) error {
		rc.runPromptGroupWithPass(ctx, runCtx, group, passBox)
		return nil
	})
	if promptErr != nil {
		rc.finishPendingPromptJobs(ctx, group, execution.StartPhaseRequestRejected, "privilege_prompt_failed", promptErr)
	}
	return promptErr
}

func (rc *batchRunContext) runPromptGroupWithPass(ctx, runCtx context.Context, group []deferredBatchJob,
	//xops:borrowed
	passBox *secret.SecretBox,
) {
	for i, d := range group {
		if rc.stopErr(runCtx) != nil {
			rc.abortPendingPromptJobs(ctx, runCtx, group[i:])
			return
		}
		var res BatchNodeResult
		if d.guard == nil {
			res = rc.execNodeWithPass(ctx, runCtx, d.job, passBox, true, d.forcedMethod)
		} else {
			att := rc.runSingleNode(runCtx, d.job.target, d.guard.Emitter(), d.guard.StartedAt(), passBox, true, d.forcedMethod)
			res = finishBatchNodeStream(ctx, d.guard, att.res)
		}
		rc.results[d.job.index] = res
		rc.maybeCancel(res)
	}
}

func (rc *batchRunContext) maybeCancel(res BatchNodeResult) {
	if rc.svc.gate.IsHalted() {
		rc.cancelRun(gate.ErrGateHalted)
		return
	}
	if rc.req.FailFast && !res.Succeeded() {
		rc.cancelRun(autoplan.FirstErr(res.err, ErrBatchFailed))
	}
}

func (rc *batchRunContext) abortPendingPromptJobs(ctx, runCtx context.Context, group []deferredBatchJob) {
	phase, code, err := execution.StartPhaseValidate, "canceled", autoplan.FirstErr(context.Cause(runCtx), runCtx.Err())
	if rc.svc.gate.IsHalted() {
		phase, code, err = execution.StartPhaseAuthorize, "gate_halted", gate.ErrGateHalted
	}
	rc.finishPendingPromptJobs(ctx, group, phase, code, err)
}

func (rc *batchRunContext) finishPendingPromptJobs(ctx context.Context, group []deferredBatchJob, phase execution.StartPhase, code string, err error) {
	for _, d := range group {
		if d.guard != nil {
			if d.guard.IsFinished() {
				continue
			}
			res := makeNotStartedBatchResult(d.job.target.nodeID, phase, code, err, rc.svc.clock.Since(d.guard.StartedAt()))
			rc.results[d.job.index] = finishBatchNodeStream(ctx, d.guard, res)
			continue
		}
		if !rc.results[d.job.index].IsValid() {
			rc.results[d.job.index] = makeNotStartedBatchResult(d.job.target.nodeID, phase, code, err, 0)
		}
	}
}

type batchPrivAttempt struct{ outcome execution.ExecutionOutcome }

type batchPrivResult struct {
	outcome     execution.ExecutionOutcome
	needPrompt  bool
	methodLabel string
	retryGroup  privpass.PromptGroup
	err         error
}

func (s *Service) execBatchPrivilegedWithLease(ctx context.Context, req BatchExecRequest, target TargetNode, cmd execution.CommandPlan, policy inventory.PrivilegePolicy, authBinding security.OperationBinding, verifyWorkDir bool, stdout, stderr io.Writer,
	//xops:borrowed
	sharedPass *secret.SecretBox, useSharedPass bool, forcedMethod ports.PrivilegeMethod,
) batchPrivResult {
	targetHop, ok := target.plan.Target()
	if !ok {
		err := domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "target_hop"))
		return batchPrivResult{outcome: autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err), err: err}
	}
	if s.escalator == nil {
		err := domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
		return batchPrivResult{outcome: autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "escalator_unavailable", err), err: err}
	}
	if useSharedPass {
		out, _, _, err := s.runBatchPrivilegedLeaseWithBox(ctx, req, target, targetHop, cmd, policy, sharedPass, false, forcedMethod, authBinding, verifyWorkDir, stdout, stderr)
		return batchPrivResult{outcome: out, err: err}
	}
	spec := privpass.Spec{
		Sources: privpass.CredentialSources{
			RequestRef: req.PrivilegePasswordRef, PromptMode: req.PrivilegePromptMode,
			NodeRef: target.privilegePasswordRef, TargetHop: targetHop,
		},
		NonInteractive: policy.NonInteractive(), AllowLoginFallback: privpass.PolicyAllowsLoginFallback(policy),
		DeferPrompt: true, MethodLabel: policy.Method().String(), NodeID: target.nodeID.String(),
		Vault: s.vault, Interaction: s.interaction,
	}
	execRes := privpass.Execute[batchPrivAttempt](ctx, spec, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[batchPrivAttempt] {
		out, probed, escCalled, err := s.runBatchPrivilegedLeaseWithBox(ctx, req, target, targetHop, cmd, policy, passBox, in.LoginFallbackOnly, forcedMethod, authBinding, verifyWorkDir, stdout, stderr)
		unretryable := !escCalled || !out.IsValid() || out.Kind() != execution.OutcomeKindNotStarted
		return privpass.AttemptResult[batchPrivAttempt]{
			Value: batchPrivAttempt{outcome: out}, ProbedMethod: probed, Unretryable: unretryable, Err: err,
		}
	})
	// 须先于 !execRes.ErrFromAttempt 透传延迟提示标记，避免 PrivilegePromptForce + DeferPrompt=true
	// 因尚未进入 attempt（ErrFromAttempt==false）而被误吞为 privilege_prestart_failed。
	if execRes.NeedsPromptRetry {
		return batchPrivResult{
			outcome:     execRes.Value.outcome,
			needPrompt:  true,
			methodLabel: execRes.MethodLabel,
			retryGroup:  execRes.RetryGroup,
			err:         execRes.Err,
		}
	}
	if !execRes.ErrFromAttempt {
		err := autoplan.FirstErr(execRes.Err, ctx.Err(), ports.ErrClosed)
		return batchPrivResult{
			outcome: autoplan.MakeNotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_prestart_failed", err),
			err:     err,
		}
	}
	return batchPrivResult{
		outcome:     execRes.Value.outcome,
		methodLabel: execRes.MethodLabel,
		retryGroup:  execRes.RetryGroup,
		err:         execRes.Err,
	}
}

func (s *Service) runBatchPrivilegedLeaseWithBox(ctx context.Context, req BatchExecRequest, target TargetNode, targetHop plan.HopSpec, cmd execution.CommandPlan, policy inventory.PrivilegePolicy,
	//xops:borrowed
	passBox *secret.SecretBox, loginFallbackOnly bool, forcedMethod ports.PrivilegeMethod, authBinding security.OperationBinding, verifyWorkDir bool, stdout, stderr io.Writer,
) (execution.ExecutionOutcome, ports.PrivilegeMethod, bool, error) {
	var outcome execution.ExecutionOutcome
	var probed ports.PrivilegeMethod
	var enteredLease, escalatorCalled bool
	leaseErr := s.pool.WithLease(ctx, target.plan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		var err error
		outcome, escalatorCalled, probed, err = s.runBatchPrivilegedInLease(
			leaseCtx, lease, req, targetHop, cmd, policy, passBox, loginFallbackOnly, forcedMethod, authBinding, verifyWorkDir, stdout, stderr,
		)
		return err
	})
	finalOut, finalErr := autoplan.FinalizePrivilegedOutcome(ctx, outcome, leaseErr, true, enteredLease, escalatorCalled)
	return finalOut, probed, escalatorCalled, finalErr
}

func (s *Service) runBatchPrivilegedInLease(
	ctx context.Context,
	//xops:borrowed
	lease *pool.Lease,
	req BatchExecRequest,
	targetHop plan.HopSpec,
	cmd execution.CommandPlan,
	policy inventory.PrivilegePolicy,
	//xops:borrowed
	passBox *secret.SecretBox,
	loginFallbackOnly bool,
	forcedMethod ports.PrivilegeMethod,
	authBinding security.OperationBinding,
	verifyWorkDir bool,
	stdout, stderr io.Writer,
) (execution.ExecutionOutcome, bool, ports.PrivilegeMethod, error) {
	if err := verifyCommandWorkDirInLease(ctx, lease, authBinding, verifyWorkDir, cmd.WorkDir()); err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseAuthorize, "workdir_scope_escalated", err), false, ports.PrivilegeMethodInvalid, err
	}
	reprojCmd, err := autoplan.ReprojectPrivilegeDialect(ctx, lease, s.shellProbe, cmd)
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseSessionOpen, "privilege_dialect_failed", err), false, ports.PrivilegeMethodInvalid, err
	}
	method, err := resolveBatchPrivilegeMethodInLease(ctx, lease, policy, forcedMethod)
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseSessionOpen, "privilege_method_failed", err), false, ports.PrivilegeMethodInvalid, err
	}
	privReq, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:         method,
		Command:        reprojCmd,
		TargetUser:     req.PrivilegeTargetUser,
		NonInteractive: policy.NonInteractive(),
		Timeout:        reprojCmd.Timeout(),
		PromptPattern:  policy.PromptPattern(),
	})
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_privilege_request", err), false, method, err
	}
	var effBox *secret.SecretBox
	if privpass.ShouldUseBoxForMethod(method, loginFallbackOnly) {
		effBox = passBox
	}
	streams := ports.ExecStreams{
		Stdout: stdout,
		Stderr: stderr,
		Env:    autoplan.FilterSendEnv(targetHop, s.env),
	}
	out, runErr := s.escalator.RunPrivileged(ctx, lease, privReq, effBox, streams)
	return autoplan.ClassifyPrivilegeOutcome(ctx, out, runErr), true, method, runErr
}

func resolveBatchPrivilegeMethodInLease(
	ctx context.Context,
	//xops:borrowed
	lease *pool.Lease,
	policy inventory.PrivilegePolicy,
	forcedMethod ports.PrivilegeMethod,
) (ports.PrivilegeMethod, error) {
	if forcedMethod.IsValid() {
		return forcedMethod, nil
	}
	if m, ok := autoplan.MapConcretePrivilegeMethod(policy.Method()); ok {
		return m, nil
	}
	if policy.Method() != inventory.PrivilegePolicyAuto {
		return ports.PrivilegeMethodInvalid, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege.method"))
	}
	return autoplan.ProbeAutoPrivilegeMethod(ctx, lease)
}
