package automation

import (
	"bytes"
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// sourceLoader 投影本服务的本地 FS 端口与各类别字节上限为双模态本地源加载器只读快照（加载逻辑下沉至 autoplan.LocalSourceLoader）。
func (s *Service) sourceLoader() autoplan.LocalSourceLoader {
	return autoplan.LocalSourceLoader{
		ScopedFS: s.scopedFS, OperatorReadFS: s.operatorReadFS,
		MaxScriptBytes: s.maxScriptBytes, MaxCopyBytes: s.maxCopyBytes, MaxTemplateBytes: s.maxTemplateBytes,
	}
}

// executeSingleStep 穷尽分派 5 类封闭 playbook.StepAction（含 fail-closed default），
// 并为普通步骤执行确定性安全重试：OutcomeUnknown 永不重试、StepEnsure 严禁整步盲目重跑、退避 100% 走 ports.Clock（0 time.Sleep）。
func (rc *playbookRunContext) executeSingleStep(ctx context.Context, target TargetNode, step playbook.Step, nodeEmitter *autoplan.StreamEmitter) playbook.StepExecutionRecord {
	startedAt := rc.svc.clock.Now().UTC().Round(0)
	maxRetries := int(step.Retries())
	if step.Action().Kind() == playbook.StepActionKindEnsure {
		maxRetries = 0
	}
	status, outcome, msg := rc.executeStepWithSafeRetries(ctx, target, step, nodeEmitter, maxRetries)
	dur := algebraic.FromStdDuration(max(rc.svc.clock.Since(startedAt), 0))
	outOpt := algebraic.None[execution.ExecutionOutcome]()
	if outcome != nil && outcome.IsValid() {
		outOpt = algebraic.Some(outcome)
	}
	return autoplan.BuildSimpleStepRecord(target.nodeID, step.ID(), status, outOpt, dur, msg)
}

func (rc *playbookRunContext) executeStepWithSafeRetries(
	ctx context.Context,
	target TargetNode,
	step playbook.Step,
	nodeEmitter *autoplan.StreamEmitter,
	maxRetries int,
) (playbook.StepStatus, execution.ExecutionOutcome, string) {
	var status playbook.StepStatus
	var outcome execution.ExecutionOutcome
	var msg string
	for attempt := 0; ; attempt++ {
		status, outcome, msg = rc.dispatchStepAction(ctx, target, step, nodeEmitter)
		if !autoplan.ShouldRetryStep(status, outcome, attempt, maxRetries) {
			return status, outcome, msg
		}
		if rc.retryStopErr(ctx) != nil || rc.waitRetryDelay(ctx, step.RetryDelay()) != nil || rc.retryStopErr(ctx) != nil {
			return status, outcome, msg
		}
	}
}

func (rc *playbookRunContext) retryStopErr(ctx context.Context) error {
	if rc.svc.gate.IsHalted() {
		return gate.ErrGateHalted
	}
	if rc.aborted.Load() {
		return ErrPlaybookAborted
	}
	return ctx.Err()
}

// waitRetryDelay 通过可注入 ports.Clock.Sleep 执行可取消退避等待（严禁 time.Sleep，确保 DST 零真实休眠与 ctx 取消即时中断）。
func (rc *playbookRunContext) waitRetryDelay(ctx context.Context, delayOpt algebraic.Option[algebraic.Duration]) error {
	d, ok := delayOpt.Get()
	if !ok || !d.IsPositive() {
		return ctx.Err()
	}
	return rc.svc.clock.Sleep(ctx, d.Std())
}

func (rc *playbookRunContext) dispatchStepAction(ctx context.Context, target TargetNode, step playbook.Step, nodeEmitter *autoplan.StreamEmitter) (playbook.StepStatus, execution.ExecutionOutcome, string) {
	switch act := step.Action().(type) {
	case *playbook.StepShell:
		return rc.runShellAction(ctx, target, act, nodeEmitter)
	case *playbook.StepScript:
		return rc.runScriptAction(ctx, target, act, nodeEmitter)
	case *playbook.StepCopy:
		return rc.runCopyAction(ctx, target, act)
	case *playbook.StepTemplate:
		return rc.runTemplateAction(ctx, target, act)
	case *playbook.StepEnsure:
		return rc.runEnsureAction(ctx, target, step.ID(), act, nodeEmitter)
	default:
		return playbook.StepStatusFailed, autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "unsupported_action", ErrUnsupportedAction), ErrUnsupportedAction.Error()
	}
}

func (rc *playbookRunContext) runShellAction(ctx context.Context, target TargetNode, act *playbook.StepShell, nodeEmitter *autoplan.StreamEmitter) (playbook.StepStatus, execution.ExecutionOutcome, string) {
	prof := autoplan.ResolvePlaybookProfile(rc.prep.cliProfile, act.Profile(), rc.prep.settingsProfile, target.defaultProfile, rc.prep.globalProfile)
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: prof,
		Command: act.Command(), WorkDir: act.WorkDir(), Env: act.Env(), Timeout: act.Timeout(),
	})
	if err != nil {
		return playbook.StepStatusFailed, autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_shell_plan", err), err.Error()
	}
	privOpt := autoplan.ResolveEffectivePrivilege(rc.prep.cliPrivilege, act.Privilege(), rc.prep.settingsPrivilege, target.privilege)
	return rc.runCommandPlanForStep(ctx, target, cmdPlan, privOpt, nodeEmitter, playbook.StepStatusChanged)
}

func (rc *playbookRunContext) runScriptAction(ctx context.Context, target TargetNode, act *playbook.StepScript, nodeEmitter *autoplan.StreamEmitter) (playbook.StepStatus, execution.ExecutionOutcome, string) {
	raw, ok := rc.sources[autoplan.SourceCacheKey(act.Source(), act.SymlinkPolicy())]
	if !ok {
		err := domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoSnapshotMissing, domi18n.Str("kind", "script"), domi18n.BoundStr("source", act.Source().String()))
		return playbook.StepStatusFailed, autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "missing_script", err), err.Error()
	}
	prof := autoplan.ResolveScriptProfile(rc.prep.cliProfile, act.Profile(), rc.prep.settingsProfile, target.defaultProfile, rc.prep.globalProfile)
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindScript, Profile: prof, Command: string(raw),
		Argv: act.Args(), WorkDir: act.WorkDir(), Env: act.Env(), Timeout: act.Timeout(),
	})
	if err != nil {
		return playbook.StepStatusFailed, autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_script_plan", err), err.Error()
	}
	privOpt := autoplan.ResolveEffectivePrivilege(rc.prep.cliPrivilege, act.Privilege(), rc.prep.settingsPrivilege, target.privilege)
	return rc.runCommandPlanForStep(ctx, target, cmdPlan, privOpt, nodeEmitter, playbook.StepStatusChanged)
}

func (rc *playbookRunContext) runCommandPlanForStep(
	ctx context.Context,
	target TargetNode,
	cmdPlan execution.CommandPlan,
	privOpt algebraic.Option[inventory.PrivilegePolicy],
	nodeEmitter *autoplan.StreamEmitter,
	successStatus playbook.StepStatus,
) (playbook.StepStatus, execution.ExecutionOutcome, string) {
	execCtx, cancel := autoplan.ApplyOptionalTimeout(ctx, cmdPlan.Timeout())
	defer cancel()
	outW := autoplan.NewBoundedCaptureWriter(execCtx, nodeEmitter, events.OutputStreamStdout, cmdPlan.MaxOutputBytes())
	errW := autoplan.NewBoundedCaptureWriter(execCtx, nodeEmitter, events.OutputStreamStderr, cmdPlan.MaxOutputBytes())
	var outcome execution.ExecutionOutcome
	var execErr error
	if priv, ok := privOpt.Get(); ok && autoplan.HasActivePrivilege(privOpt) {
		outcome, execErr = rc.execPrivilegedCommandWithLease(execCtx, target, cmdPlan, priv, rc.authBinding, rc.svc.enforceStrictPaths(), outW, errW)
	} else {
		outcome, execErr = rc.svc.execCommandWithLease(execCtx, target.plan, cmdPlan, rc.authBinding, rc.svc.enforceStrictPaths(), outW, errW)
	}
	return autoplan.MapOutcomeToStepStatus(outcome, execErr, successStatus)
}

func (rc *playbookRunContext) runCopyAction(ctx context.Context, target TargetNode, act *playbook.StepCopy) (playbook.StepStatus, execution.ExecutionOutcome, string) {
	payload, ok := rc.sources[autoplan.SourceCacheKey(act.Source(), act.SymlinkPolicy())]
	if !ok {
		err := domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoSnapshotMissing, domi18n.Str("kind", "copy"), domi18n.BoundStr("source", act.Source().String()))
		return playbook.StepStatusFailed, autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "missing_copy_source", err), err.Error()
	}
	return rc.writeRemoteStepPayload(ctx, target, act.Dest(), act.Mode(), act.Overwrite(), act.Atomic(), payload)
}

func (rc *playbookRunContext) runTemplateAction(ctx context.Context, target TargetNode, act *playbook.StepTemplate) (playbook.StepStatus, execution.ExecutionOutcome, string) {
	rawTmpl, ok := rc.sources[autoplan.SourceCacheKey(act.Source(), act.SymlinkPolicy())]
	if !ok {
		err := domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoSnapshotMissing, domi18n.Str("kind", "template"), domi18n.BoundStr("source", act.Source().String()))
		return playbook.StepStatusFailed, autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "missing_template_source", err), err.Error()
	}
	rendered, err := autoplan.RenderPlaybookTemplate(string(rawTmpl), autoplan.MergeStringMaps(rc.prep.vars, act.Vars()), rc.svc.maxTemplateBytes)
	if err != nil {
		return playbook.StepStatusFailed, autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "template_render_failed", err), err.Error()
	}
	return rc.writeRemoteStepPayload(ctx, target, act.Dest(), act.Mode(), act.Overwrite(), act.Atomic(), rendered)
}

func (rc *playbookRunContext) writeRemoteStepPayload(ctx context.Context, target TargetNode, dest pathalg.RemotePath, modeOpt algebraic.Option[playbook.FileMode], overwrite, atomicWrite bool, payload []byte) (playbook.StepStatus, execution.ExecutionOutcome, string) {
	perm, err := autoplan.ResolveStepFilePerm(modeOpt)
	if err != nil {
		return playbook.StepStatusFailed, autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_file_mode", err), err.Error()
	}
	writeSpec, err := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: perm, NoClobber: !overwrite, AtomicRename: atomicWrite})
	if err != nil {
		return playbook.StepStatusFailed, autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_write_spec", err), err.Error()
	}
	outcome, writeErr := rc.execRemoteWriteWithLease(ctx, target.plan, dest, writeSpec, payload)
	return autoplan.MapOutcomeToStepStatus(outcome, writeErr, playbook.StepStatusChanged)
}

// execRemoteWriteWithLease 在 pool.WithLease 作用域内校验远端目标未漂移出授权范围后写入远端文件，
// 精确区分写前失败（OutcomeNotStarted）与写期中断/半提交（OutcomeUnknown / Applied&&!Durable，绝不重试）。
func (rc *playbookRunContext) execRemoteWriteWithLease(ctx context.Context, connPlan plan.SealedConnectionPlan, dest pathalg.RemotePath, writeSpec ports.RemoteWriteSpec, payload []byte) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	var enteredLease, writeInvoked bool
	leaseErr := rc.svc.pool.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		rfs, err := lease.OpenRemoteFS(leaseCtx)
		if err != nil {
			outcome = autoplan.MakeNotStartedOutcome(execution.StartPhaseSessionOpen, "open_remotefs_failed", err)
			return err
		}
		defer func() { _ = rfs.Close() }()
		if err := autoplan.VerifyRemotePathAuthorized(leaseCtx, rc.svc.enforceStrictPaths(), rfs, rc.authBinding, dest); err != nil {
			outcome = autoplan.MakeNotStartedOutcome(execution.StartPhaseAuthorize, "scope_escalated", err)
			return err
		}
		if err := autoplan.CheckRemoteNoClobber(leaseCtx, rfs, dest, writeSpec); err != nil {
			outcome = autoplan.MakeNotStartedOutcome(execution.StartPhaseRequestRejected, "no_clobber_rejected", err)
			return err
		}
		writeInvoked = true
		if _, wErr := rfs.WriteFileAtomic(leaseCtx, dest, writeSpec, bytes.NewReader(payload)); wErr != nil {
			outcome = autoplan.ClassifyRemoteWriteError(leaseCtx, wErr)
			return wErr
		}
		out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		outcome = out
		return nil
	})
	if !enteredLease {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseDial, "lease_failed", leaseErr), leaseErr
	}
	if writeInvoked && (outcome == nil || !outcome.IsValid()) {
		return autoplan.ClassifyRemoteWriteError(ctx, leaseErr), leaseErr
	}
	return outcome, leaseErr
}
