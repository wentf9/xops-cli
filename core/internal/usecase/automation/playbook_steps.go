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
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Service) sourceLoader() autoplan.LocalSourceLoader {
	return autoplan.LocalSourceLoader{
		ScopedFS: s.scopedFS, OperatorReadFS: s.operatorReadFS,
		MaxScriptBytes: s.maxScriptBytes, MaxCopyBytes: s.maxCopyBytes, MaxTemplateBytes: s.maxTemplateBytes,
	}
}

func (rc *playbookRunContext) executeSingleStep(ctx context.Context, target TargetNode, step playbook.Step, nodeEmitter *autoplan.StreamEmitter) playbook.StepExecutionRecord {
	startedAt := rc.svc.clock.Now().UTC().Round(0)
	maxRetries := int(step.Retries())
	if step.Action().Kind() == playbook.StepActionKindEnsure {
		maxRetries = 0
	}
	res := rc.executeStepWithSafeRetries(ctx, target, step, nodeEmitter, maxRetries)
	dur := algebraic.FromStdDuration(max(rc.svc.clock.Since(startedAt), 0))
	outOpt := algebraic.None[execution.ExecutionOutcome]()
	if res.Outcome != nil && res.Outcome.IsValid() {
		outOpt = algebraic.Some(res.Outcome)
	}
	return autoplan.BuildStepRecord(target.nodeID, step.ID(), res.Status, outOpt, dur, res.Message, res.Preview)
}

func (rc *playbookRunContext) executeStepWithSafeRetries(
	ctx context.Context,
	target TargetNode,
	step playbook.Step,
	nodeEmitter *autoplan.StreamEmitter,
	maxRetries int,
) autoplan.StepExecResult {
	var res autoplan.StepExecResult
	for attempt := 0; ; attempt++ {
		res = rc.dispatchStepAction(ctx, target, step, nodeEmitter)
		if !autoplan.ShouldRetryStep(res.Status, res.Outcome, attempt, maxRetries) {
			return res
		}
		if rc.retryStopErr(ctx) != nil || rc.waitRetryDelay(ctx, step.RetryDelay()) != nil || rc.retryStopErr(ctx) != nil {
			return res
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

func (rc *playbookRunContext) waitRetryDelay(ctx context.Context, delayOpt algebraic.Option[algebraic.Duration]) error {
	d, ok := delayOpt.Get()
	if !ok || !d.IsPositive() {
		return ctx.Err()
	}
	return rc.svc.clock.Sleep(ctx, d.Std())
}

func (rc *playbookRunContext) dispatchStepAction(ctx context.Context, target TargetNode, step playbook.Step, nodeEmitter *autoplan.StreamEmitter) autoplan.StepExecResult {
	switch act := step.Action().(type) {
	case *playbook.StepShell:
		out, preview, err := rc.runShellAction(ctx, target, act, nodeEmitter)
		return autoplan.MapOutcomeToStepResult(out, err, playbook.StepStatusChanged, preview)
	case *playbook.StepScript:
		out, preview, err := rc.runScriptAction(ctx, target, act, nodeEmitter)
		return autoplan.MapOutcomeToStepResult(out, err, playbook.StepStatusChanged, preview)
	case *playbook.StepCopy:
		out, err := rc.runCopyAction(ctx, target, act)
		return autoplan.MapOutcomeToStepResult(out, err, playbook.StepStatusChanged, autoplan.StepOutputPreview{})
	case *playbook.StepTemplate:
		out, err := rc.runTemplateAction(ctx, target, act)
		return autoplan.MapOutcomeToStepResult(out, err, playbook.StepStatusChanged, autoplan.StepOutputPreview{})
	case *playbook.StepEnsure:
		return rc.runEnsureAction(ctx, target, step.ID(), act, nodeEmitter)
	default:
		return autoplan.StepExecResult{
			Status:  playbook.StepStatusFailed,
			Outcome: autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "unsupported_action", ErrUnsupportedAction),
			Message: ErrUnsupportedAction.Error(),
		}
	}
}

func (rc *playbookRunContext) runShellAction(
	ctx context.Context,
	target TargetNode,
	act *playbook.StepShell,
	nodeEmitter *autoplan.StreamEmitter,
) (execution.ExecutionOutcome, autoplan.StepOutputPreview, error) {
	prof := autoplan.ResolvePlaybookProfile(rc.prep.cliProfile, act.Profile(), rc.prep.settingsProfile, target.defaultProfile, rc.prep.globalProfile)
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: prof,
		Command: act.Command(), WorkDir: act.WorkDir(), Env: act.Env(), Timeout: act.Timeout(),
	})
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_shell_plan", err), autoplan.StepOutputPreview{}, err
	}
	privOpt := rc.resolveStepPrivilege(act.Privilege(), target.privilege)
	return rc.runCommandPlanForStep(ctx, target, cmdPlan, privOpt, nodeEmitter)
}

func (rc *playbookRunContext) runScriptAction(
	ctx context.Context,
	target TargetNode,
	act *playbook.StepScript,
	nodeEmitter *autoplan.StreamEmitter,
) (execution.ExecutionOutcome, autoplan.StepOutputPreview, error) {
	raw, ok := rc.sources[autoplan.SourceCacheKey(act.Source(), act.SymlinkPolicy())]
	if !ok {
		err := domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoSnapshotMissing, domi18n.Str("kind", "script"), domi18n.BoundStr("source", act.Source().String()))
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "missing_script", err), autoplan.StepOutputPreview{}, err
	}
	prof := autoplan.ResolveScriptProfile(rc.prep.cliProfile, act.Profile(), rc.prep.settingsProfile, target.defaultProfile, rc.prep.globalProfile)
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindScript, Profile: prof, Command: string(raw),
		Argv: act.Args(), WorkDir: act.WorkDir(), Env: act.Env(), Timeout: act.Timeout(),
	})
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_script_plan", err), autoplan.StepOutputPreview{}, err
	}
	privOpt := rc.resolveStepPrivilege(act.Privilege(), target.privilege)
	return rc.runCommandPlanForStep(ctx, target, cmdPlan, privOpt, nodeEmitter)
}

func (rc *playbookRunContext) resolveStepPrivilege(stepPriv, nodePriv algebraic.Option[inventory.PrivilegePolicy]) algebraic.Option[inventory.PrivilegePolicy] {
	return autoplan.ResolveEffectivePlaybookStepPrivilege(stepPriv, rc.prep.settingsPrivilege, nodePriv, rc.prep.cliPrivilege, rc.prep.forcePrivNonInteractive)
}

func (rc *playbookRunContext) runCommandPlanForStep(
	ctx context.Context,
	target TargetNode,
	cmdPlan execution.CommandPlan,
	privOpt algebraic.Option[inventory.PrivilegePolicy],
	nodeEmitter *autoplan.StreamEmitter,
) (execution.ExecutionOutcome, autoplan.StepOutputPreview, error) {
	execCtx, cancel := autoplan.ApplyOptionalTimeout(ctx, cmdPlan.Timeout())
	defer cancel()
	outW := autoplan.NewBoundedCaptureWriter(execCtx, nodeEmitter, events.OutputStreamStdout, cmdPlan.MaxOutputBytes())
	errW := autoplan.NewBoundedCaptureWriter(execCtx, nodeEmitter, events.OutputStreamStderr, cmdPlan.MaxOutputBytes())
	var out execution.ExecutionOutcome
	var err error
	if priv, ok := privOpt.Get(); ok && autoplan.HasActivePrivilege(privOpt) {
		out, err = rc.execPrivilegedCommandWithLease(execCtx, target, cmdPlan, priv, rc.authBinding, rc.svc.enforceStrictPaths(), outW, errW)
	} else {
		cmdTarget, cErr := cmdbind.FromPlan(cmdPlan, ErrInvalidRequest)
		if cErr != nil {
			return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_command", cErr), autoplan.StepOutputPreview{}, cErr
		}
		out, err = rc.svc.execCommandWithLease(execCtx, target.plan, cmdTarget, rc.authBinding, rc.svc.enforceStrictPaths(), outW, errW)
	}
	return out, autoplan.CaptureStepOutputPreview(outW, errW), err
}

func (rc *playbookRunContext) runCopyAction(ctx context.Context, target TargetNode, act *playbook.StepCopy) (execution.ExecutionOutcome, error) {
	payload, ok := rc.sources[autoplan.SourceCacheKey(act.Source(), act.SymlinkPolicy())]
	if !ok {
		err := domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoSnapshotMissing, domi18n.Str("kind", "copy"), domi18n.BoundStr("source", act.Source().String()))
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "missing_copy_source", err), err
	}
	return rc.writeRemoteStepPayload(ctx, target, act.Dest(), act.Mode(), act.Overwrite(), act.Atomic(), payload)
}

func (rc *playbookRunContext) runTemplateAction(ctx context.Context, target TargetNode, act *playbook.StepTemplate) (execution.ExecutionOutcome, error) {
	rawTmpl, ok := rc.sources[autoplan.SourceCacheKey(act.Source(), act.SymlinkPolicy())]
	if !ok {
		err := domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoSnapshotMissing, domi18n.Str("kind", "template"), domi18n.BoundStr("source", act.Source().String()))
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "missing_template_source", err), err
	}
	rendered, err := autoplan.RenderPlaybookTemplate(string(rawTmpl), autoplan.MergeStringMaps(rc.prep.vars, act.Vars()), rc.svc.maxTemplateBytes)
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "template_render_failed", err), err
	}
	return rc.writeRemoteStepPayload(ctx, target, act.Dest(), act.Mode(), act.Overwrite(), act.Atomic(), rendered)
}

func (rc *playbookRunContext) writeRemoteStepPayload(
	ctx context.Context,
	target TargetNode,
	dest pathalg.RemotePath,
	modeOpt algebraic.Option[playbook.FileMode],
	overwrite, atomicWrite bool,
	payload []byte,
) (execution.ExecutionOutcome, error) {
	perm, err := autoplan.ResolveStepFilePerm(modeOpt)
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_file_mode", err), err
	}
	writeSpec, err := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: perm, NoClobber: !overwrite, AtomicRename: atomicWrite})
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_write_spec", err), err
	}
	return rc.execRemoteWriteWithLease(ctx, target.plan, dest, writeSpec, payload)
}

func (rc *playbookRunContext) execRemoteWriteWithLease(
	ctx context.Context,
	connPlan plan.SealedConnectionPlan,
	dest pathalg.RemotePath,
	writeSpec ports.RemoteWriteSpec,
	payload []byte,
) (execution.ExecutionOutcome, error) {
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
		if err := remotecanon.VerifyPathAuthorized(leaseCtx, rc.svc.enforceStrictPaths(), rfs, rc.authBinding, dest, autoCanonSentinels()); err != nil {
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
