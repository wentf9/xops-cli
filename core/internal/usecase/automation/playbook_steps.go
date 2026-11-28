package automation

import (
	"bytes"
	"context"
	"io"
	"maps"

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

func (s *Service) validatePlaybookLocalSourceAccess(pb playbook.Playbook, scopedRoot algebraic.Option[pathalg.LocalDir]) error {
	for _, st := range pb.StepSlice() {
		if err := s.validateActionLocalSource(st.Action(), scopedRoot); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) validateActionLocalSource(act playbook.StepAction, scopedRoot algebraic.Option[pathalg.LocalDir]) error {
	switch v := act.(type) {
	case *playbook.StepShell:
		return nil
	case *playbook.StepScript:
		return s.validateSingleLocalSource(v.Source(), v.SymlinkPolicy(), scopedRoot)
	case *playbook.StepCopy:
		return s.validateSingleLocalSource(v.Source(), v.SymlinkPolicy(), scopedRoot)
	case *playbook.StepTemplate:
		return s.validateSingleLocalSource(v.Source(), v.SymlinkPolicy(), scopedRoot)
	case *playbook.StepEnsure:
		return autoplan.FirstErr(s.validateActionLocalSource(v.Check(), scopedRoot), s.validateActionLocalSource(v.Action(), scopedRoot))
	default:
		return ErrUnsupportedAction
	}
}

func (s *Service) validateSingleLocalSource(src pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, scopedRoot algebraic.Option[pathalg.LocalDir]) error {
	if _, hasScoped := scopedRoot.Get(); hasScoped {
		if s.scopedFS == nil {
			return ErrScopedFSUnavailable
		}
		if src.IsAbs() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoSandboxAbsForbid, domi18n.BoundStr("path", src.String()))
		}
		if policy.AllowsOperatorFollow() {
			return domi18n.EF(ErrSymlinkPolicyDenied, domi18n.KeyUCAutoSandboxFollowUnsup)
		}
		if _, err := pathalg.ParseLocalRootedDest(src.String()); err != nil {
			return domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "sandbox_source_path"), domi18n.BoundStr("value", src.String()))
		}
		return nil
	}
	if s.operatorReadFS == nil {
		return ErrOperatorReadUnavailable
	}
	return nil
}

// preloadPlaybookScriptSources 在门控评估前仅冻结命中目标的 StepScript 不可变字节快照（含 StepEnsure 内嵌脚本），
// 供 GateRequestSpec.CommandTexts 黑名单匹配并在授权后直接复用，杜绝评估期与执行期脚本 TOCTOU。
func (s *Service) preloadPlaybookScriptSources(
	ctx context.Context,
	pb playbook.Playbook,
	targets []autoplan.TargetMeta,
	scopedRoot algebraic.Option[pathalg.LocalDir],
) (map[string][]byte, error) {
	sources := make(map[string][]byte)
	for _, st := range pb.StepSlice() {
		if !autoplan.StepMatchesAnyTarget(st, targets) {
			continue
		}
		if err := s.preloadActionScriptSources(ctx, st.Action(), scopedRoot, sources); err != nil {
			return nil, err
		}
	}
	return sources, nil
}

func (s *Service) preloadActionScriptSources(ctx context.Context, act playbook.StepAction, scopedRoot algebraic.Option[pathalg.LocalDir], cache map[string][]byte) error {
	switch v := act.(type) {
	case *playbook.StepScript:
		return s.loadLocalSourceInto(ctx, v.Source(), v.SymlinkPolicy(), s.maxScriptBytes, scopedRoot, cache)
	case *playbook.StepEnsure:
		return autoplan.FirstErr(s.preloadActionScriptSources(ctx, v.Check(), scopedRoot, cache), s.preloadActionScriptSources(ctx, v.Action(), scopedRoot, cache))
	case *playbook.StepShell, *playbook.StepCopy, *playbook.StepTemplate:
		return nil
	default:
		return ErrUnsupportedAction
	}
}

// preloadPlaybookSources 在门控授权通过后冻结本轮 Playbook 所需的本地文件与模板不可变字节快照，
// 并复用门控前已冻结的 StepScript 字节快照，保证并发多节点读取一致且零脚本 TOCTOU。
func (s *Service) preloadPlaybookSources(
	ctx context.Context,
	pb playbook.Playbook,
	targets []TargetNode,
	scopedRoot algebraic.Option[pathalg.LocalDir],
	scriptSeed map[string][]byte,
) (map[string][]byte, error) {
	metas := toTargetMetas(targets)
	sources := make(map[string][]byte, len(scriptSeed))
	maps.Copy(sources, scriptSeed)
	for _, st := range pb.StepSlice() {
		if !autoplan.StepMatchesAnyTarget(st, metas) {
			continue
		}
		if err := s.preloadActionSources(ctx, st.Action(), scopedRoot, sources); err != nil {
			return nil, err
		}
	}
	return sources, nil
}

func (s *Service) preloadActionSources(ctx context.Context, act playbook.StepAction, scopedRoot algebraic.Option[pathalg.LocalDir], cache map[string][]byte) error {
	switch v := act.(type) {
	case *playbook.StepShell:
		return nil
	case *playbook.StepScript:
		return s.loadLocalSourceInto(ctx, v.Source(), v.SymlinkPolicy(), s.maxScriptBytes, scopedRoot, cache)
	case *playbook.StepCopy:
		return s.loadLocalSourceInto(ctx, v.Source(), v.SymlinkPolicy(), s.maxCopyBytes, scopedRoot, cache)
	case *playbook.StepTemplate:
		return s.loadLocalSourceInto(ctx, v.Source(), v.SymlinkPolicy(), s.maxTemplateBytes, scopedRoot, cache)
	case *playbook.StepEnsure:
		return autoplan.FirstErr(s.preloadActionSources(ctx, v.Check(), scopedRoot, cache), s.preloadActionSources(ctx, v.Action(), scopedRoot, cache))
	default:
		return ErrUnsupportedAction
	}
}

func (s *Service) loadLocalSourceInto(ctx context.Context, src pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, maxBytes int64, scopedRoot algebraic.Option[pathalg.LocalDir], cache map[string][]byte) error {
	key := autoplan.SourceCacheKey(src, policy)
	if existing, ok := cache[key]; ok {
		if int64(len(existing)) > maxBytes {
			return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyUCAutoLocalSourceLimit, domi18n.BoundStr("source", src.String()), domi18n.Int64("size", int64(len(existing))), domi18n.Int64("limit", maxBytes))
		}
		return nil
	}
	data, err := s.readLocalSourceBounded(ctx, src, policy, maxBytes, scopedRoot)
	if err != nil {
		return err
	}
	cache[key] = data
	return nil
}

func (s *Service) readLocalSourceBounded(ctx context.Context, src pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, maxBytes int64, scopedRoot algebraic.Option[pathalg.LocalDir]) ([]byte, error) {
	limits, err := ports.NewReadLimits(maxBytes)
	if err != nil {
		return nil, err
	}
	if rootDir, hasScoped := scopedRoot.Get(); hasScoped {
		if s.scopedFS == nil {
			return nil, ErrScopedFSUnavailable
		}
		dest, err := pathalg.ParseLocalRootedDest(src.String())
		if err != nil {
			return nil, domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		var data []byte
		err = s.scopedFS.WithRoot(rootDir, func(root ports.RootHandle) error {
			var rErr error
			data, rErr = root.ReadAllBounded(dest, limits)
			return rErr
		})
		return data, err
	}
	if s.operatorReadFS == nil {
		return nil, ErrOperatorReadUnavailable
	}
	var data []byte
	err = s.operatorReadFS.WithOperatorRead(ctx, src, policy, func(r ports.BoundedReadHandle, size int64) error {
		if size > maxBytes {
			return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyUCAutoLocalSourceLimit, domi18n.BoundStr("source", src.String()), domi18n.Int64("size", size), domi18n.Int64("limit", maxBytes))
		}
		var rErr error
		data, rErr = io.ReadAll(io.LimitReader(r, maxBytes+1))
		if rErr == nil && int64(len(data)) > maxBytes {
			return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyUCAutoLocalSourceLimit, domi18n.BoundStr("source", src.String()), domi18n.Int64("size", int64(len(data))), domi18n.Int64("limit", maxBytes))
		}
		return rErr
	})
	return data, err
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
