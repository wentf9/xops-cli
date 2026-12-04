package automation

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
)

// runEnsureAction 严格驱动 core/domain/fsm.EnsureFSM 纯 Mealy 状态机：
// 仅对允许重试且未超 maxRetries 预算的 *OutcomeNotStarted 重试；
// 任意阶段遭遇 *OutcomeUnknown（含 Applied&&!Durable）立即停机转入 EnsurePhaseUncertainOutcome（0 重试、严禁降级）；
// 若子动作已取得 *OutcomeCompleted 却附带回调收尾/租约/本地 I/O 错误（ADR-016），严禁喂入 EnsureFSM 误报收敛或吞错，
// 立即以 StepStatusFailed 失败关闭并保留原始错误与真实执行结果。
func (rc *playbookRunContext) runEnsureAction(
	ctx context.Context,
	target TargetNode,
	stepID playbook.StepID,
	act *playbook.StepEnsure,
	nodeEmitter *autoplan.StreamEmitter,
) (playbook.StepStatus, execution.ExecutionOutcome, string) {
	ensCtx, err := fsm.NewEnsureContext(rc.opID, stepID.String(), act.MaxRetries())
	if err != nil {
		return playbook.StepStatusFailed, autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_ensure_ctx", err), err.Error()
	}
	state, err := fsm.NewEnsureState(ensCtx)
	if err != nil {
		return playbook.StepStatusFailed, autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_ensure_state", err), err.Error()
	}
	prevPhase := state.Phase()
	state, effects, evs, err := fsm.TransitionEnsure(state, fsm.EnsureInputStart())
	if err != nil {
		return playbook.StepStatusFailed, autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "ensure_start_failed", err), err.Error()
	}
	rc.emitEnsureEvents(ctx, nodeEmitter, target.nodeID, prevPhase, state, evs)

	var lastOutcome execution.ExecutionOutcome
	applyTriggered := false
	for !state.IsTerminal() {
		nextState, nextEffects, nextLast, failStatus, stepErr := rc.stepEnsureEffects(ctx, target, act, state, effects, &applyTriggered, nodeEmitter)
		lastOutcome = nextLast
		if stepErr != nil {
			return failStatus, lastOutcome, stepErr.Error()
		}
		state, effects = nextState, nextEffects
	}
	return autoplan.MapEnsureTerminalState(state, lastOutcome)
}

func (rc *playbookRunContext) stepEnsureEffects(
	ctx context.Context,
	target TargetNode,
	act *playbook.StepEnsure,
	state fsm.EnsureState,
	effects []fsm.EnsureEffect,
	applyTriggered *bool,
	nodeEmitter *autoplan.StreamEmitter,
) (fsm.EnsureState, []fsm.EnsureEffect, execution.ExecutionOutcome, playbook.StepStatus, error) {
	var nextEffects []fsm.EnsureEffect
	var lastOutcome execution.ExecutionOutcome
	for _, eff := range effects {
		nextState, effs, effOut, failStatus, stepErr := rc.stepSingleEnsureEffect(ctx, target, act, state, eff, applyTriggered, nodeEmitter)
		lastOutcome = effOut
		if stepErr != nil {
			return state, nil, lastOutcome, failStatus, stepErr
		}
		state, nextEffects = nextState, effs
	}
	return state, nextEffects, lastOutcome, playbook.StepStatusInvalid, nil
}

func (rc *playbookRunContext) stepSingleEnsureEffect(
	ctx context.Context,
	target TargetNode,
	act *playbook.StepEnsure,
	state fsm.EnsureState,
	eff fsm.EnsureEffect,
	applyTriggered *bool,
	nodeEmitter *autoplan.StreamEmitter,
) (fsm.EnsureState, []fsm.EnsureEffect, execution.ExecutionOutcome, playbook.StepStatus, error) {
	if rc.svc.gate.IsHalted() {
		out := autoplan.MakeNotStartedOutcome(execution.StartPhaseAuthorize, "gate_halted", gate.ErrGateHalted)
		return state, nil, out, playbook.StepStatusFailed, gate.ErrGateHalted
	}
	// 铁律 2（纵深防御）：EnsureFSM 一旦收敛 action 已实际触发执行，绝禁止重复触发 action。
	if eff.Kind() == fsm.EnsureEffectRunApply && *applyTriggered {
		out := autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "ensure_apply_already_triggered", ErrPlaybookAborted)
		return state, nil, out, playbook.StepStatusFailed, ErrPlaybookAborted
	}
	effOutcome, runErr := rc.executeEnsureEffect(ctx, target, act, eff, nodeEmitter)
	if eff.Kind() == fsm.EnsureEffectRunApply && effOutcome != nil && effOutcome.Kind() != execution.OutcomeKindNotStarted {
		*applyTriggered = true
	}
	// ADR-016 防御：远端命令/写入已结束（OutcomeCompleted）却伴随凭据/弹窗/租约/本地 I/O 后置错误时，
	// 绝不可将原始 OutcomeCompleted 喂入 EnsureFSM 误判为收敛成功或误触发 Apply，必须立即失败关闭并保留原错。
	if runErr != nil && effOutcome != nil && effOutcome.Kind() == execution.OutcomeKindCompleted {
		return state, nil, effOutcome, playbook.StepStatusFailed, runErr
	}
	in, iErr := fsm.EnsureInputOutcome(effOutcome)
	if iErr != nil {
		err := autoplan.FirstErr(runErr, iErr)
		out := autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "ensure_input_invalid", err)
		return state, nil, out, playbook.StepStatusFailed, err
	}
	prev := state.Phase()
	nextState, effs, transEvs, tErr := fsm.TransitionEnsure(state, in)
	if tErr != nil {
		return state, nil, effOutcome, playbook.StepStatusFailed, tErr
	}
	rc.emitEnsureEvents(ctx, nodeEmitter, target.nodeID, prev, nextState, transEvs)
	return nextState, effs, effOutcome, playbook.StepStatusInvalid, nil
}

func (rc *playbookRunContext) emitEnsureEvents(
	ctx context.Context,
	nodeEmitter *autoplan.StreamEmitter,
	nodeID inventory.NodeID,
	from fsm.EnsurePhase,
	to fsm.EnsureState,
	evs []fsm.EnsureEvent,
) {
	nodeEmitter.EmitEnsureTransition(ctx, nodeID, from, to.Phase(), evs, to.IsTerminal())
	rc.batchEmitter.EmitEnsureTransition(ctx, nodeID, from, to.Phase(), evs, to.IsTerminal())
}

func (rc *playbookRunContext) executeEnsureEffect(
	ctx context.Context,
	target TargetNode,
	act *playbook.StepEnsure,
	eff fsm.EnsureEffect,
	nodeEmitter *autoplan.StreamEmitter,
) (execution.ExecutionOutcome, error) {
	switch eff.Kind() {
	case fsm.EnsureEffectRunCheck, fsm.EnsureEffectRunPostCheck:
		return rc.runEnsureSubAction(ctx, target, act.Check(), nodeEmitter)
	case fsm.EnsureEffectRunApply:
		return rc.runEnsureSubAction(ctx, target, act.Action(), nodeEmitter)
	default:
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_ensure_effect", ErrUnsupportedAction), ErrUnsupportedAction
	}
}

func (rc *playbookRunContext) runEnsureSubAction(
	ctx context.Context,
	target TargetNode,
	sub playbook.StepAction,
	nodeEmitter *autoplan.StreamEmitter,
) (execution.ExecutionOutcome, error) {
	switch v := sub.(type) {
	case *playbook.StepShell:
		return rc.runShellAction(ctx, target, v, nodeEmitter)
	case *playbook.StepScript:
		return rc.runScriptAction(ctx, target, v, nodeEmitter)
	case *playbook.StepCopy:
		return rc.runCopyAction(ctx, target, v)
	case *playbook.StepTemplate:
		return rc.runTemplateAction(ctx, target, v)
	case *playbook.StepEnsure:
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "nested_ensure_forbidden", playbook.ErrNestedEnsureForbidden), playbook.ErrNestedEnsureForbidden
	default:
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "unsupported_ensure_subaction", ErrUnsupportedAction), ErrUnsupportedAction
	}
}
