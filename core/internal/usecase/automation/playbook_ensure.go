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
// 任意阶段遭遇 *OutcomeUnknown（含 Applied&&!Durable）立即停机转入 EnsurePhaseUncertainOutcome（0 重试、严禁降级）。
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
		if rc.svc.gate.IsHalted() {
			out := autoplan.MakeNotStartedOutcome(execution.StartPhaseAuthorize, "gate_halted", gate.ErrGateHalted)
			return state, nil, out, playbook.StepStatusFailed, gate.ErrGateHalted
		}
		// 铁律 2（纵深防御）：EnsureFSM 一旦收敛 action 已实际触发执行，绝禁止重复触发 action。
		if eff.Kind() == fsm.EnsureEffectRunApply && *applyTriggered {
			out := autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "ensure_apply_already_triggered", ErrPlaybookAborted)
			return state, nil, out, playbook.StepStatusFailed, ErrPlaybookAborted
		}
		effOutcome := rc.executeEnsureEffect(ctx, target, act, eff, nodeEmitter)
		if eff.Kind() == fsm.EnsureEffectRunApply && effOutcome != nil && effOutcome.Kind() != execution.OutcomeKindNotStarted {
			*applyTriggered = true
		}
		lastOutcome = effOutcome
		in, iErr := fsm.EnsureInputOutcome(effOutcome)
		if iErr != nil {
			out := autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "ensure_input_invalid", iErr)
			return state, nil, out, playbook.StepStatusFailed, iErr
		}
		prev := state.Phase()
		nextState, effs, transEvs, tErr := fsm.TransitionEnsure(state, in)
		if tErr != nil {
			return state, nil, lastOutcome, playbook.StepStatusFailed, tErr
		}
		state, nextEffects = nextState, effs
		rc.emitEnsureEvents(ctx, nodeEmitter, target.nodeID, prev, state, transEvs)
	}
	return state, nextEffects, lastOutcome, playbook.StepStatusInvalid, nil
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
) execution.ExecutionOutcome {
	switch eff.Kind() {
	case fsm.EnsureEffectRunCheck, fsm.EnsureEffectRunPostCheck:
		return rc.runEnsureSubAction(ctx, target, act.Check(), nodeEmitter)
	case fsm.EnsureEffectRunApply:
		return rc.runEnsureSubAction(ctx, target, act.Action(), nodeEmitter)
	default:
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_ensure_effect", ErrUnsupportedAction)
	}
}

func (rc *playbookRunContext) runEnsureSubAction(
	ctx context.Context,
	target TargetNode,
	sub playbook.StepAction,
	nodeEmitter *autoplan.StreamEmitter,
) execution.ExecutionOutcome {
	switch v := sub.(type) {
	case *playbook.StepShell:
		_, out, _ := rc.runShellAction(ctx, target, v, nodeEmitter)
		return out
	case *playbook.StepScript:
		_, out, _ := rc.runScriptAction(ctx, target, v, nodeEmitter)
		return out
	case *playbook.StepCopy:
		_, out, _ := rc.runCopyAction(ctx, target, v)
		return out
	case *playbook.StepTemplate:
		_, out, _ := rc.runTemplateAction(ctx, target, v)
		return out
	case *playbook.StepEnsure:
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "nested_ensure_forbidden", playbook.ErrNestedEnsureForbidden)
	default:
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "unsupported_ensure_subaction", ErrUnsupportedAction)
	}
}
