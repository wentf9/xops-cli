package automation

import (
	"cmp"
	"context"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
)

func (rc *playbookRunContext) runEnsureAction(
	ctx context.Context,
	target TargetNode,
	stepID playbook.StepID,
	act *playbook.StepEnsure,
	nodeEmitter *autoplan.StreamEmitter,
) autoplan.StepExecResult {
	ensCtx, err := fsm.NewEnsureContext(rc.opID, stepID.String(), act.MaxRetries())
	if err != nil {
		return autoplan.StepExecResult{Status: playbook.StepStatusFailed, Outcome: autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_ensure_ctx", err), Message: err.Error()}
	}
	state, err := fsm.NewEnsureState(ensCtx)
	if err != nil {
		return autoplan.StepExecResult{Status: playbook.StepStatusFailed, Outcome: autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_ensure_state", err), Message: err.Error()}
	}
	prevPhase := state.Phase()
	state, effects, evs, err := fsm.TransitionEnsure(state, fsm.EnsureInputStart())
	if err != nil {
		return autoplan.StepExecResult{Status: playbook.StepStatusFailed, Outcome: autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "ensure_start_failed", err), Message: err.Error()}
	}
	rc.emitEnsureEvents(ctx, nodeEmitter, target.nodeID, prevPhase, state, evs)

	var lastOutcome execution.ExecutionOutcome
	var lastPreview autoplan.StepOutputPreview
	applyTriggered := false
	for !state.IsTerminal() {
		nextState, nextEffects, nextLast, failStatus, stepErr := rc.stepEnsureEffects(ctx, target, act, state, effects, &applyTriggered, &lastPreview, nodeEmitter)
		lastOutcome = nextLast
		if stepErr != nil {
			return autoplan.StepExecResult{Status: failStatus, Outcome: lastOutcome, Message: stepErr.Error(), Preview: lastPreview}
		}
		state, effects = nextState, nextEffects
	}
	status, out, msg := autoplan.MapEnsureTerminalState(state, lastOutcome)
	return autoplan.StepExecResult{Status: status, Outcome: out, Message: msg, Preview: lastPreview}
}

func (rc *playbookRunContext) stepEnsureEffects(
	ctx context.Context,
	target TargetNode,
	act *playbook.StepEnsure,
	state fsm.EnsureState,
	effects []fsm.EnsureEffect,
	applyTriggered *bool,
	lastPreview *autoplan.StepOutputPreview,
	nodeEmitter *autoplan.StreamEmitter,
) (fsm.EnsureState, []fsm.EnsureEffect, execution.ExecutionOutcome, playbook.StepStatus, error) {
	var nextEffects []fsm.EnsureEffect
	var lastOutcome execution.ExecutionOutcome
	for _, eff := range effects {
		nextState, effs, effOut, failStatus, stepErr := rc.stepSingleEnsureEffect(ctx, target, act, state, eff, applyTriggered, lastPreview, nodeEmitter)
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
	lastPreview *autoplan.StepOutputPreview,
	nodeEmitter *autoplan.StreamEmitter,
) (fsm.EnsureState, []fsm.EnsureEffect, execution.ExecutionOutcome, playbook.StepStatus, error) {
	if rc.svc.gate.IsHalted() {
		out := autoplan.MakeNotStartedOutcome(execution.StartPhaseAuthorize, "gate_halted", gate.ErrGateHalted)
		return state, nil, out, playbook.StepStatusFailed, gate.ErrGateHalted
	}
	if eff.Kind() == fsm.EnsureEffectRunApply && *applyTriggered {
		out := autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "ensure_apply_already_triggered", ErrPlaybookAborted)
		return state, nil, out, playbook.StepStatusFailed, ErrPlaybookAborted
	}
	effOutcome, effPreview, runErr := rc.executeEnsureEffect(ctx, target, act, eff, nodeEmitter)
	updateEnsurePreview(lastPreview, eff.Kind(), effPreview, effOutcome, runErr)
	if eff.Kind() == fsm.EnsureEffectRunApply && effOutcome != nil && effOutcome.Kind() != execution.OutcomeKindNotStarted {
		*applyTriggered = true
	}
	if runErr != nil && effOutcome != nil && effOutcome.Kind() == execution.OutcomeKindCompleted {
		return state, nil, effOutcome, playbook.StepStatusFailed, runErr
	}
	in, iErr := fsm.EnsureInputOutcome(effOutcome)
	if iErr != nil {
		err := cmp.Or(runErr, iErr)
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
) (execution.ExecutionOutcome, autoplan.StepOutputPreview, error) {
	switch eff.Kind() {
	case fsm.EnsureEffectRunCheck, fsm.EnsureEffectRunPostCheck:
		return rc.runEnsureSubAction(ctx, target, act.Check(), nodeEmitter)
	case fsm.EnsureEffectRunApply:
		return rc.runEnsureSubAction(ctx, target, act.Action(), nodeEmitter)
	default:
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_ensure_effect", ErrUnsupportedAction), autoplan.StepOutputPreview{}, ErrUnsupportedAction
	}
}

func (rc *playbookRunContext) runEnsureSubAction(
	ctx context.Context,
	target TargetNode,
	sub playbook.StepAction,
	nodeEmitter *autoplan.StreamEmitter,
) (execution.ExecutionOutcome, autoplan.StepOutputPreview, error) {
	switch v := sub.(type) {
	case *playbook.StepShell:
		return rc.runShellAction(ctx, target, v, nodeEmitter)
	case *playbook.StepScript:
		return rc.runScriptAction(ctx, target, v, nodeEmitter)
	case *playbook.StepCopy:
		out, err := rc.runCopyAction(ctx, target, v)
		return out, autoplan.StepOutputPreview{}, err
	case *playbook.StepTemplate:
		out, err := rc.runTemplateAction(ctx, target, v)
		return out, autoplan.StepOutputPreview{}, err
	case *playbook.StepEnsure:
		return autoplan.MakeNotStartedOutcome(
			execution.StartPhaseValidate,
			"nested_ensure_forbidden",
			playbook.ErrNestedEnsureForbidden,
		), autoplan.StepOutputPreview{}, playbook.ErrNestedEnsureForbidden
	default:
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "unsupported_ensure_subaction", ErrUnsupportedAction), autoplan.StepOutputPreview{}, ErrUnsupportedAction
	}
}

func updateEnsurePreview(
	last *autoplan.StepOutputPreview,
	kind fsm.EnsureEffectKind,
	preview autoplan.StepOutputPreview,
	outcome execution.ExecutionOutcome,
	runErr error,
) {
	if last == nil {
		return
	}
	switch kind {
	case fsm.EnsureEffectRunCheck, fsm.EnsureEffectRunApply:
		*last = preview
	case fsm.EnsureEffectRunPostCheck:
		if preview.HasOutput() || !ensureOutcomeSucceeded(outcome, runErr) {
			*last = preview
		}
	default:
	}
}

func ensureOutcomeSucceeded(outcome execution.ExecutionOutcome, runErr error) bool {
	if runErr != nil || outcome == nil || !outcome.IsValid() {
		return false
	}
	switch v := outcome.(type) {
	case *execution.OutcomeCompleted:
		return v.Succeeded()
	case *execution.OutcomeNotStarted, *execution.OutcomeUnknown:
		return false
	default:
		return false
	}
}
