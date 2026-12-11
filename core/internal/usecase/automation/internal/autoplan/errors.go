// Package autoplan 提供自动化编排的无状态规划、变量合并与摘要计算辅助。
package autoplan

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	ToolAutomation            = "automation"
	OutputChunkMaxSize        = 32 << 10
	MaxRemoteCanonicalHops    = 128
	DefaultRemoteFilePerm     = 0o644
	TerminalEventTimeout      = 50 * time.Millisecond
	BatchPlansDigestDomainTag = "xops.automation.batch_plans.v1"
	VarsDigestDomainTag       = "xops.automation.vars.v1"
)

var (
	ErrNilContext              = domi18n.Sentinel(domi18n.KeyUCAutoNilContext)
	ErrInvalidConfig           = domi18n.Sentinel(domi18n.KeyUCAutoInvalidConfig)
	ErrServiceNotInitialized   = domi18n.Sentinel(domi18n.KeyUCAutoNotInitialized)
	ErrInvalidRequest          = domi18n.Sentinel(domi18n.KeyUCAutoInvalidRequest)
	ErrNoTargets               = domi18n.Sentinel(domi18n.KeyUCAutoNoTargets)
	ErrOperatorReadUnavailable = domi18n.Sentinel(domi18n.KeyUCAutoOpReadUnavail)
	ErrScopedFSUnavailable     = domi18n.Sentinel(domi18n.KeyUCAutoScopedFSUnavail)
	ErrInventoryUnavailable    = domi18n.Sentinel(domi18n.KeyUCAutoInvUnavail)
	ErrTemplateRender          = domi18n.Sentinel(domi18n.KeyUCAutoTemplateRender)
	ErrBatchFailed             = domi18n.Sentinel(domi18n.KeyUCAutoBatchFailed)
	ErrPlaybookFailed          = domi18n.Sentinel(domi18n.KeyUCAutoPlaybookFailed)
	ErrPlaybookAborted         = domi18n.Sentinel(domi18n.KeyUCAutoPlaybookAborted)
	ErrUncertainOutcome        = domi18n.Sentinel(domi18n.KeyUCAutoUncertainOutcome)
	ErrUncertainDurability     = domi18n.Sentinel(domi18n.KeyUCAutoUncertainDurable)
	ErrUnsupportedAction       = domi18n.Sentinel(domi18n.KeyUCAutoUnsupportedAction)
	ErrSymlinkPolicyDenied     = domi18n.Sentinel(domi18n.KeyUCAutoSymlinkDenied)
)

func ErrString(err error, fallback string) string {
	if err != nil {
		return err.Error()
	}
	return fallback
}

func ApplyOptionalTimeout(ctx context.Context, durOpt algebraic.Option[algebraic.Duration]) (context.Context, context.CancelFunc) {
	return opstream.ApplyOptionalTimeout(ctx, durOpt)
}

func MakeNotStartedOutcome(phase execution.StartPhase, code string, err error) execution.ExecutionOutcome {
	if errors.Is(err, ports.ErrVaultLocked) {
		code = "vault_locked"
	}
	return opstream.NotStartedOutcome(phase, code, err)
}

func ClassifyPostStartOutcome(ctx context.Context, out execution.ExecutionOutcome, waitErr error) execution.ExecutionOutcome {
	return opstream.ClassifyPostStartOutcome(ctx, out, waitErr)
}

func OutcomeTruncated(out execution.ExecutionOutcome) bool {
	c, ok := out.(*execution.OutcomeCompleted)
	return ok && c.Truncated()
}

func ClassifyRemoteWriteError(ctx context.Context, err error) execution.ExecutionOutcome {
	for _, preErr := range [...]error{
		ports.ErrAlreadyExists, ports.ErrNotFound, ports.ErrRemoteIsDir, ports.ErrRemoteAnchorMismatch,
		ports.ErrSymlinkRejected, ports.ErrNotRegularFile, ports.ErrPermissionDenied, ports.ErrInvalidArgument, gate.ErrScopeEscalated,
	} {
		if errors.Is(err, preErr) {
			return MakeNotStartedOutcome(execution.StartPhaseRequestRejected, "remote_write_rejected", err)
		}
	}
	if errors.Is(err, ErrUncertainDurability) {
		out, _ := execution.NewOutcomeUnknown(execution.ExecPhaseRunning, "applied_not_durable", err.Error())
		return out
	}
	return ClassifyPostStartOutcome(ctx, nil, err)
}

func MapEnsureTerminalState(state fsm.EnsureState, lastOutcome execution.ExecutionOutcome) (playbook.StepStatus, execution.ExecutionOutcome, string) {
	switch state.Phase() {
	case fsm.EnsurePhaseConvergedUnchanged:
		okOut, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		return playbook.StepStatusSucceeded, okOut, "ensure converged (unchanged)"
	case fsm.EnsurePhaseConvergedChanged:
		okOut, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		return playbook.StepStatusChanged, okOut, "ensure converged (changed)"
	case fsm.EnsurePhaseUncertainOutcome:
		if unk, ok := state.UnknownOutcome().Get(); ok && unk.IsValid() {
			if state.Reason() != "" {
				return playbook.StepStatusOutcomeUnknown, unk, state.Reason()
			}
			return playbook.StepStatusOutcomeUnknown, unk, unk.Reason()
		}
		fallback, _ := execution.NewOutcomeUnknown(execution.ExecPhaseRunning, "ensure_unknown", state.Reason())
		return playbook.StepStatusOutcomeUnknown, fallback, state.Reason()
	case fsm.EnsurePhaseFailed:
		if state.Reason() != "" {
			return playbook.StepStatusFailed, lastOutcome, state.Reason()
		}
		return playbook.StepStatusFailed, lastOutcome, "ensure failed"
	default:
		return playbook.StepStatusFailed, lastOutcome, "unexpected ensure terminal phase"
	}
}

func MapOutcomeToStepStatus(outcome execution.ExecutionOutcome, execErr error, successStatus playbook.StepStatus) (playbook.StepStatus, execution.ExecutionOutcome, string) {
	if outcome == nil || !outcome.IsValid() {
		out := MakeNotStartedOutcome(execution.StartPhaseValidate, "missing_outcome", execErr)
		return playbook.StepStatusFailed, out, ErrString(execErr, "missing execution outcome")
	}
	switch v := outcome.(type) {
	case *execution.OutcomeUnknown:
		if v.Reason() != "" {
			return playbook.StepStatusOutcomeUnknown, v, v.Reason()
		}
		return playbook.StepStatusOutcomeUnknown, v, ErrString(execErr, "outcome unknown")
	case *execution.OutcomeNotStarted:
		if v.Reason() != "" {
			return playbook.StepStatusFailed, v, v.Reason()
		}
		return playbook.StepStatusFailed, v, ErrString(execErr, "not started")
	case *execution.OutcomeCompleted:
		if v.Succeeded() && execErr == nil {
			return successStatus, v, "ok"
		}
		return playbook.StepStatusFailed, v, ErrString(execErr, "non-zero exit status")
	default:
		return playbook.StepStatusFailed, outcome, "invalid execution outcome"
	}
}

func BuildSimpleStepRecord(
	nodeID inventory.NodeID,
	stepID playbook.StepID,
	status playbook.StepStatus,
	outcome algebraic.Option[execution.ExecutionOutcome],
	dur algebraic.Duration,
	msg string,
) playbook.StepExecutionRecord {
	rec, err := playbook.NewStepExecutionRecord(playbook.StepExecutionRecordSpec{
		NodeID: nodeID, StepID: stepID, Status: status, Outcome: outcome, Duration: dur, Message: strings.TrimSpace(msg),
	})
	if err == nil {
		return rec
	}
	fallback, _ := playbook.NewStepExecutionRecord(playbook.StepExecutionRecordSpec{
		NodeID: nodeID, StepID: stepID, Status: status, Duration: algebraic.ZeroDuration(), Message: msg,
	})
	return fallback
}
