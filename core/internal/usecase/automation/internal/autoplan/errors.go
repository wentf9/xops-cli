// Package autoplan 提供 core/internal/usecase/automation 的无状态计划规划、变量合并、摘要计算、
// 模板渲染、远端 POSIX 路径规范化校验、结果状态分类、流式事件发射、门控绑定参数编译、
// 请求可选字段校验与双模态本地源文件（ScopedRootFS / OperatorReadFS）有界加载辅助函数。
//
// 本包为无环内部子包，不持有 Service 运行态或连接池租约，所有哨兵错误由父包 automation 只读重导出以保持指针同一性。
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
	"github.com/wentf9/xops-cli/core/ports"
)

// 自动化规划、流发射与远端路径规范化共享常量。
const (
	ToolAutomation            = "automation"
	OutputChunkMaxSize        = 32 << 10
	MaxRemoteCanonicalHops    = 128
	DefaultRemoteFilePerm     = 0o644
	TerminalEventTimeout      = 50 * time.Millisecond
	BatchPlansDigestDomainTag = "xops.automation.batch_plans.v1"
	VarsDigestDomainTag       = "xops.automation.vars.v1"
)

// 不可变哨兵错误，由父包 core/internal/usecase/automation 只读重导出以供外部 errors.Is 判定。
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

// ZeroVal 返回任意类型 T 的零值。
func ZeroVal[T any]() (z T) { return z }

// PickIf 根据条件 cond 返回 yes 或 no。
func PickIf[T any](cond bool, yes, no T) T {
	if cond {
		return yes
	}
	return no
}

// FirstErr 返回错误列表中的首个非 nil 错误。
func FirstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// ErrString 在 err 非空时返回其规范错误串，否则返回 fallback。
func ErrString(err error, fallback string) string {
	if err != nil {
		return err.Error()
	}
	return fallback
}

// ApplyOptionalTimeout 在存在正时长超时配置时派生带超时子上下文，否则原样返回。
func ApplyOptionalTimeout(ctx context.Context, durOpt algebraic.Option[algebraic.Duration]) (context.Context, context.CancelFunc) {
	if d, ok := durOpt.Get(); ok && d.IsPositive() {
		return context.WithTimeout(ctx, d.Std())
	}
	return ctx, func() {}
}

// MakeNotStartedOutcome 构造启动前失败的不可变 OutcomeNotStarted 结果。
func MakeNotStartedOutcome(phase execution.StartPhase, code string, err error) execution.ExecutionOutcome {
	out, _ := execution.NewOutcomeNotStarted(phase, code, ErrString(err, ""))
	return out
}

// ClassifyPostStartOutcome 对命令启动后的结束状态做失败关闭归类：未产生合法结果一律映射为 OutcomeUnknown。
func ClassifyPostStartOutcome(ctx context.Context, out execution.ExecutionOutcome, waitErr error) execution.ExecutionOutcome {
	if out != nil && out.IsValid() {
		return out
	}
	phase, code := execution.ExecPhaseTransportLost, "transport_lost"
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(waitErr, context.DeadlineExceeded) {
		phase, code = execution.ExecPhaseTimedOut, "timed_out"
	} else if ctx.Err() != nil || errors.Is(waitErr, context.Canceled) {
		phase, code = execution.ExecPhaseCanceled, "canceled"
	}
	unk, _ := execution.NewOutcomeUnknown(phase, code, ErrString(waitErr, "remote session ended without terminal outcome"))
	return unk
}

// OutcomeTruncated 判断已完成的执行结果是否标记了输出截断。
func OutcomeTruncated(out execution.ExecutionOutcome) bool {
	c, ok := out.(*execution.OutcomeCompleted)
	return ok && c.Truncated()
}

// ClassifyRemoteWriteError 将远端写文件错误严格区分为写前拒绝（OutcomeNotStarted）与写期中断/持久性不确定（OutcomeUnknown）。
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

// MapEnsureTerminalState 将 EnsureFSM 终态映射为 StepStatus、ExecutionOutcome 与规范说明。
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
			return playbook.StepStatusOutcomeUnknown, unk, PickIf(state.Reason() != "", state.Reason(), unk.Reason())
		}
		fallback, _ := execution.NewOutcomeUnknown(execution.ExecPhaseRunning, "ensure_unknown", state.Reason())
		return playbook.StepStatusOutcomeUnknown, fallback, state.Reason()
	case fsm.EnsurePhaseFailed:
		return playbook.StepStatusFailed, lastOutcome, PickIf(state.Reason() != "", state.Reason(), "ensure failed")
	default:
		return playbook.StepStatusFailed, lastOutcome, "unexpected ensure terminal phase"
	}
}

// MapOutcomeToStepStatus 将单步执行结果穷尽映射为 Playbook StepStatus 与规范消息。
func MapOutcomeToStepStatus(outcome execution.ExecutionOutcome, execErr error, successStatus playbook.StepStatus) (playbook.StepStatus, execution.ExecutionOutcome, string) {
	if outcome == nil || !outcome.IsValid() {
		out := MakeNotStartedOutcome(execution.StartPhaseValidate, "missing_outcome", execErr)
		return playbook.StepStatusFailed, out, ErrString(execErr, "missing execution outcome")
	}
	switch v := outcome.(type) {
	case *execution.OutcomeUnknown:
		return playbook.StepStatusOutcomeUnknown, v, PickIf(v.Reason() != "", v.Reason(), ErrString(execErr, "outcome unknown"))
	case *execution.OutcomeNotStarted:
		return playbook.StepStatusFailed, v, PickIf(v.Reason() != "", v.Reason(), ErrString(execErr, "not started"))
	case *execution.OutcomeCompleted:
		if v.Succeeded() && execErr == nil {
			return successStatus, v, "ok"
		}
		return playbook.StepStatusFailed, v, ErrString(execErr, "non-zero exit status")
	default:
		return playbook.StepStatusFailed, outcome, "invalid execution outcome"
	}
}

// BuildSimpleStepRecord 构造校验后的不可变 StepExecutionRecord（含安全回退）。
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
