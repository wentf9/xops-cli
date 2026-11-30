package sessplan

import (
	"context"
	"errors"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

// BuildPolicyForwardBindOptions 从已折叠四层策略构造不可变 ForwardBindOptions（含 AddressFamily 约束）。
func BuildPolicyForwardBindOptions(pol option.EffectivePolicy) (ports.ForwardBindOptions, error) {
	opts, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          pol.GatewayPorts(),
		StreamLocalBindUnlink: algebraic.Some(pol.StreamLocalBindUnlink()),
		StreamLocalBindMask:   algebraic.Some(pol.StreamLocalBindMask()),
		AddressFamily:         pol.AddressFamily(),
	})
	if err != nil {
		return ZeroVal[ports.ForwardBindOptions](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return opts, nil
}

// IsHardForwardActivationError 严格区分不可恢复的门控/审批/审计/熔断/认证/主机信任/凭据/参数/取消硬错误与运行期绑定失败；
// 门控与审计类硬错误单一委托 gate.IsGateError，确保在任何 ExitOnForwardFailure 设置下均立即 LIFO 回滚绝不吞并。
func IsHardForwardActivationError(err error) bool {
	if gate.IsGateError(err) {
		return true
	}
	for _, target := range [...]error{
		context.Canceled,
		context.DeadlineExceeded,
		ports.ErrNilContext,
		ports.ErrAuthFailed,
		ports.ErrSignerUnavailable,
		ports.ErrHostKeyUnknown,
		ports.ErrHostKeyMismatch,
		ports.ErrHostKeyRevoked,
		ports.ErrVaultLocked,
		ports.ErrSecretNotFound,
		ports.ErrInteractionCanceled,
		ports.ErrInteractionUnavailable,
		ErrNilContext,
		ErrInvalidRequest,
		ErrServiceNotInitialized,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// ValidateExplicitSessionType 核验显式 CLI ssh 会话类型处于当前允许执行的合法态（default 与 subsystem）。
func ValidateExplicitSessionType(st option.SessionTypeMode) error {
	switch st {
	case option.SessionTypeUnset, option.SessionTypeDefault, option.SessionTypeSubsystem:
		return nil
	case option.SessionTypeNone:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "start_session"), domi18n.Str("state", "session_type_none"))
	default:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SessionType"))
	}
}

// ResolveExplicitSSHCommand 依据显式 CLI 命令或持久化 RemoteCommand 求解最终 CommandPlan、动作名与摘要。
func ResolveExplicitSSHCommand(
	explicitCmd algebraic.Option[execution.CommandPlan],
	policyRemoteCmd algebraic.Option[string],
	execOverride, nodeExec, defaultExec algebraic.Option[execution.LaunchProfile],
	ttyMode TTYMode,
) (algebraic.Option[execution.CommandPlan], string, string, error) {
	if cmd, hasExplicit := explicitCmd.Get(); hasExplicit {
		effCmd, err := ResolveEffectiveCommand(cmd, execOverride, nodeExec, defaultExec)
		if err != nil {
			return algebraic.None[execution.CommandPlan](), "", "", err
		}
		if err := ValidateScriptTTY(effCmd, ttyMode); err != nil {
			return algebraic.None[execution.CommandPlan](), "", "", err
		}
		return algebraic.Some(effCmd), "exec", effCmd.RedactedSummary(), nil
	}
	if rcText, hasRC := policyRemoteCmd.Get(); hasRC {
		prof, err := ResolveLaunchProfile(ExecutionInheritanceSpec{
			CLI: execOverride, Node: nodeExec, Global: defaultExec,
		})
		if err != nil {
			return algebraic.None[execution.CommandPlan](), "", "", err
		}
		cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
			Kind: execution.PlanKindCommand, Profile: prof, Command: rcText,
		})
		if err != nil {
			return algebraic.None[execution.CommandPlan](), "", "", domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		return algebraic.Some(cmd), "remote_command", cmd.RedactedSummary(), nil
	}
	return algebraic.None[execution.CommandPlan](), "shell", "interactive shell", nil
}

// BuildPrivilegeStreams 构造提权执行所需的标准流、可选 PTY 与 SendEnv 环境变量集合。
func BuildPrivilegeStreams(
	ctx context.Context,
	termPort ports.TerminalPort,
	env ports.EnvPort,
	reqTerm string,
	reqTTY TTYMode,
	cmd execution.CommandPlan,
	targetHop plan.HopSpec,
	stdin io.Reader,
	stdout, stderr io.Writer,
	emitter *OperationEmitter,
) (ports.ExecStreams, error) {
	localInteractive := termPort != nil && termPort.IsInteractive()
	wantPTY := ResolveTTYDecision(reqTTY, false, cmd.PTY(), localInteractive).RequestPTY
	var sz ports.TerminalSize
	if wantPTY && localInteractive {
		sz, _ = termPort.Size()
	}
	ptyOpt, err := PrepareOptionalPTY(wantPTY, ResolvePTYTerm(reqTerm, env), sz)
	if err != nil {
		return ports.ExecStreams{}, err
	}
	return ports.ExecStreams{
		Stdin:  stdin,
		Stdout: WrapOutputWriter(ctx, stdout, emitter, events.OutputStreamStdout),
		Stderr: WrapOutputWriter(ctx, stderr, emitter, events.OutputStreamStderr),
		PTY:    ptyOpt,
		Env:    FilterSendEnv(targetHop, env),
	}, nil
}
