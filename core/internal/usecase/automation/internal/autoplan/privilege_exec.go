package autoplan

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

// ProbeAutoPrivilegeMethod 在已打开会话的远端主机上执行跨壳统一只读探测（sudo > doas > su），
// 解析 XOPS_PRIV= 输出标记为具体三态 ports.PrivilegeMethod；不可用或输出无效时失败关闭。
func ProbeAutoPrivilegeMethod(ctx context.Context, opener ports.SessionOpener) (ports.PrivilegeMethod, error) {
	probePlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:           execution.PlanKindCommand,
		Profile:        execution.DefaultServerLaunchProfile(),
		Command:        PrivilegeAutoProbeCommand,
		MaxOutputBytes: algebraic.Some(MaxPrivilegeProbeOutputBytes),
	})
	if err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	defer func() { _ = sess.Close() }()
	outW := NewBoundedCaptureWriter(ctx, nil, events.OutputStreamStdout, MaxPrivilegeProbeOutputBytes)
	if err := sess.Start(ctx, probePlan, ports.ExecStreams{Stdout: outW}); err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	waitOut, waitErr := sess.Wait(ctx)
	if waitErr != nil {
		return ports.PrivilegeMethodInvalid, waitErr
	}
	comp, ok := waitOut.(*execution.OutcomeCompleted)
	if !ok || !comp.Succeeded() {
		return ports.PrivilegeMethodInvalid, domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto"))
	}
	rawOut, _ := outW.Snapshot()
	method, ok := ParseAutoProbePrivilegeMethod(string(rawOut))
	if !ok {
		return ports.PrivilegeMethodInvalid, domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto"))
	}
	return method, nil
}

// ReprojectPrivilegeDialect 对非支持提权方言（PowerShell/Cmd/Raw）立即失败关闭，
// 对未知外层方言且注入 shellProbe 时执行远端登录壳探测并将结果重投影至 CommandPlan。
func ReprojectPrivilegeDialect(
	ctx context.Context,
	opener ports.SessionOpener,
	shellProbe ports.ShellProbePort,
	cmd execution.CommandPlan,
) (execution.CommandPlan, error) {
	if IsUnsupportedPrivilegeDialect(cmd.Profile().Dialect()) {
		return ZeroVal[execution.CommandPlan](), domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_dialect"))
	}
	if cmd.Profile().Dialect() != execution.DialectUnknown || shellProbe == nil {
		return cmd, nil
	}
	res, err := shellProbe.ProbeShell(ctx, opener)
	if err != nil {
		return ZeroVal[execution.CommandPlan](), err
	}
	if !res.IsValid() || !res.Dialect().IsValid() || res.Dialect() == execution.DialectUnknown {
		return ZeroVal[execution.CommandPlan](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "shell_probe_result"))
	}
	if IsUnsupportedPrivilegeDialect(res.Dialect()) {
		return ZeroVal[execution.CommandPlan](), domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_dialect"))
	}
	reproj, err := cmd.WithOuterDialect(res.Dialect())
	if err != nil {
		return ZeroVal[execution.CommandPlan](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return reproj, nil
}

// FinalizePrivilegedOutcome 按连接池租约与提权端口执行阶段统一收口 ExecutionOutcome 与错误：
// 未进入提权执行时恒合成确定性 OutcomeNotStarted，已进入提权执行却缺失有效结果时失败关闭归类。
func FinalizePrivilegedOutcome(
	ctx context.Context,
	outcome execution.ExecutionOutcome,
	runErr error,
	enteredPool, enteredLease, escalatorCalled bool,
) (execution.ExecutionOutcome, error) {
	if !escalatorCalled {
		err := FirstErr(runErr, ctx.Err(), ports.ErrClosed)
		if outcome == nil || !outcome.IsValid() {
			phase, code := execution.StartPhaseRequestRejected, "privilege_prestart_failed"
			if enteredPool && !enteredLease {
				phase, code = execution.StartPhaseDial, "lease_failed"
			}
			outcome = MakeNotStartedOutcome(phase, code, err)
		}
		return outcome, err
	}
	if outcome == nil || !outcome.IsValid() {
		return ClassifyPrivilegeOutcome(ctx, nil, runErr), runErr
	}
	return outcome, runErr
}
