package sesspriv

import (
	"context"
	"io"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// InteractivePrivilegeInput 封装交互式提权会话（ssh --sudo/--su/--doas）的纯规划校验输入。
type InteractivePrivilegeInput struct {
	Policy      algebraic.Option[inventory.PrivilegePolicy]
	TargetUser  algebraic.Option[option.Username]
	PasswordRef algebraic.Option[secret.Ref]
	PromptMode  ports.PrivilegePromptMode
	Timeout     algebraic.Option[algebraic.Duration]
	HasVault    bool
	CanInteract bool
}

// ResolvedInteractivePrivilege 保存交互式提权会话归一化后的不可变规划快照。
type ResolvedInteractivePrivilege struct {
	Active         bool
	Method         ports.PrivilegeMethod
	IsAuto         bool
	MethodLabel    string
	TargetUser     algebraic.Option[option.Username]
	PasswordRef    algebraic.Option[secret.Ref]
	PromptMode     ports.PrivilegePromptMode
	PromptPattern  algebraic.Option[string]
	Timeout        algebraic.Option[algebraic.Duration]
	NonInteractive bool
}

// ResolveInteractivePrivilege 校验交互式会话的可选提权参数；
// 先执行 PromptMode 越界失败关闭校验，当 Policy 为 None 或 PrivilegePolicyNone 时仅允许非 Force 提示策略并返 Active=false。
func ResolveInteractivePrivilege(in InteractivePrivilegeInput) (ResolvedInteractivePrivilege, error) {
	if !in.PromptMode.IsZero() && !in.PromptMode.IsValid() {
		return ResolvedInteractivePrivilege{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PromptMode"))
	}
	pol, hasPol := in.Policy.Get()
	if !hasPol {
		if in.TargetUser.IsSome() || in.PasswordRef.IsSome() || in.PromptMode == ports.PrivilegePromptForce || in.Timeout.IsSome() {
			return ResolvedInteractivePrivilege{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "PrivilegePolicy"))
		}
		return ResolvedInteractivePrivilege{}, nil
	}
	if !pol.IsValid() {
		return ResolvedInteractivePrivilege{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePolicy"))
	}
	if pol.Method() == inventory.PrivilegePolicyNone {
		if in.PasswordRef.IsSome() || in.PromptMode == ports.PrivilegePromptForce {
			return ResolvedInteractivePrivilege{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "password_source"))
		}
		return ResolvedInteractivePrivilege{}, nil
	}
	return resolveActiveInteractivePrivilege(in, pol)
}

func resolveActiveInteractivePrivilege(in InteractivePrivilegeInput, pol inventory.PrivilegePolicy) (ResolvedInteractivePrivilege, error) {
	if u, ok := in.TargetUser.Get(); ok && !u.IsValid() {
		return ResolvedInteractivePrivilege{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegeTargetUser"))
	}
	if d, ok := in.Timeout.Get(); ok && !d.IsPositive() {
		return ResolvedInteractivePrivilege{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "PrivilegeTimeout"))
	}
	if err := validatePrivilegeSecretSource(in.PasswordRef, in.PromptMode, pol.NonInteractive(), in.HasVault, in.CanInteract); err != nil {
		return ResolvedInteractivePrivilege{}, err
	}
	method, isAuto, err := mapPrivilegePolicyMethod(pol.Method())
	if err != nil {
		return ResolvedInteractivePrivilege{}, err
	}
	label := "auto"
	if !isAuto {
		label = method.String()
	}
	return ResolvedInteractivePrivilege{
		Active:         true,
		Method:         method,
		IsAuto:         isAuto,
		MethodLabel:    label,
		TargetUser:     in.TargetUser,
		PasswordRef:    in.PasswordRef,
		PromptMode:     in.PromptMode,
		PromptPattern:  pol.PromptPattern(),
		Timeout:        in.Timeout,
		NonInteractive: pol.NonInteractive(),
	}, nil
}

// AppendInteractivePrivilegeParams 将交互式提权元数据写入 OperationBinding.Parameters 防审批篡改（0 明文）。
func AppendInteractivePrivilegeParams(params map[string]string, res ResolvedInteractivePrivilege) {
	if !res.Active || params == nil {
		return
	}
	targetUser := "root"
	if u, ok := res.TargetUser.Get(); ok && u.IsValid() {
		targetUser = u.String()
	}
	params["privilege_method"] = res.MethodLabel
	params["target_user"] = targetUser
	params["non_interactive"] = strconv.FormatBool(res.NonInteractive)
	params["privilege_password_ref"] = formatPrivilegePasswordRef(res.PasswordRef)
	params["privilege_prompt_mode"] = res.PromptMode.BindingString()
	params["prompt_pattern"] = formatPrivilegePromptPattern(res.PromptPattern)
	params["privilege_timeout"] = formatPrivilegeTimeout(res.Timeout)
}

// BuildPrivilegedInteractiveGateReq 构造交互式提权 Shell 会话的 CapExecute 门控请求（风险恒抬升至 RiskDangerous）。
func BuildPrivilegedInteractiveGateReq(
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID string,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	resolved ResolvedInteractivePrivilege,
) (gate.GateRequest[security.CapExecute], error) {
	effRisk := security.RiskDangerous.Join(risk.OrElse(security.RiskSafe))
	params := map[string]string{"user": targetHop.Username().String()}
	sessplan.AppendForwardAgentParams(params, forwardAgent)
	AppendInteractivePrivilegeParams(params, resolved)
	return sessplan.BuildGateReq[security.CapExecute](sessplan.GateReqInput{
		Plan: connPlan, TargetHop: targetHop, NodeID: nodeID, Action: "shell_privileged",
		Summary: resolved.MethodLabel + ": interactive shell", Risk: effRisk,
		Params: params, Approval: approval, Stream: stream,
	})
}

// MaterializeInteractiveStreamRequest 在已建立会话打开器上按需探测 auto 提权方法与外层方言，
// 构造不可变 ports.PrivilegeStreamRequest（InteractiveShell 模式）。
func MaterializeInteractiveStreamRequest(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	res ResolvedInteractivePrivilege,
) (ports.PrivilegeStreamRequest, error) {
	method := res.Method
	outerDialect := execution.DialectUnknown
	if res.IsAuto {
		probedMethod, probedDialect, err := probeAutoPrivilegeOnOpener(ctx, shellProbe, opener)
		if err != nil {
			return sessplan.ZeroVal[ports.PrivilegeStreamRequest](), err
		}
		method, outerDialect = probedMethod, probedDialect
	} else if shellProbe != nil {
		probed, err := probeOuterDialectOnOpener(ctx, shellProbe, opener)
		if err != nil {
			return sessplan.ZeroVal[ports.PrivilegeStreamRequest](), err
		}
		outerDialect = probed
	}
	return ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         method,
		Mode:           ports.PrivilegeStreamModeInteractiveShell,
		TargetUser:     res.TargetUser,
		NonInteractive: res.NonInteractive,
		Timeout:        res.Timeout,
		PromptPattern:  res.PromptPattern,
		OuterDialect:   outerDialect,
	})
}

func probeOuterDialectOnOpener(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
) (execution.LaunchDialect, error) {
	raw, err := shellProbe.ProbeShell(ctx, opener)
	if err != nil {
		return execution.DialectUnknown, err
	}
	norm, err := sessplan.NormalizeShellProbeResult(raw)
	if err != nil {
		return execution.DialectUnknown, err
	}
	if err := ValidatePrivilegeOuterDialect(norm.Dialect()); err != nil {
		return norm.Dialect(), err
	}
	return norm.Dialect(), nil
}

func probeAutoPrivilegeOnOpener(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
) (ports.PrivilegeMethod, execution.LaunchDialect, error) {
	dialect := execution.DialectUnknown
	if shellProbe != nil {
		probed, err := probeOuterDialectOnOpener(ctx, shellProbe, opener)
		if err != nil {
			return ports.PrivilegeMethodInvalid, execution.DialectUnknown, err
		}
		dialect = probed
	}
	probePlan, err := BuildPrivilegeAutoProbePlan(dialect)
	if err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	defer func() { _ = sess.Close() }()
	outBuf := NewBoundedBuffer(MaxAutoPrivilegeProbeBytes)
	if err := sess.Start(ctx, probePlan, ports.ExecStreams{Stdout: outBuf, Stderr: io.Discard}); err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	if _, err := sess.Wait(ctx); err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	method, err := ParsePrivilegeAutoProbeOutput(outBuf.String())
	return method, dialect, err
}

// FinalizePrestartPrivilegeOutcome 在提权执行尚未调用 Escalator 即失败时，按是否进入连接池/租约构造确定性 OutcomeNotStarted。
func FinalizePrestartPrivilegeOutcome(enteredPool, enteredLease bool, outcome execution.ExecutionOutcome, err error) (execution.ExecutionOutcome, error) {
	if outcome != nil && outcome.IsValid() {
		return outcome, err
	}
	phase, code := execution.StartPhaseAuthorize, "privilege_prestart_failed"
	if enteredPool && !enteredLease {
		phase, code = execution.StartPhaseDial, "lease_failed"
	}
	return sessplan.NotStartedOutcome(phase, code, err), err
}

// ProbeOpenerDirectNativeTTY 轻探会话打开器是否返回原生 OpenSSH DirectTTYRemoteSession。
func ProbeOpenerDirectNativeTTY(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
) (bool, error) {
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return false, err
	}
	direct := ports.UsesDirectNativeTTY(sess)
	_ = sess.Close()
	return direct, nil
}

// CheckLeaseDirectNativeTTY 在提权交互 PTY 租约内检测 DirectTTYRemoteSession 并失败关闭返回 ErrUnsupported。
func CheckLeaseDirectNativeTTY(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	needProbe bool,
) (execution.ExecutionOutcome, error) {
	if !needProbe {
		return nil, nil
	}
	direct, pErr := ProbeOpenerDirectNativeTTY(ctx, opener)
	if pErr != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseSessionOpen, "open_session_failed", pErr), pErr
	}
	if direct {
		uErr := domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCSessPrivDirectTTYUnsupported)
		return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "direct_native_tty_unsupported", uErr), uErr
	}
	return nil, nil
}

// LeafControlPolicyEnabled 报告租约连接计划末跳是否仍启用 ControlPolicy，
// 用于避免经 WithoutLeafControlPolicy 回退至直连池租约后执行多余的 DirectTTY 探测。
func LeafControlPolicyEnabled(leasePlan plan.SealedConnectionPlan) bool {
	leaf, ok := leasePlan.Target()
	return ok && leaf.Transport().ControlPolicy().IsEnabled()
}
