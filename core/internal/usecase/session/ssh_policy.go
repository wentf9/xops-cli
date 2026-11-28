package session

import (
	"context"
	"errors"
	"io"
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// SSHPolicyPlan 封装从 option.EffectivePolicy 投影得到的不可变显式 CLI ssh 激活规划；
// 零值恒无效并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type SSHPolicyPlan struct {
	data  sessplan.SSHPolicyPlanData
	valid bool
}

// PlanSSHPolicyActivation 将持久化 EffectivePolicy 投影为显式 CLI ssh 转发/TUN/会话激活规划；
// 对无效策略及 ForkAfterAuthentication==true（诚实 Go 多协程运行时边界）严格失败关闭。
func PlanSSHPolicyActivation(policy option.EffectivePolicy, hasExplicitCommand bool) (SSHPolicyPlan, error) {
	data, err := sessplan.BuildSSHPolicyPlan(policy, hasExplicitCommand, algebraic.None[plan.HopSpec](), nil)
	if err != nil {
		return SSHPolicyPlan{}, err
	}
	return SSHPolicyPlan{data: data, valid: true}, nil
}

// SSHPolicyPlan 零值安全只读访问器（切片与映射均返回防御性拷贝）。
func (p SSHPolicyPlan) IsValid() bool { return p.valid }
func (p SSHPolicyPlan) IsZero() bool  { return !p.valid }
func (p SSHPolicyPlan) Forwards() []ports.ForwardSpec {
	if !p.valid || len(p.data.Forwards) == 0 {
		return nil
	}
	return slices.Clone(p.data.Forwards)
}
func (p SSHPolicyPlan) RemoteCommand() algebraic.Option[string] {
	if !p.valid {
		return algebraic.None[string]()
	}
	return p.data.RemoteCommand
}
func (p SSHPolicyPlan) RequestTTY() RequestTTYMode {
	if !p.valid {
		return RequestTTYUnset
	}
	return RequestTTYMode(p.data.RequestTTY)
}
func (p SSHPolicyPlan) SessionType() option.SessionTypeMode {
	if !p.valid {
		return option.SessionTypeUnset
	}
	return p.data.SessionType
}

// EscapeChar 返回会话转义字符策略；零值无效规划安全返回零值 EscapeCharSpec。
func (p SSHPolicyPlan) EscapeChar() option.EscapeCharSpec {
	if !p.valid {
		return sessplan.ZeroVal[option.EscapeCharSpec]()
	}
	return p.data.EscapeChar
}
func (p SSHPolicyPlan) SetEnv() map[string]string {
	if !p.valid || len(p.data.SetEnv) == 0 {
		return nil
	}
	return maps.Clone(p.data.SetEnv)
}
func (p SSHPolicyPlan) StdinNull() bool            { return p.valid && p.data.StdinNull }
func (p SSHPolicyPlan) ExitOnForwardFailure() bool { return p.valid && p.data.ExitOnForwardFailure }

// ForwardActivationFailure 表示 ExitOnForwardFailure==false 模式下单条转发运行期绑定失败的不可变诊断记录；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ForwardActivationFailure struct {
	spec  ports.ForwardSpec
	err   error
	valid bool
}

// IsValid 报告 ForwardActivationFailure 是否有效。
func (f ForwardActivationFailure) IsValid() bool { return f.valid && f.spec.IsValid() && f.err != nil }

// IsZero 报告 ForwardActivationFailure 是否处于零值无效态。
func (f ForwardActivationFailure) IsZero() bool { return !f.IsValid() }

// Spec 返回失败转发对应的规格快照；零值返回零值 ForwardSpec。
func (f ForwardActivationFailure) Spec() ports.ForwardSpec {
	if !f.IsValid() {
		return sessplan.ZeroVal[ports.ForwardSpec]()
	}
	return f.spec
}

// Err 返回运行期绑定或监听失败原因；零值返回 nil。
func (f ForwardActivationFailure) Err() error {
	if !f.IsValid() {
		return nil
	}
	return f.err
}

// SSHForwardsActivationResult 封装显式 CLI ssh 批量激活持久化转发的不可变结果（已启动句柄与运行期失败清单）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type SSHForwardsActivationResult struct {
	started []ForwardInfo
	failed  []ForwardActivationFailure
	valid   bool
}

// IsValid 报告 SSHForwardsActivationResult 是否经 ActivateSSHPolicyForwards 合法返回。
func (r SSHForwardsActivationResult) IsValid() bool { return r.valid }

// IsZero 报告 SSHForwardsActivationResult 是否处于零值无效态。
func (r SSHForwardsActivationResult) IsZero() bool { return !r.IsValid() }

// Started 返回成功启动的受管转发句柄切片副本。
func (r SSHForwardsActivationResult) Started() []ForwardInfo {
	if !r.valid || len(r.started) == 0 {
		return nil
	}
	return slices.Clone(r.started)
}

// Failed 返回 ExitOnForwardFailure==false 模式下记录的运行期绑定失败明细切片副本。
func (r SSHForwardsActivationResult) Failed() []ForwardActivationFailure {
	if !r.valid || len(r.failed) == 0 {
		return nil
	}
	return slices.Clone(r.failed)
}

// ActivateSSHForwardsRequest 描述显式 CLI ssh 路径下按 EffectivePolicy 门控激活持久化转发与 TUN 的输入。
// 必须显式设置 ExplicitCLI=true（零值严格失败关闭），确保 ProbeShell/MCP/SFTP 等非 CLI 路径绝不隐式触发。
type ActivateSSHForwardsRequest struct {
	ExplicitCLI bool
	Plan        plan.SealedConnectionPlan
	Policy      option.EffectivePolicy
	NodeID      string
	Risk        algebraic.Option[security.RiskLevel]
	Approval    algebraic.Option[gate.ApprovalSubmission]
}

// ActivateSSHPolicyForwards 在显式 CLI ssh 边界激活持久化 local_forward/remote_forward/dynamic_forward/tunnel：
//   - 校验 ExplicitCLI==true，否则零拨号失败关闭；
//   - 拒绝 fork_after_authentication==true（诚实 Go 多协程边界，返回 ErrInvalidRequest + ports.ErrUnsupported）；
//   - 从 Policy 构造 ForwardBindOptions 透传至每条 StartForward（强制经 gate.Authorized[security.CapTunnel] 审批防篡改）；
//   - 安全/门控/审计/取消硬错误或 ExitOnForwardFailure==true 下的任意失败，均立即 LIFO 回滚已启动句柄并返回错误；
//   - 仅当 ExitOnForwardFailure==false 且为运行期绑定/监听失败时记录至 Failed 并继续后续转发。
func (s *Service) ActivateSSHPolicyForwards(ctx context.Context, req ActivateSSHForwardsRequest) (SSHForwardsActivationResult, error) {
	if err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); err != nil {
		return SSHForwardsActivationResult{}, err
	}
	if !req.ExplicitCLI {
		return SSHForwardsActivationResult{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "activate_policy_forwards"), domi18n.Str("state", "non_cli_path"))
	}
	sshPlan, err := PlanSSHPolicyActivation(req.Policy, false)
	if err != nil {
		return SSHForwardsActivationResult{}, err
	}
	bindOpts, err := buildPolicyForwardBindOptions(req.Policy)
	if err != nil {
		return SSHForwardsActivationResult{}, err
	}
	specs := sshPlan.Forwards()
	if len(specs) == 0 {
		return SSHForwardsActivationResult{valid: true}, nil
	}
	return s.activateForwardsLoop(ctx, req, specs, bindOpts, sshPlan.ExitOnForwardFailure())
}

func buildPolicyForwardBindOptions(pol option.EffectivePolicy) (ports.ForwardBindOptions, error) {
	opts, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          pol.GatewayPorts(),
		StreamLocalBindUnlink: algebraic.Some(pol.StreamLocalBindUnlink()),
		StreamLocalBindMask:   algebraic.Some(pol.StreamLocalBindMask()),
	})
	if err != nil {
		return sessplan.ZeroVal[ports.ForwardBindOptions](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return opts, nil
}

func (s *Service) activateForwardsLoop(
	ctx context.Context,
	req ActivateSSHForwardsRequest,
	specs []ports.ForwardSpec,
	bindOpts ports.ForwardBindOptions,
	exitOnFailure bool,
) (SSHForwardsActivationResult, error) {
	started := make([]ForwardInfo, 0, len(specs))
	var failed []ForwardActivationFailure
	for _, spec := range specs {
		info, fErr := s.StartForward(ctx, StartForwardRequest{
			Plan: req.Plan, Spec: spec, BindOptions: algebraic.Some(bindOpts),
			NodeID: req.NodeID, Risk: req.Risk, Approval: req.Approval,
		})
		if fErr != nil {
			if exitOnFailure || ctx.Err() != nil || isHardForwardActivationError(fErr) {
				s.rollbackStartedForwards(ctx, started)
				return SSHForwardsActivationResult{}, fErr
			}
			failed = append(failed, ForwardActivationFailure{spec: spec, err: fErr, valid: true})
			continue
		}
		started = append(started, info)
	}
	return SSHForwardsActivationResult{started: started, failed: failed, valid: true}, nil
}

// isHardForwardActivationError 严格区分不可恢复的安全/门控/审计/参数/取消硬错误与运行期绑定失败；
// 硬错误在任何 ExitOnForwardFailure 设置下均严禁被吞并或继续后续转发。
func isHardForwardActivationError(err error) bool {
	if _, isCh := errors.AsType[*gate.ApprovalChallengeError](err); isCh {
		return true
	}
	hardSentinels := [...]error{
		context.Canceled,
		context.DeadlineExceeded,
		ErrInvalidRequest,
		ErrServiceNotInitialized,
		ErrNilContext,
		gate.ErrGateHalted,
		gate.ErrAuthorizationDenied,
		gate.ErrApprovalRequired,
		gate.ErrApprovalRejected,
		gate.ErrScopeEscalated,
		gate.ErrAuditStageFailed,
		gate.ErrAuditPreWriteFailed,
		gate.ErrAuditUnstageFailed,
		ports.ErrAuditWriteFailed,
		ports.ErrAuditPostWrite,
		ports.ErrAuditHalted,
	}
	for _, target := range hardSentinels {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

func (s *Service) rollbackStartedForwards(ctx context.Context, started []ForwardInfo) {
	cleanCtx := context.WithoutCancel(ctx)
	for i := len(started) - 1; i >= 0; i-- {
		_ = s.StopForward(cleanCtx, started[i].Handle())
	}
}

// ExplicitSSHSessionRequest 描述显式 CLI ssh 路径下结合 EffectivePolicy 执行远端会话或持久化 remote_command 的输入。
// 必须显式设置 ExplicitCLI=true（零值严格失败关闭），确保 ProbeShell/MCP/SFTP 等非 CLI 路径绝不隐式触发 remote_command。
type ExplicitSSHSessionRequest struct {
	ExplicitCLI       bool
	Plan              plan.SealedConnectionPlan
	Policy            option.EffectivePolicy
	ExplicitCommand   algebraic.Option[execution.CommandPlan]
	NodeExecution     algebraic.Option[execution.LaunchProfile]
	ExecutionOverride algebraic.Option[execution.LaunchProfile]
	NodeID, Term      string
	Stdin             io.Reader
	Stdout, Stderr    io.Writer
	RequestTTY        RequestTTYMode
	Risk              algebraic.Option[security.RiskLevel]
	Approval          algebraic.Option[gate.ApprovalSubmission]
	OperationStream   *events.OperationStream
}

// RunExplicitSSHSession 在显式 CLI ssh 边界结合 EffectivePolicy 执行单命令、持久化 remote_command 或交互式 Shell：
//   - 强制校验 ExplicitCLI==true，并对 fork_after_authentication==true 与非默认 SessionType 失败关闭；
//   - 持久化 remote_command 仅在无显式 CLI 命令时激活，且强制经 6 级 execution 继承链、gate.Authorized[CapExecute] 与 CommandTexts 黑名单校验；
//   - 自动应用 Policy.RequestTTY、Policy.StdinNull 与 Policy.SetEnv。
func (s *Service) RunExplicitSSHSession(ctx context.Context, req ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error) {
	defer sessplan.CloseStream(req.OperationStream)
	spec, err := s.prepareExplicitSSHSession(ctx, req)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_ssh_policy_session", err), err
	}
	return s.executeSession(ctx, spec)
}

func (s *Service) prepareExplicitSSHSession(ctx context.Context, req ExplicitSSHSessionRequest) (sessionRunSpec, error) {
	if err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); err != nil {
		return sessionRunSpec{}, err
	}
	if !req.ExplicitCLI {
		return sessionRunSpec{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "run_explicit_ssh_session"), domi18n.Str("state", "non_cli_path"))
	}
	targetHop, _, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return sessionRunSpec{}, err
	}
	data, err := sessplan.BuildSSHPolicyPlan(req.Policy, req.ExplicitCommand.IsSome(), algebraic.Some(targetHop), s.cfg.Env)
	if err != nil {
		return sessionRunSpec{}, err
	}
	if err := validateExplicitSessionType(data.SessionType); err != nil {
		return sessionRunSpec{}, err
	}
	ttyMode := req.RequestTTY
	if ttyMode.IsZero() {
		ttyMode = RequestTTYMode(data.RequestTTY)
	}
	cmdOpt, action, summary, err := s.resolveExplicitSSHCommand(req, data.RemoteCommand, ttyMode)
	if err != nil {
		return sessionRunSpec{}, err
	}
	stdin := req.Stdin
	if data.StdinNull {
		stdin = nil
	}
	return sessionRunSpec{
		plan: req.Plan, command: cmdOpt, action: action, nodeID: req.NodeID, term: req.Term, summary: summary,
		extraEnv: data.SetEnv, stdin: stdin, stdout: req.Stdout, stderr: req.Stderr, requestTTY: ttyMode,
		risk: req.Risk, approval: req.Approval, operationStream: req.OperationStream,
	}, nil
}

func validateExplicitSessionType(st option.SessionTypeMode) error {
	switch st {
	case option.SessionTypeUnset, option.SessionTypeDefault:
		return nil
	case option.SessionTypeNone:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "start_session"), domi18n.Str("state", "session_type_none"))
	case option.SessionTypeSubsystem:
		return domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "session_type_subsystem"))
	default:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SessionType"))
	}
}

func (s *Service) resolveExplicitSSHCommand(
	req ExplicitSSHSessionRequest,
	policyRemoteCmd algebraic.Option[string],
	ttyMode RequestTTYMode,
) (algebraic.Option[execution.CommandPlan], string, string, error) {
	if explicitCmd, hasExplicit := req.ExplicitCommand.Get(); hasExplicit {
		effCmd, err := sessplan.ResolveEffectiveCommand(explicitCmd, req.ExecutionOverride, req.NodeExecution, s.cfg.DefaultExecution)
		if err != nil {
			return algebraic.None[execution.CommandPlan](), "", "", err
		}
		if err := sessplan.ValidateScriptTTY(effCmd, sessplan.TTYMode(ttyMode)); err != nil {
			return algebraic.None[execution.CommandPlan](), "", "", err
		}
		return algebraic.Some(effCmd), "exec", effCmd.RedactedSummary(), nil
	}
	if rcText, hasRC := policyRemoteCmd.Get(); hasRC {
		prof, err := sessplan.ResolveLaunchProfile(ExecutionInheritanceSpec{
			CLI: req.ExecutionOverride, Node: req.NodeExecution, Global: s.cfg.DefaultExecution,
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
