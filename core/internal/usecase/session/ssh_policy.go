package session

import (
	"context"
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
func (p SSHPolicyPlan) SetEnv() map[string]string {
	if !p.valid || len(p.data.SetEnv) == 0 {
		return nil
	}
	return maps.Clone(p.data.SetEnv)
}
func (p SSHPolicyPlan) StdinNull() bool            { return p.valid && p.data.StdinNull }
func (p SSHPolicyPlan) ExitOnForwardFailure() bool { return p.valid && p.data.ExitOnForwardFailure }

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
//   - 每条转发均通过 StartForward 强制获取 gate.Authorized[security.CapTunnel] 能力令牌；
//   - 任一转发失败时立即逆序回滚释放已启动句柄，确保 0 句柄与协程泄漏。
func (s *Service) ActivateSSHPolicyForwards(ctx context.Context, req ActivateSSHForwardsRequest) ([]ForwardInfo, error) {
	if err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); err != nil {
		return nil, err
	}
	if !req.ExplicitCLI {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "activate_policy_forwards"), domi18n.Str("state", "non_cli_path"))
	}
	sshPlan, err := PlanSSHPolicyActivation(req.Policy, false)
	if err != nil {
		return nil, err
	}
	specs := sshPlan.Forwards()
	if len(specs) == 0 {
		return nil, nil
	}
	started := make([]ForwardInfo, 0, len(specs))
	for _, spec := range specs {
		info, fErr := s.StartForward(ctx, StartForwardRequest{
			Plan: req.Plan, Spec: spec, NodeID: req.NodeID, Risk: req.Risk, Approval: req.Approval,
		})
		if fErr != nil {
			s.rollbackStartedForwards(ctx, started)
			return nil, fErr
		}
		started = append(started, info)
	}
	return started, nil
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
