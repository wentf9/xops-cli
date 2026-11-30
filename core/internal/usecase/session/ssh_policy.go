package session

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// SSHPolicyPlan / ForwardActivationFailure / SSHForwardsActivationResult / ActivateSSHForwardsRequest / ExplicitSSHSessionRequest
// 重导出显式 CLI ssh 策略激活与会话执行的强类型规划、请求与结果快照。
type (
	SSHPolicyPlan               = sessapi.SSHPolicyPlan
	ForwardActivationFailure    = sessapi.ForwardActivationFailure
	SSHForwardsActivationResult = sessapi.SSHForwardsActivationResult
	ActivateSSHForwardsRequest  = sessapi.ActivateSSHForwardsRequest
	ExplicitSSHSessionRequest   = sessapi.ExplicitSSHSessionRequest
)

// PlanSSHPolicyActivation 将持久化 EffectivePolicy 投影为显式 CLI ssh 转发/TUN/会话与后台化激活规划；
// 投影 ForkAfterAuth 与仅限显式 CLI 的 AutoSpawnControlMaster（ADR-019 D1），仅对无效策略失败关闭。
func PlanSSHPolicyActivation(policy option.EffectivePolicy, hasExplicitCommand bool) (SSHPolicyPlan, error) {
	return sessapi.PlanSSHPolicyActivation(policy, hasExplicitCommand)
}

// ActivateSSHPolicyForwards 在显式 CLI ssh 边界激活持久化 local_forward/remote_forward（含 -R 反向动态）/dynamic_forward（含 -D Unix）/tunnel：
//   - 校验 ExplicitCLI==true，否则零拨号失败关闭；
//   - 从 Policy 构造含 AddressFamily 的 ForwardBindOptions 透传至每条 StartForward（强制经 gate.Authorized[security.CapTunnel] 审批防篡改）；
//   - 安全/门控/审计/取消硬错误或 ExitOnForwardFailure==true 下的任意失败，均立即 LIFO 回滚已启动句柄并返回错误；
//   - 仅当 ExitOnForwardFailure==false 且为运行期绑定/监听失败时记录至 Failed 并继续后续转发。
func (s *Service) ActivateSSHPolicyForwards(ctx context.Context, req ActivateSSHForwardsRequest) (SSHForwardsActivationResult, error) {
	zero := sessplan.ZeroVal[SSHForwardsActivationResult]()
	if err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); err != nil {
		return zero, err
	}
	if !req.ExplicitCLI {
		return zero, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "activate_policy_forwards"), domi18n.Str("state", "non_cli_path"))
	}
	sshPlan, err := PlanSSHPolicyActivation(req.Policy, false)
	if err != nil {
		return zero, err
	}
	bindOpts, err := sessplan.BuildPolicyForwardBindOptions(req.Policy)
	if err != nil {
		return zero, err
	}
	specs := sshPlan.Forwards()
	if len(specs) == 0 {
		return sessapi.NewSSHForwardsActivationResult(nil, nil), nil
	}
	return s.activateForwardsLoop(ctx, req, specs, bindOpts, sshPlan.ExitOnForwardFailure())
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
		info, enteredLease, fErr := s.startForwardTracked(ctx, StartForwardRequest{
			Plan: req.Plan, Spec: spec, BindOptions: algebraic.Some(bindOpts),
			NodeID: req.NodeID, Risk: req.Risk, Approval: req.Approval,
		})
		if fErr != nil {
			if exitOnFailure || ctx.Err() != nil || !enteredLease || sessplan.IsHardForwardActivationError(fErr) {
				s.rollbackStartedForwards(ctx, started)
				return sessplan.ZeroVal[SSHForwardsActivationResult](), fErr
			}
			failed = append(failed, sessapi.NewForwardActivationFailure(spec, fErr))
			continue
		}
		started = append(started, info)
	}
	return sessapi.NewSSHForwardsActivationResult(started, failed), nil
}

func (s *Service) rollbackStartedForwards(ctx context.Context, started []ForwardInfo) {
	cleanCtx := context.WithoutCancel(ctx)
	for i := len(started) - 1; i >= 0; i-- {
		_ = s.StopForward(cleanCtx, started[i].Handle())
		if done := started[i].Done(); done != nil {
			<-done
		}
	}
}

// RunExplicitSSHSession 在显式 CLI ssh 边界结合 EffectivePolicy 执行单命令、子系统（-s）、持久化 remote_command 或交互式 Shell：
//   - 强制校验 ExplicitCLI==true，并对 SessionType=none 失败关闭；
//   - 持久化 remote_command 仅在无显式 CLI 命令时激活，且强制经 6 级 execution 继承链、gate.Authorized[CapExecute] 与 CommandTexts 黑名单校验；
//   - 自动应用 Policy.RequestTTY、Policy.StdinNull、Policy.SetEnv、Policy.EscapeChar 与 Policy.ForwardAgentSpec。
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
	if err := sessplan.ValidateExplicitSessionType(data.SessionType); err != nil {
		return sessionRunSpec{}, err
	}
	ttyMode := req.RequestTTY
	if ttyMode.IsZero() {
		ttyMode = sessapi.RequestTTYModeFrom(data.RequestTTY)
	}
	var cmdOpt algebraic.Option[execution.CommandPlan]
	var subsystem, action, summary string
	if data.SessionType == option.SessionTypeSubsystem {
		subsystem, err = resolveExplicitSubsystemName(req, data.RemoteCommand)
		if err != nil {
			return sessionRunSpec{}, err
		}
		action, summary = "subsystem", "subsystem "+subsystem
	} else {
		cmdOpt, action, summary, err = sessplan.ResolveExplicitSSHCommand(req.ExplicitCommand, data.RemoteCommand, req.ExecutionOverride, req.NodeExecution, s.cfg.DefaultExecution, sessplan.TTYMode(ttyMode))
		if err != nil {
			return sessionRunSpec{}, err
		}
	}
	stdin := req.Stdin
	if data.StdinNull {
		stdin = nil
	}
	return sessionRunSpec{
		plan: req.Plan, command: cmdOpt, subsystem: subsystem, action: action, nodeID: req.NodeID, term: req.Term, summary: summary,
		extraEnv: data.SetEnv, stdin: stdin, stdout: req.Stdout, stderr: req.Stderr, requestTTY: ttyMode,
		escapeChar: algebraic.Some(data.EscapeChar), escapeHelpText: req.EscapeHelpText,
		forwardAgent: algebraic.Some(req.Policy.ForwardAgentSpec()), identityAgent: req.Policy.IdentityAgent(),
		explicitForwardAgent: req.ExplicitForwardAgent, explicitCLI: true,
		policy:                      req.Policy,
		executePostAuthLocalCommand: req.ExecutePostAuthLocalCommand,
		onStarted:                   req.OnStarted,
		risk:                        req.Risk, approval: req.Approval, operationStream: req.OperationStream,
	}, nil
}

func resolveExplicitSubsystemName(req ExplicitSSHSessionRequest, policyRC algebraic.Option[string]) (string, error) {
	name := strings.TrimSpace(req.Subsystem)
	if name == "" {
		if cmd, ok := req.ExplicitCommand.Get(); ok && cmd.Kind() == execution.PlanKindCommand {
			name = strings.TrimSpace(cmd.Command())
		}
	}
	if name == "" {
		if rc, ok := policyRC.Get(); ok {
			name = strings.TrimSpace(rc)
		}
	}
	if !sessplan.IsValidSubsystemName(name) {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessSubsystemInvalid, domi18n.BoundStr("subsystem", name))
	}
	return name, nil
}
