package session

import (
	"context"
	"io"
	"maps"
	"slices"
	"strings"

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

// PlanSSHPolicyActivation 将持久化 EffectivePolicy 投影为显式 CLI ssh 转发/TUN/会话与后台化激活规划；
// 投影 ForkAfterAuth 与仅限显式 CLI 的 AutoSpawnControlMaster（ADR-019 D1），仅对无效策略失败关闭。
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

// EscapeChar 返回经四层策略折叠后投影的会话转义字符策略；零值无效规划安全返回零值 EscapeCharSpec。
// 交互 PTY 会话在直连与 muxstream 模式下经 sessplan.EscapeFilter 解释 5 组序列，在原生 OpenSSH Master 下透传至协议层（ADR-019 C1）。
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

// ForkAfterAuth 报告生效策略是否启用认证后后台脱离（-f / ForkAfterAuthentication=yes，仅限显式 CLI 路径交由后台守护处理）。
func (p SSHPolicyPlan) ForkAfterAuth() bool { return p.valid && p.data.ForkAfterAuth }

// AutoSpawnControlMaster 报告显式 CLI ssh 路径在无存活主进程时是否应自动拉起持久化后台 ControlMaster
// （ControlPath 启用、ControlMaster ∈ {auto, autoask, yes, ask} 且 ControlPersist 启用）。
func (p SSHPolicyPlan) AutoSpawnControlMaster() bool {
	return p.valid && p.data.AutoSpawnControlMaster
}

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

// ActivateSSHPolicyForwards 在显式 CLI ssh 边界激活持久化 local_forward/remote_forward（含 -R 反向动态）/dynamic_forward（含 -D Unix）/tunnel：
//   - 校验 ExplicitCLI==true，否则零拨号失败关闭；
//   - 从 Policy 构造含 AddressFamily 的 ForwardBindOptions 透传至每条 StartForward（强制经 gate.Authorized[security.CapTunnel] 审批防篡改）；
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
	bindOpts, err := sessplan.BuildPolicyForwardBindOptions(req.Policy)
	if err != nil {
		return SSHForwardsActivationResult{}, err
	}
	specs := sshPlan.Forwards()
	if len(specs) == 0 {
		return SSHForwardsActivationResult{valid: true}, nil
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
				return SSHForwardsActivationResult{}, fErr
			}
			failed = append(failed, ForwardActivationFailure{spec: spec, err: fErr, valid: true})
			continue
		}
		started = append(started, info)
	}
	return SSHForwardsActivationResult{started: started, failed: failed, valid: true}, nil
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

// ExplicitSSHSessionRequest 描述显式 CLI ssh 路径下结合 EffectivePolicy 执行远端会话、子系统（-s）或持久化 remote_command 的输入。
// 必须显式设置 ExplicitCLI=true（零值严格失败关闭），确保 ProbeShell/MCP/SFTP 等非 CLI 路径绝不隐式触发 remote_command。
type ExplicitSSHSessionRequest struct {
	ExplicitCLI                 bool
	Plan                        plan.SealedConnectionPlan
	Policy                      option.EffectivePolicy
	ExplicitCommand             algebraic.Option[execution.CommandPlan]
	Subsystem                   string // 可选：SessionType=subsystem 时的显式子系统名称（为空时回退提取命令参数或 RemoteCommand）
	NodeExecution               algebraic.Option[execution.LaunchProfile]
	ExecutionOverride           algebraic.Option[execution.LaunchProfile]
	NodeID, Term                string
	Stdin                       io.Reader
	Stdout, Stderr              io.Writer
	RequestTTY                  RequestTTYMode
	EscapeHelpText              string       // 可选：CLI 边界经 internal/i18n 预渲染的本地化 ~? 帮助文本
	ExplicitForwardAgent        bool         // 可选：调用方是否在 CLI 显式请求开启 ForwardAgent（区分配置继承与显式请求）
	ExecutePostAuthLocalCommand bool         // 可选：在 SSH 认证与建连成功后、打开会话通道/OnStarted 前受控执行 LocalCommand
	OnStarted                   func() error // 可选：远端通道与命令启动成功后、阻塞等待退出前回调（用于脱离时序编排）
	Risk                        algebraic.Option[security.RiskLevel]
	Approval                    algebraic.Option[gate.ApprovalSubmission]
	OperationStream             *events.OperationStream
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
		ttyMode = RequestTTYMode(data.RequestTTY)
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
