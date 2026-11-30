package session

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

// StdioForwardRequest 描述 OpenSSH `-W host:port` 标准输入输出隧道转发用例的强类型输入（ADR-019 A3）。
// TargetTemplate 在目标解析完成后按目标跳板展开 %h/%p 并经 netaddr.ParseHostPort 强校验。
type StdioForwardRequest struct {
	Plan            plan.SealedConnectionPlan
	TargetTemplate  string
	NodeID          string
	Stdin           io.Reader
	Stdout          io.Writer
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// RunStdioForward 执行 `-W host:port` 标准输入输出转发（ADR-019 A3）：
//   - 延迟展开 %h/%p 并经 netaddr.ParseHostPort 校验最终目标；
//   - 严格遵循 gate.WithAuthorized[security.CapTunnel] 包裹 pool.WithLease，经 lease.DialTCP 建链；
//   - 在 conc.RunScoped 监督下双向桥接 stdin/stdout 并正确传播单向半关闭 CloseWrite()，
//     正常完成返回退出码 0，前置拒绝或传输中止对应退出码 255（NotStarted/Unknown）。
func (s *Service) RunStdioForward(ctx context.Context, req StdioForwardRequest) (execution.ExecutionOutcome, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_request", err), err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err), err
	}
	target, err := sessplan.ExpandStdioForwardTarget(req.TargetTemplate, targetHop)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_stdio_target", err), err
	}
	gateReq, err := sessplan.BuildGateReq[security.CapTunnel](sessplan.GateReqInput{
		Plan: req.Plan, TargetHop: targetHop, NodeID: nodeID, Action: "stdio_forward",
		Summary:  "stdio forward " + target.String() + " on " + nodeID,
		Risk:     security.RiskModerate.Join(req.Risk.OrElse(security.RiskSafe)),
		Params:   map[string]string{"user": targetHop.Username().String(), "direction": "stdio", "target_addr": target.String()},
		Approval: req.Approval, Stream: req.OperationStream,
	})
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_binding", err), err
	}
	out, entered, gateErr := runAuthorized[security.CapTunnel](ctx, s, req.Plan.PlanDigest(), nodeID, "stdio_forward", gateReq, req.OperationStream, true,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return s.runLeasedStdioForward(authCtx, req.Plan, target, req.Stdin, req.Stdout)
		})
	if !entered {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "authorization_failed", gateErr), gateErr
	}
	return out, gateErr
}

func (s *Service) runLeasedStdioForward(ctx context.Context, connPlan plan.SealedConnectionPlan, target netaddr.HostPort, stdin io.Reader, stdout io.Writer) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	var enteredLease bool
	leaseErr := s.cfg.Pool.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		conn, err := lease.DialTCP(leaseCtx, target)
		if err != nil {
			outcome = sessplan.NotStartedOutcome(execution.StartPhaseDial, "stdio_dial_failed", err)
			return err
		}
		defer func() { _ = conn.Close() }()
		if err := sessrt.RunStdioForwardLoop(leaseCtx, conn, sessrt.AdoptStdioReader(stdin), stdout); err != nil {
			outcome = sessplan.OutcomeForAbortedRun(leaseCtx, err)
			return err
		}
		outcome, _ = execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		return nil
	})
	if !enteredLease {
		return sessplan.NotStartedOutcome(execution.StartPhaseDial, "lease_failed", leaseErr), leaseErr
	}
	return outcome, leaseErr
}

// SubsystemRequest 描述经 RFC 4254 subsystem 请求启动远端 SSH 子系统（-s / SessionType=subsystem）的强类型输入（ADR-019 C1）。
type SubsystemRequest struct {
	Plan                 plan.SealedConnectionPlan
	Subsystem            string
	NodeID, Term         string
	ExtraEnv             map[string]string
	Stdin                io.Reader
	Stdout, Stderr       io.Writer
	RequestTTY           RequestTTYMode
	EscapeChar           algebraic.Option[option.EscapeCharSpec]
	EscapeHelpText       string
	ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
	IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
	ExplicitForwardAgent bool
	Risk                 algebraic.Option[security.RiskLevel]
	Approval             algebraic.Option[gate.ApprovalSubmission]
	OperationStream      *events.OperationStream
}

// RunSubsystem 经 gate.WithAuthorized[security.CapExecute]（默认 RiskModerate）包裹 pool.WithLease
// 启动指定远端 SSH 子系统（通过具名可选接口 ports.SubsystemRemoteSession，不支持时失败关闭返回 ports.ErrUnsupported）。
func (s *Service) RunSubsystem(ctx context.Context, req SubsystemRequest) (execution.ExecutionOutcome, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_request", err), err
	}
	sub := strings.TrimSpace(req.Subsystem)
	if !sessplan.IsValidSubsystemName(sub) {
		err := domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessSubsystemInvalid, domi18n.BoundStr("subsystem", req.Subsystem))
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_subsystem", err), err
	}
	return s.executeSession(ctx, sessionRunSpec{
		plan: req.Plan, subsystem: sub, action: "subsystem", nodeID: req.NodeID, term: req.Term, summary: "subsystem " + sub,
		extraEnv: req.ExtraEnv, stdin: req.Stdin, stdout: req.Stdout, stderr: req.Stderr, requestTTY: req.RequestTTY,
		escapeChar: req.EscapeChar, escapeHelpText: req.EscapeHelpText,
		forwardAgent: req.ForwardAgent, identityAgent: req.IdentityAgent, explicitForwardAgent: req.ExplicitForwardAgent,
		risk: req.Risk, approval: req.Approval, operationStream: req.OperationStream,
	})
}

// LocalCommandRequest 描述显式 CLI ssh 路径下受控零 Shell 执行 LocalCommand 的强类型输入（ADR-019 C2）：
// 必须显式设置 ExplicitCLI=true（零值失败关闭），并满足 Policy.PermitLocalCommand()==true 且 Policy.LocalCommand().IsSome()。
type LocalCommandRequest struct {
	ExplicitCLI     bool
	Plan            plan.SealedConnectionPlan
	Policy          option.EffectivePolicy
	NodeID          string
	TunnelDevice    string                                        // 可选：已建立的本地 TUN 网卡名；无 TUN 时为空或 "NONE"
	OnAuthorized    func(authCtx context.Context) (string, error) // 可选：在 outer gate 获批后、阶段 2 展开前执行的连建/TUN 回调（如 pool.WithLease），返回实得 TUN 设备名
	ResolveExecPath func(name string) (string, error)             // 可选：当 argv[0] 非绝对路径时用于阶段 1 冻结绝对可执行路径（防 PATH TOCTOU）
	Timeout         algebraic.Option[algebraic.Duration]          // 可选：本机子进程超时
	MaxOutputBytes  algebraic.Option[uint64]                      // 可选：本机子进程输出截断上限（默认 1 MiB）
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// ExecuteLocalCommand 严格按 ADR-019 C2 两阶段受控执行本机 LocalCommand（零 Shell）：
//  1. 预授权阶段（Outer Gate）：校验 ExplicitCLI/PermitLocalCommand/LocalCommand，解析模板并拒绝 argv[0] 含 %T，
//     冻结绝对可执行路径（防 PATH TOCTOU），将绑定摘要与预检 CommandTexts 送入 gate.WithAuthorized[CapExecute]
//     （全 Profile 必过 blocked_patterns，strict_* 固定至少 RiskDangerous）；
//  2. 执行阶段：必要时运行 OnAuthorized（允许 gate 包裹 pool.WithLease/TUN 启动），校验有界 %T 网卡名并完成单遍展开，
//     固定 argv[0] 为冻结路径后再次复核最终展开命令是否命中 blocked_patterns，通过后经 ProcessPort.Run 同步执行。
func (s *Service) ExecuteLocalCommand(ctx context.Context, req LocalCommandRequest) (ports.ProcessResult, error) {
	defer sessplan.CloseStream(req.OperationStream)
	targetHop, nodeID, lcPlan, err := s.prepareLocalCommandCall(ctx, req)
	if err != nil {
		return sessplan.ZeroVal[ports.ProcessResult](), err
	}
	gateReq, err := sessplan.BuildGateReq[security.CapExecute](sessplan.GateReqInput{
		Plan: req.Plan, TargetHop: targetHop, NodeID: nodeID, Action: "local_command",
		Summary:      "local_command " + lcPlan.FrozenExecPath,
		Risk:         security.RiskDangerous.Join(req.Risk.OrElse(security.RiskSafe)),
		CmdDigest:    algebraic.Some(lcPlan.BindingDigest),
		CommandTexts: lcPlan.PreCheckTexts,
		Params:       map[string]string{"user": targetHop.Username().String(), "local_command_exec": lcPlan.FrozenExecPath},
		Approval:     req.Approval, Stream: req.OperationStream,
	})
	if err != nil {
		return sessplan.ZeroVal[ports.ProcessResult](), err
	}
	var res ports.ProcessResult
	_, _, gateErr := runAuthorized[security.CapExecute](ctx, s, req.Plan.PlanDigest(), nodeID, "local_command", gateReq, req.OperationStream, false,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			var rErr error
			res, rErr = s.runAuthorizedLocalCommand(authCtx, req, lcPlan)
			if rErr != nil {
				return nil, rErr
			}
			out, _ := execution.NewOutcomeCompleted(res.ExitStatus(), false)
			return out, nil
		})
	if gateErr != nil {
		return sessplan.ZeroVal[ports.ProcessResult](), gateErr
	}
	return res, nil
}

func (s *Service) prepareLocalCommandCall(ctx context.Context, req LocalCommandRequest) (plan.HopSpec, string, sessplan.LocalCommandPlan, error) {
	zh := sessplan.ZeroVal[plan.HopSpec]()
	if err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); err != nil {
		return zh, "", sessplan.LocalCommandPlan{}, err
	}
	if !req.ExplicitCLI {
		return zh, "", sessplan.LocalCommandPlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "execute_local_command"), domi18n.Str("state", "non_cli_path"))
	}
	if s.cfg.Process == nil {
		return zh, "", sessplan.LocalCommandPlan{}, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ProcessPort"))
	}
	if !req.Policy.IsValid() || !req.Policy.PermitLocalCommand() {
		return zh, "", sessplan.LocalCommandPlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "execute_local_command"), domi18n.Str("state", "permit_local_command_disabled"))
	}
	lcCmd, ok := req.Policy.LocalCommand().Get()
	if !ok || strings.TrimSpace(lcCmd.String()) == "" {
		return zh, "", sessplan.LocalCommandPlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "local_command"))
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return zh, "", sessplan.LocalCommandPlan{}, err
	}
	lcPlan, err := sessplan.PrepareLocalCommand(lcCmd, targetHop, s.cfg.Env, s.cfg.Process, req.ResolveExecPath)
	if err != nil {
		return zh, "", sessplan.LocalCommandPlan{}, err
	}
	return targetHop, nodeID, lcPlan, nil
}

func (s *Service) runAuthorizedLocalCommand(authCtx context.Context, req LocalCommandRequest, lcPlan sessplan.LocalCommandPlan) (ports.ProcessResult, error) {
	tunDev := req.TunnelDevice
	if req.OnAuthorized != nil {
		var err error
		tunDev, err = req.OnAuthorized(authCtx)
		if err != nil {
			return sessplan.ZeroVal[ports.ProcessResult](), err
		}
	}
	argv, finalCheckTexts, err := sessplan.ExpandFinalLocalCommand(lcPlan, tunDev, s.cfg.Env)
	if err != nil {
		return sessplan.ZeroVal[ports.ProcessResult](), err
	}
	if s.cfg.Gate.MatchesBlockedCommands(finalCheckTexts) {
		return sessplan.ZeroVal[ports.ProcessResult](), domi18n.WrapS(gate.ErrAuthorizationDenied, ErrInvalidRequest, domi18n.KeyUCSessLocalCmdBlocked)
	}
	maxOut := req.MaxOutputBytes
	if maxOut.IsNone() {
		maxOut = algebraic.Some(sessplan.DefaultLocalCommandMaxOutput)
	}
	// 与 ProxyCommand/RuleCommand 保持一致留空 Env，令 SystemProcess.Run 原生继承宿主环境，
	// 避免 LESS_TERMCAP_* / IFS 等合法交互壳变量触发 ProcessSpec 控制字符或数量上限拒收。
	procSpec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        lcPlan.FrozenExecPath,
		Args:           argv[1:],
		Timeout:        req.Timeout,
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		return sessplan.ZeroVal[ports.ProcessResult](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return s.cfg.Process.Run(authCtx, procSpec, nil)
}

type postAuthLocalCmd struct {
	nodeID  string
	plan    sessplan.LocalCommandPlan
	gateReq gate.GateRequest[security.CapExecute]
	active  bool
}

// preparePostAuthLocalCommand 在外层会话门控之前完成 LocalCommand 模板校验、可执行路径冻结与门控请求构造，
// 确保非法配置在 StartPhaseValidate 零审计/零审批快速失败，并隔离内层流与单次审批令牌避免冲突。
func (s *Service) preparePostAuthLocalCommand(ctx context.Context, spec sessionRunSpec) (postAuthLocalCmd, error) {
	if !spec.executePostAuthLocalCommand || !spec.policy.IsValid() || !spec.policy.PermitLocalCommand() || spec.policy.LocalCommand().IsNone() {
		return postAuthLocalCmd{}, nil
	}
	lcReq := LocalCommandRequest{
		Plan: spec.plan, Policy: spec.policy, NodeID: spec.nodeID, ExplicitCLI: true, Risk: spec.risk,
	}
	targetHopLC, nodeIDLC, lcPlan, err := s.prepareLocalCommandCall(ctx, lcReq)
	if err != nil {
		return postAuthLocalCmd{}, err
	}
	lcGateReq, err := sessplan.BuildGateReq[security.CapExecute](sessplan.GateReqInput{
		Plan: spec.plan, TargetHop: targetHopLC, NodeID: nodeIDLC, Action: "local_command",
		Summary:      "local_command " + lcPlan.FrozenExecPath,
		Risk:         security.RiskDangerous.Join(spec.risk.OrElse(security.RiskSafe)),
		CmdDigest:    algebraic.Some(lcPlan.BindingDigest),
		CommandTexts: lcPlan.PreCheckTexts,
		Params:       map[string]string{"user": targetHopLC.Username().String(), "local_command_exec": lcPlan.FrozenExecPath},
		Approval:     algebraic.None[gate.ApprovalSubmission](),
	})
	if err != nil {
		return postAuthLocalCmd{}, err
	}
	return postAuthLocalCmd{nodeID: nodeIDLC, plan: lcPlan, gateReq: lcGateReq, active: true}, nil
}

func (s *Service) runLeasedSessionWithPostAuthLocalCommand(
	ctx context.Context,
	spec sessionRunSpec,
	targetHop plan.HopSpec,
	nodeID string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	emitter *sessplan.OperationEmitter,
	lc postAuthLocalCmd,
) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	_, lcEntered, gateErr := runAuthorized[security.CapExecute](ctx, s, spec.plan.PlanDigest(), lc.nodeID, "local_command", lc.gateReq, nil, false,
		func(lcAuthCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			onConnected := func() error {
				_, rErr := s.runAuthorizedLocalCommand(lcAuthCtx, LocalCommandRequest{
					ExplicitCLI:  true,
					TunnelDevice: "NONE",
				}, lc.plan)
				return rErr
			}
			var runErr error
			outcome, runErr = s.runLeasedSession(ctx, spec, targetHop, nodeID, forwardAgent, emitter, onConnected)
			return outcome, runErr
		})
	if !lcEntered {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "local_command_authorization_failed", gateErr), gateErr
	}
	return outcome, gateErr
}
