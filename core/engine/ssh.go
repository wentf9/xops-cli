package engine

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

// ResolveTargetRequest / ExecRequest / InteractiveSSHRequest / RunSSHRequest / ExplicitSSHSessionRequest 描述 SSH 目标解析、命令执行、交互会话与显式 CLI 策略会话请求。
// Target 与 TargetSpec 须二选一；ExecRequest 的 CommandPlan / Command / CommandArgs 须三选一互斥；RunSSHRequest 与 ExecRequest 同构零拷贝。
// 会话请求 DTO 定义下沉至 internal/engineutil，此处类型别名零拷贝重导出。
type (
	ResolveTargetRequest  = ucinv.ResolveTargetRequest
	ExecRequest           = engineutil.ExecRequest
	InteractiveSSHRequest = engineutil.InteractiveSSHRequest
	// ExplicitSSHSessionRequest 描述显式 CLI ssh 边界下结合 EffectivePolicy 执行命令、子系统（-s）、持久化 remote_command 或交互式 Shell 的请求。
	// 必须显式设置 ExplicitCLI=true（零值严格失败关闭），确保非 CLI 路径绝不隐式触发持久化 remote_command。
	ExplicitSSHSessionRequest = engineutil.ExplicitSSHSessionRequest
	RunSSHRequest             = ExecRequest
)

// PlanSSHPolicyActivation 将持久化 EffectivePolicy 投影为显式 CLI ssh 转发/TUN/会话与后台化激活规划（ADR-019 D1）；
// 仅对无效策略失败关闭。
func PlanSSHPolicyActivation(policy option.EffectivePolicy, hasExplicitCommand bool) (SSHPolicyPlan, error) {
	p, err := ucsess.PlanSSHPolicyActivation(policy, hasExplicitCommand)
	if err != nil {
		return zeroVal[SSHPolicyPlan](), mapEngineError(err)
	}
	return assembly.SSHPolicyPlanFromSession(p), nil
}

// PlanSSHPolicyActivation 在确认 Engine 已初始化且未关闭后，将持久化 EffectivePolicy 投影为显式 CLI ssh 激活规划。
func (e *Engine) PlanSSHPolicyActivation(policy option.EffectivePolicy, hasExplicitCommand bool) (SSHPolicyPlan, error) {
	if err := e.checkReadyForChild(); err != nil {
		return zeroVal[SSHPolicyPlan](), err
	}
	return PlanSSHPolicyActivation(policy, hasExplicitCommand)
}

// ResolveTarget 解析托管节点或 AdHoc 目标（含 CLI 末跳 AdHocRules -> Profile），递归展开 ProxyJump 并编译不可变 Merkle 连接计划。
func (e *Engine) ResolveTarget(ctx context.Context, req ResolveTargetRequest) (ResolvedTarget, error) {
	return callInv(e, ctx, nil, (*ucinv.Service).ResolveTarget, req)
}

// SynthesizeTargetNodeID 为批量任务与流分配构造确定性合法的 inventory.NodeID（持久化资产恒保留真实 NodeID）。
func SynthesizeTargetNodeID(rawID string, kind option.OriginKind, connPlan plan.SealedConnectionPlan) (inventory.NodeID, error) {
	return mapRes(resolver.SynthesizeTargetNodeID(rawID, kind, connPlan))
}

// Exec 执行单条远端 SSH 命令（严格经 gate.WithAuthorized 包裹 pool.WithLease），
// 接入 7 级 execution 启动配置继承链与 CommandTexts 黑名单校验，全路径确保 OperationStream 确定性 EOF。
func (e *Engine) Exec(ctx context.Context, req ExecRequest) (execution.ExecutionOutcome, error) {
	defer closeStreamIfNonNil(req.OperationStream)
	cliOpts := engineutil.MirrorForwardAgentIntoCLI(!req.Target.IsZero(), req.CLIOptions, req.ForwardAgent)
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx, req.RequestTTY, req.Target, req.TargetSpec, cliOpts, req.ExplicitOrigin, req.ExplicitAuth, req.AllowDNSResolve, req.AllowAdHocRules)
	if err != nil {
		return out, err
	}
	defer cleanup()
	cmdPlan, err := engineutil.CompileExecCommandPlan(req.CommandPlan, req.Command, req.CommandArgs, req.CommandTimeout)
	if err != nil {
		return notStartedOutcome(execution.StartPhaseValidate, "invalid_command", err), err
	}
	nodeExec := req.NodeExecution
	if nodeExec.IsNone() {
		nodeExec = resolved.NodeExecution()
	}
	faOpt, iaOpt := engineutil.ResolveSessionAgentOverrides(resolved.Policy(), req.ForwardAgent, req.IdentityAgent)
	return mapRes(e.session.Exec(runCtx, ucsess.ExecRequest{
		Plan: resolved.Plan(), Command: cmdPlan, NodeExecution: nodeExec, ExecutionOverride: req.ExecutionOverride,
		NodeID: resolved.NodeID(), Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr, RequestTTY: ttyMode, Term: req.Term,
		ForwardAgent: faOpt, IdentityAgent: iaOpt, ExplicitForwardAgent: req.ExplicitForwardAgent,
		Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	}))
}

// ExecWithSpill 执行单条远端 SSH 命令并在同一 gate.WithAuthorized[CapExecute] -> pool.WithLease 作用域内
// 支持可选 RemoteSpillSpec 同租约远端原子落盘（ADR-020 v1.2）。
func (e *Engine) ExecWithSpill(ctx context.Context, req ExecRequest, spill RemoteSpillSpec) (ExecSpillResult, error) {
	defer closeStreamIfNonNil(req.OperationStream)
	cliOpts := engineutil.MirrorForwardAgentIntoCLI(!req.Target.IsZero(), req.CLIOptions, req.ForwardAgent)
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx, req.RequestTTY, req.Target, req.TargetSpec, cliOpts, req.ExplicitOrigin, req.ExplicitAuth, req.AllowDNSResolve, req.AllowAdHocRules)
	if err != nil {
		return ExecSpillResult{Outcome: out}, err
	}
	defer cleanup()
	cmdPlan, err := engineutil.CompileExecCommandPlan(req.CommandPlan, req.Command, req.CommandArgs, req.CommandTimeout)
	if err != nil {
		return ExecSpillResult{Outcome: notStartedOutcome(execution.StartPhaseValidate, "invalid_command", err)}, err
	}
	nodeExec := req.NodeExecution
	if nodeExec.IsNone() {
		nodeExec = resolved.NodeExecution()
	}
	faOpt, iaOpt := engineutil.ResolveSessionAgentOverrides(resolved.Policy(), req.ForwardAgent, req.IdentityAgent)
	return mapRes(e.session.ExecWithSpill(runCtx, ucsess.ExecRequest{
		Plan: resolved.Plan(), Command: cmdPlan, NodeExecution: nodeExec, ExecutionOverride: req.ExecutionOverride,
		NodeID: resolved.NodeID(), Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr, RequestTTY: ttyMode, Term: req.Term,
		ForwardAgent: faOpt, IdentityAgent: iaOpt, ExplicitForwardAgent: req.ExplicitForwardAgent,
		Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	}, spill))
}

// RunExplicitSSHSession 在显式 CLI ssh 边界结合 EffectivePolicy 执行单命令、子系统（-s）、持久化 remote_command 或交互式 Shell：
// 强制校验 ExplicitCLI==true，拒绝 SessionType=none，并经 CapExecute 与 CommandTexts 黑名单门控。
func (e *Engine) RunExplicitSSHSession(ctx context.Context, req ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error) {
	defer closeStreamIfNonNil(req.OperationStream)
	if !req.ExplicitCLI {
		runCtx, cleanup, err := e.beginOp(ctx)
		if err != nil {
			return notStartedOutcome(execution.StartPhaseValidate, "engine_unavailable", err), err
		}
		_ = runCtx
		cleanup()
		fErr := domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "run_explicit_ssh_session"), domi18n.Str("state", "non_cli_path"))
		return notStartedOutcome(execution.StartPhaseValidate, "non_cli_path", fErr), fErr
	}
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx, req.RequestTTY, req.Target, req.TargetSpec, req.CLIOptions, req.ExplicitOrigin, req.ExplicitAuth, req.AllowDNSResolve, req.AllowAdHocRules)
	if err != nil {
		return out, err
	}
	defer cleanup()
	explicitCmd, err := engineutil.CompileOptionalExecCommandPlan(req.ExplicitCommand, req.Command, req.CommandArgs, req.CommandTimeout)
	if err != nil {
		return notStartedOutcome(execution.StartPhaseValidate, "invalid_command", err), err
	}
	nodeExec := req.NodeExecution
	if nodeExec.IsNone() {
		nodeExec = resolved.NodeExecution()
	}
	pol := req.Policy.OrElse(resolved.Policy())
	passRef := req.PasswordRef
	if isActivePrivilegePolicy(req.PrivilegePolicy) {
		passRef = ports.ResolveEffectivePrivilegePasswordRef(req.PasswordRef, req.PromptMode, resolved.PrivilegePasswordRef())
	}
	return mapRes(e.session.RunExplicitSSHSession(runCtx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: req.ExplicitCLI, Plan: resolved.Plan(), Policy: pol, ExplicitCommand: explicitCmd, Subsystem: req.Subsystem,
		NodeExecution: nodeExec, ExecutionOverride: req.ExecutionOverride, NodeID: resolved.NodeID(), Term: req.Term,
		Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr, RequestTTY: ttyMode,
		EscapeHelpText: req.EscapeHelpText, ExplicitForwardAgent: req.ExplicitForwardAgent,
		ExecutePostAuthLocalCommand: req.ExecutePostAuthLocalCommand,
		OnStarted:                   req.OnStarted,
		PrivilegePolicy:             req.PrivilegePolicy, PrivilegeTargetUser: req.PrivilegeTargetUser,
		PasswordRef: passRef, PromptMode: req.PromptMode, PrivilegeTimeout: req.PrivilegeTimeout,
		Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	}))
}

// InteractiveSSH 启动交互式远端 SSH Shell 会话（严格经 gate.WithAuthorized 包裹 pool.WithLease），全路径确保 OperationStream 确定性 EOF。
func (e *Engine) InteractiveSSH(ctx context.Context, req InteractiveSSHRequest) (execution.ExecutionOutcome, error) {
	defer closeStreamIfNonNil(req.OperationStream)
	cliOpts := engineutil.MirrorForwardAgentIntoCLI(!req.Target.IsZero(), req.CLIOptions, req.ForwardAgent)
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx, req.RequestTTY, req.Target, req.TargetSpec, cliOpts, req.ExplicitOrigin, req.ExplicitAuth, req.AllowDNSResolve, req.AllowAdHocRules)
	if err != nil {
		return out, err
	}
	defer cleanup()
	faOpt, iaOpt := engineutil.ResolveSessionAgentOverrides(resolved.Policy(), req.ForwardAgent, req.IdentityAgent)
	passRef := req.PasswordRef
	if isActivePrivilegePolicy(req.PrivilegePolicy) {
		passRef = ports.ResolveEffectivePrivilegePasswordRef(req.PasswordRef, req.PromptMode, resolved.PrivilegePasswordRef())
	}
	escOpt, escHelp := resolveSessionEscapeChar(resolved, req.EscapeChar, req.EscapeHelpText)
	return mapRes(e.session.Interactive(runCtx, ucsess.InteractiveRequest{
		Plan: resolved.Plan(), NodeID: resolved.NodeID(), Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr,
		RequestTTY: ttyMode, Term: req.Term, EscapeChar: escOpt, EscapeHelpText: escHelp,
		ForwardAgent: faOpt, IdentityAgent: iaOpt, ExplicitForwardAgent: req.ExplicitForwardAgent,
		PrivilegePolicy: req.PrivilegePolicy, PrivilegeTargetUser: req.PrivilegeTargetUser,
		PasswordRef: passRef, PromptMode: req.PromptMode, PrivilegeTimeout: req.PrivilegeTimeout,
		Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	}))
}

// RunStdioForward 执行 `-W host:port` 标准输入输出转发（ADR-019 A3），经 CapTunnel 包裹 pool.WithLease 并正确传播半关闭。
func (e *Engine) RunStdioForward(ctx context.Context, req StdioForwardRequest) (execution.ExecutionOutcome, error) {
	defer closeStreamIfNonNil(req.OperationStream)
	runCtx, cleanup, _, resolved, out, err := e.prepareSSHSession(ctx, RequestTTYUnset, req.Target, req.TargetSpec, req.CLIOptions, algebraic.None[option.OriginKind](), nil, req.AllowDNSResolve, req.AllowAdHocRules)
	if err != nil {
		return out, err
	}
	defer cleanup()
	return mapRes(e.session.RunStdioForward(runCtx, ucsess.StdioForwardRequest{
		Plan: resolved.Plan(), TargetTemplate: req.TargetTemplate, NodeID: resolved.NodeID(),
		Stdin: req.Stdin, Stdout: req.Stdout, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	}))
}

// RunSubsystem 启动远端 SSH 子系统（-s，ADR-019 C1），经 CapExecute 包裹 pool.WithLease。
func (e *Engine) RunSubsystem(ctx context.Context, req SubsystemRequest) (execution.ExecutionOutcome, error) {
	defer closeStreamIfNonNil(req.OperationStream)
	cliOpts := engineutil.MirrorForwardAgentIntoCLI(!req.Target.IsZero(), req.CLIOptions, req.ForwardAgent)
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx, req.RequestTTY, req.Target, req.TargetSpec, cliOpts, algebraic.None[option.OriginKind](), nil, req.AllowDNSResolve, req.AllowAdHocRules)
	if err != nil {
		return out, err
	}
	defer cleanup()
	faOpt, iaOpt := engineutil.ResolveSessionAgentOverrides(resolved.Policy(), req.ForwardAgent, req.IdentityAgent)
	escOpt, escHelp := resolveSessionEscapeChar(resolved, req.EscapeChar, req.EscapeHelpText)
	return mapRes(e.session.RunSubsystem(runCtx, ucsess.SubsystemRequest{
		Plan: resolved.Plan(), Subsystem: req.Subsystem, NodeID: resolved.NodeID(), Term: req.Term, ExtraEnv: req.ExtraEnv,
		Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr, RequestTTY: ttyMode,
		EscapeChar: escOpt, EscapeHelpText: escHelp,
		ForwardAgent: faOpt, IdentityAgent: iaOpt, ExplicitForwardAgent: req.ExplicitForwardAgent,
		Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	}))
}

// ExecuteLocalCommand 在显式 CLI ssh 路径下按两阶段受控零 Shell 方式执行 LocalCommand（ADR-019 C2）。
func (e *Engine) ExecuteLocalCommand(ctx context.Context, req LocalCommandRequest) (ProcessResult, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (ProcessResult, error) {
		if !req.ExplicitCLI {
			return zeroVal[ProcessResult](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "execute_local_command"), domi18n.Str("state", "non_cli_path"))
		}
		resolved, err := e.resolveTargetInput(c, req.TargetInput)
		if err != nil {
			return zeroVal[ProcessResult](), err
		}
		return e.session.ExecuteLocalCommand(c, ucsess.LocalCommandRequest{
			ExplicitCLI: req.ExplicitCLI, Plan: resolved.Plan(), Policy: req.Policy.OrElse(resolved.Policy()),
			NodeID: resolved.NodeID(), TunnelDevice: req.TunnelDevice, OnAuthorized: req.OnAuthorized,
			ResolveExecPath: req.ResolveExecPath, Timeout: req.Timeout, MaxOutputBytes: req.MaxOutputBytes,
			Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
		})
	})
}

// ExecLocalCommandInShell 在显式 CLI/sftpshell 边界下受门控执行本机零 Shell 命令（!/lexec，ADR-020）；
// 仅面向显式 CLI 入口，MCP 路径物理不挂载且底层 MCPSession 强制 Process==nil。
func (e *Engine) ExecLocalCommandInShell(ctx context.Context, req LocalShellCommandRequest) (ProcessResult, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (ProcessResult, error) {
		return e.session.ExecLocalCommandInShell(c, req)
	})
}
func (e *Engine) prepareSSHSession(ctx context.Context, reqTTY RequestTTYMode, pre ResolvedTarget, spec string, cliOpts option.OptionLayer, origin algebraic.Option[option.OriginKind], auth inventory.AuthMethod, allowDNS, allowAdHocRules bool) (context.Context, func(), ucsess.RequestTTYMode, ResolvedTarget, execution.ExecutionOutcome, error) {
	zr := zeroVal[ResolvedTarget]()
	runCtx, cleanup, err := e.beginOp(ctx)
	if err != nil {
		return nil, nil, ucsess.RequestTTYUnset, zr, notStartedOutcome(execution.StartPhaseValidate, "engine_unavailable", err), err
	}
	ttyMode, err := engineutil.RequestTTYToSession(reqTTY)
	if err != nil {
		cleanup()
		return nil, nil, ucsess.RequestTTYUnset, zr, notStartedOutcome(execution.StartPhaseValidate, "invalid_request_tty", err), err
	}
	resolved, err := e.resolveTargetForSession(runCtx, pre, spec, cliOpts, origin, auth, allowDNS, allowAdHocRules)
	if err != nil {
		cleanup()
		err = mapEngineError(err)
		return nil, nil, ucsess.RequestTTYUnset, zr, notStartedOutcome(execution.StartPhaseValidate, "resolve_target_failed", err), err
	}
	return runCtx, cleanup, ttyMode, resolved, nil, nil
}

// RunSSH 作为统一 SSH 门面入口，依据是否携带命令载荷自动路由至 Exec 或 InteractiveSSH。
func (e *Engine) RunSSH(ctx context.Context, req RunSSHRequest) (execution.ExecutionOutcome, error) {
	if req.CommandPlan.IsSome() || req.Command != "" || len(req.CommandArgs) > 0 {
		return e.Exec(ctx, req)
	}
	return e.InteractiveSSH(ctx, InteractiveSSHRequest{
		Target: req.Target, TargetSpec: req.TargetSpec, CLIOptions: req.CLIOptions,
		AllowDNSResolve: req.AllowDNSResolve, AllowAdHocRules: req.AllowAdHocRules,
		ExplicitOrigin: req.ExplicitOrigin, ExplicitAuth: req.ExplicitAuth,
		Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr, RequestTTY: req.RequestTTY, Term: req.Term,
		ForwardAgent: req.ForwardAgent, IdentityAgent: req.IdentityAgent, ExplicitForwardAgent: req.ExplicitForwardAgent,
		Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	})
}
func (e *Engine) resolveTargetForSession(ctx context.Context, preResolved ResolvedTarget, targetSpec string, cliOpts option.OptionLayer, explicitOrigin algebraic.Option[option.OriginKind], explicitAuth inventory.AuthMethod, allowDNS, allowAdHocRules bool) (ResolvedTarget, error) {
	hasPre, hasSpec := !preResolved.IsZero(), strings.TrimSpace(targetSpec) != ""
	if hasPre == hasSpec {
		return zeroVal[ResolvedTarget](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "Target, TargetSpec"))
	}
	if hasPre {
		if !preResolved.IsValid() || !cliOpts.IsUnset() || explicitOrigin.IsSome() || explicitAuth != nil {
			return zeroVal[ResolvedTarget](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Target"))
		}
		return preResolved, nil
	}
	return e.inventory.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: targetSpec, CLIOptions: cliOpts, ExplicitOrigin: explicitOrigin, ExplicitAuth: explicitAuth,
		AllowDNSResolve: allowDNS, AllowAdHocRules: allowAdHocRules,
	})
}

// resolveSessionEscapeChar 在请求未显式覆盖 EscapeChar 时继承目标生效策略的 EscapeChar；
// 若策略继承了非默认转义字符（如 `^` 或 `none`），同时清空面向默认 `~` 预渲染的 EscapeHelpText，
// 避免交互会话帮助文本与实际生效转义符失配。
func resolveSessionEscapeChar(
	resolved ResolvedTarget,
	reqEsc algebraic.Option[option.EscapeCharSpec],
	reqHelp string,
) (algebraic.Option[option.EscapeCharSpec], string) {
	if reqEsc.IsSome() || !resolved.Policy().IsValid() {
		return reqEsc, reqHelp
	}
	polEsc := resolved.Policy().EscapeChar()
	if !polEsc.IsValid() {
		return reqEsc, reqHelp
	}
	if !polEsc.Equal(option.DefaultEscapeCharSpec()) {
		return algebraic.Some(polEsc), ""
	}
	return algebraic.Some(polEsc), reqHelp
}

func isActivePrivilegePolicy(polOpt algebraic.Option[inventory.PrivilegePolicy]) bool {
	pol, ok := polOpt.Get()
	return ok && pol.IsValid() && pol.Method() != inventory.PrivilegePolicyNone
}

func notStartedOutcome(phase execution.StartPhase, code string, err error) execution.ExecutionOutcome {
	return engineutil.NotStartedOutcome(phase, code, err)
}
