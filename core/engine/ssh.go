package engine

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
)

// ResolveTargetRequest / ExecRequest / InteractiveSSHRequest / RunSSHRequest / ExplicitSSHSessionRequest 描述 SSH 目标解析、命令执行、交互会话与显式 CLI 策略会话请求。
// Target 与 TargetSpec 须二选一；ExecRequest 的 CommandPlan / Command / CommandArgs 须三选一互斥；RunSSHRequest 与 ExecRequest 同构零拷贝。
type (
	ResolveTargetRequest = ucinv.ResolveTargetRequest
	ExecRequest          struct {
		Target                    ResolvedTarget
		TargetSpec, Command, Term string
		CLIOptions                option.OptionLayer
		ExplicitOrigin            algebraic.Option[option.OriginKind]
		ExplicitAuth              inventory.AuthMethod
		CommandPlan               algebraic.Option[execution.CommandPlan]
		CommandArgs               []string
		CommandTimeout            algebraic.Option[algebraic.Duration]
		NodeExecution             algebraic.Option[execution.LaunchProfile]
		ExecutionOverride         algebraic.Option[execution.LaunchProfile]
		Stdin                     io.Reader
		Stdout, Stderr            io.Writer
		RequestTTY                RequestTTYMode
		Risk                      algebraic.Option[security.RiskLevel]
		Approval                  algebraic.Option[ApprovalSubmission]
		OperationStream           *events.OperationStream
	}
	InteractiveSSHRequest struct {
		Target           ResolvedTarget
		TargetSpec, Term string
		CLIOptions       option.OptionLayer
		ExplicitOrigin   algebraic.Option[option.OriginKind]
		ExplicitAuth     inventory.AuthMethod
		Stdin            io.Reader
		Stdout, Stderr   io.Writer
		RequestTTY       RequestTTYMode
		Risk             algebraic.Option[security.RiskLevel]
		Approval         algebraic.Option[ApprovalSubmission]
		OperationStream  *events.OperationStream
	}
	// ExplicitSSHSessionRequest 描述显式 CLI ssh 边界下结合 EffectivePolicy 执行命令、持久化 remote_command 或交互式 Shell 的请求。
	// 必须显式设置 ExplicitCLI=true（零值严格失败关闭），确保非 CLI 路径绝不隐式触发持久化 remote_command。
	ExplicitSSHSessionRequest struct {
		ExplicitCLI               bool
		Target                    ResolvedTarget
		TargetSpec, Command, Term string
		CLIOptions                option.OptionLayer
		ExplicitOrigin            algebraic.Option[option.OriginKind]
		ExplicitAuth              inventory.AuthMethod
		Policy                    algebraic.Option[option.EffectivePolicy]
		ExplicitCommand           algebraic.Option[execution.CommandPlan]
		CommandArgs               []string
		CommandTimeout            algebraic.Option[algebraic.Duration]
		NodeExecution             algebraic.Option[execution.LaunchProfile]
		ExecutionOverride         algebraic.Option[execution.LaunchProfile]
		Stdin                     io.Reader
		Stdout, Stderr            io.Writer
		RequestTTY                RequestTTYMode
		Risk                      algebraic.Option[security.RiskLevel]
		Approval                  algebraic.Option[ApprovalSubmission]
		OperationStream           *events.OperationStream
	}
	RunSSHRequest = ExecRequest
)

// PlanSSHPolicyActivation 将持久化 EffectivePolicy 投影为显式 CLI ssh 转发/TUN/会话激活规划；
// 对无效策略及 fork_after_authentication==true（Go 多协程运行时边界）严格失败关闭。
func PlanSSHPolicyActivation(policy option.EffectivePolicy, hasExplicitCommand bool) (SSHPolicyPlan, error) {
	p, err := ucsess.PlanSSHPolicyActivation(policy, hasExplicitCommand)
	if err != nil {
		return SSHPolicyPlan{}, mapEngineError(err)
	}
	return sshPolicyPlanFromSession(p), nil
}

// PlanSSHPolicyActivation 在确认 Engine 已初始化且未关闭后，将持久化 EffectivePolicy 投影为显式 CLI ssh 激活规划。
func (e *Engine) PlanSSHPolicyActivation(policy option.EffectivePolicy, hasExplicitCommand bool) (SSHPolicyPlan, error) {
	if err := e.checkReadyForChild(); err != nil {
		return SSHPolicyPlan{}, err
	}
	return PlanSSHPolicyActivation(policy, hasExplicitCommand)
}

// ResolveTarget 解析托管节点、AdHoc 或 OpenSSH 虚拟目标，递归展开 ProxyJump 并编译不可变 Merkle 连接计划。
func (e *Engine) ResolveTarget(ctx context.Context, req ResolveTargetRequest) (ResolvedTarget, error) {
	return callInv(e, ctx, nil, (*ucinv.Service).ResolveTarget, req)
}

// Exec 执行单条远端 SSH 命令（严格经 gate.WithAuthorized 包裹 pool.WithLease），
// 接入 6 级 execution 启动配置继承链与 CommandTexts 黑名单校验，全路径确保 OperationStream 确定性 EOF。
func (e *Engine) Exec(ctx context.Context, req ExecRequest) (execution.ExecutionOutcome, error) {
	defer closeStreamIfNonNil(req.OperationStream)
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx, req.RequestTTY, req.Target, req.TargetSpec, req.CLIOptions, req.ExplicitOrigin, req.ExplicitAuth)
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
		nodeExec = resolved.DefaultProfile()
	}
	return mapRes(e.session.Exec(runCtx, ucsess.ExecRequest{
		Plan: resolved.Plan(), Command: cmdPlan, NodeExecution: nodeExec, ExecutionOverride: req.ExecutionOverride,
		NodeID: resolved.NodeID(), Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr,
		RequestTTY: ttyMode, Term: req.Term, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	}))
}

// RunExplicitSSHSession 在显式 CLI ssh 边界结合 EffectivePolicy 执行单命令、持久化 remote_command 或交互式 Shell：
// 强制校验 ExplicitCLI==true，拒绝 fork_after_authentication==true 与非默认 SessionType，并经 CapExecute 与 CommandTexts 黑名单门控。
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
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx, req.RequestTTY, req.Target, req.TargetSpec, req.CLIOptions, req.ExplicitOrigin, req.ExplicitAuth)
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
		nodeExec = resolved.DefaultProfile()
	}
	pol := req.Policy.OrElse(resolved.Policy())
	return mapRes(e.session.RunExplicitSSHSession(runCtx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: req.ExplicitCLI, Plan: resolved.Plan(), Policy: pol, ExplicitCommand: explicitCmd,
		NodeExecution: nodeExec, ExecutionOverride: req.ExecutionOverride, NodeID: resolved.NodeID(), Term: req.Term,
		Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr, RequestTTY: ttyMode,
		Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	}))
}

// InteractiveSSH 启动交互式远端 SSH Shell 会话（严格经 gate.WithAuthorized 包裹 pool.WithLease），全路径确保 OperationStream 确定性 EOF。
func (e *Engine) InteractiveSSH(ctx context.Context, req InteractiveSSHRequest) (execution.ExecutionOutcome, error) {
	defer closeStreamIfNonNil(req.OperationStream)
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx, req.RequestTTY, req.Target, req.TargetSpec, req.CLIOptions, req.ExplicitOrigin, req.ExplicitAuth)
	if err != nil {
		return out, err
	}
	defer cleanup()
	return mapRes(e.session.Interactive(runCtx, ucsess.InteractiveRequest{
		Plan: resolved.Plan(), NodeID: resolved.NodeID(), Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr,
		RequestTTY: ttyMode, Term: req.Term, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	}))
}
func (e *Engine) prepareSSHSession(ctx context.Context, reqTTY RequestTTYMode, pre ResolvedTarget, spec string, cliOpts option.OptionLayer, origin algebraic.Option[option.OriginKind], auth inventory.AuthMethod) (context.Context, func(), ucsess.RequestTTYMode, ResolvedTarget, execution.ExecutionOutcome, error) {
	zr := zeroVal[ResolvedTarget]()
	runCtx, cleanup, err := e.beginOp(ctx)
	if err != nil {
		return nil, nil, ucsess.RequestTTYUnset, zr, notStartedOutcome(execution.StartPhaseValidate, "engine_unavailable", err), err
	}
	ttyMode, err := reqTTY.toSessionTTYMode()
	if err != nil {
		cleanup()
		return nil, nil, ucsess.RequestTTYUnset, zr, notStartedOutcome(execution.StartPhaseValidate, "invalid_request_tty", err), err
	}
	resolved, err := e.resolveTargetForSession(runCtx, pre, spec, cliOpts, origin, auth)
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
		Target: req.Target, TargetSpec: req.TargetSpec, CLIOptions: req.CLIOptions, ExplicitOrigin: req.ExplicitOrigin, ExplicitAuth: req.ExplicitAuth,
		Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr, RequestTTY: req.RequestTTY, Term: req.Term,
		Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	})
}
func (e *Engine) resolveTargetForSession(ctx context.Context, preResolved ResolvedTarget, targetSpec string, cliOpts option.OptionLayer, explicitOrigin algebraic.Option[option.OriginKind], explicitAuth inventory.AuthMethod) (ResolvedTarget, error) {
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
	return e.inventory.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: targetSpec, CLIOptions: cliOpts, ExplicitOrigin: explicitOrigin, ExplicitAuth: explicitAuth})
}
func notStartedOutcome(phase execution.StartPhase, code string, err error) execution.ExecutionOutcome {
	return engineutil.NotStartedOutcome(phase, code, err)
}
