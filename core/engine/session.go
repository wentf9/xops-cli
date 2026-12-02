package engine

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
)

func callSess[A, R any](e *Engine, ctx context.Context, fn func(*ucsess.Service, context.Context, A) (R, error), arg A) (R, error) {
	return runOp(e, ctx, func(c context.Context) (R, error) { return fn(e.session, c, arg) })
}
func callSessErr[A any](e *Engine, ctx context.Context, fn func(*ucsess.Service, context.Context, A) error, arg A) error {
	return runOpErr(e, ctx, func(c context.Context) error { return fn(e.session, c, arg) })
}

// CanSuspendProcessGroup 暴露本机 POSIX 孤儿进程组安全挂起判定（INV-E1，供 Phase 5 entry/cli 实现 ~^Z）；未初始化或已关闭恒失败关闭。
func (e *Engine) CanSuspendProcessGroup() (security.Verdict, error) {
	if e == nil || !e.initialized {
		return security.VerdictDeny, ErrEngineNotInitialized
	}
	if e.IsClosed() {
		return security.VerdictDeny, ErrEngineClosed
	}
	return mapRes(e.session.CanSuspendProcessGroup())
}

// ResolveExecutionProfile 按 7 级继承链（CLI > PlaybookStep > PlaybookSettings > Node > Profiles > Global > server）
// 求解最终 execution.LaunchProfile（未显式传入 Global 层时自动注入 Config.DefaultExecution）。
func (e *Engine) ResolveExecutionProfile(spec ExecutionInheritanceSpec) (execution.LaunchProfile, error) {
	if err := e.checkReadyForChild(); err != nil {
		return zeroVal[execution.LaunchProfile](), err
	}
	return mapRes(e.session.ResolveExecutionProfile(spec))
}

// ExecPrivileged 执行远端提权命令（支持具体 sudo/su/doas 与节点 PrivilegePolicy 含 method=auto 求解），
// 自动按需继承目标节点提权策略、提权口令引用与默认执行配置，全路径确保 OperationStream 确定性 EOF。
func (e *Engine) ExecPrivileged(ctx context.Context, req PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (execution.ExecutionOutcome, error) {
		ttyMode, err := engineutil.RequestTTYToSession(req.RequestTTY)
		if err != nil {
			return notStartedOutcome(execution.StartPhaseValidate, "invalid_request_tty", err), err
		}
		resolved, err := e.resolveTargetInput(c, req.TargetInput)
		if err != nil {
			err = mapEngineError(err)
			return notStartedOutcome(execution.StartPhaseValidate, "resolve_target_failed", err), err
		}
		policy, passRef, nodeExec := req.Policy, req.PasswordRef, req.NodeExecution
		if !req.Privilege.IsValid() && policy.IsNone() {
			policy = resolved.Privilege()
		}
		if passRef.IsNone() && !req.PromptPassword {
			passRef = resolved.PrivilegePasswordRef()
		}
		if nodeExec.IsNone() {
			nodeExec = resolved.NodeExecution()
		}
		return e.session.ExecPrivileged(c, ucsess.PrivilegeExecRequest{
			Plan: resolved.Plan(), Privilege: req.Privilege, Policy: policy, Command: req.Command,
			TargetUser: req.TargetUser, Timeout: req.Timeout, NodeExecution: nodeExec, ExecutionOverride: req.ExecutionOverride,
			NodeID: resolved.NodeID(), Term: req.Term, PasswordRef: passRef, PromptPassword: req.PromptPassword,
			Paths: req.Paths, RecursivePaths: req.RecursivePaths, Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr,
			RequestTTY: ttyMode, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
		})
	})
}

// ExecPrivilegedWithSpill 执行远端提权命令并在同一 gate.WithAuthorized[CapExecute] -> pool.WithLease 作用域内
// 支持可选 RemoteSpillSpec 同租约远端原子落盘（ADR-020 v1.2）。
func (e *Engine) ExecPrivilegedWithSpill(ctx context.Context, req PrivilegeExecRequest, spill RemoteSpillSpec) (ExecSpillResult, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (ExecSpillResult, error) {
		ttyMode, err := engineutil.RequestTTYToSession(req.RequestTTY)
		if err != nil {
			return ExecSpillResult{Outcome: notStartedOutcome(execution.StartPhaseValidate, "invalid_request_tty", err)}, err
		}
		resolved, err := e.resolveTargetInput(c, req.TargetInput)
		if err != nil {
			err = mapEngineError(err)
			return ExecSpillResult{Outcome: notStartedOutcome(execution.StartPhaseValidate, "resolve_target_failed", err)}, err
		}
		policy, passRef, nodeExec := req.Policy, req.PasswordRef, req.NodeExecution
		if !req.Privilege.IsValid() && policy.IsNone() {
			policy = resolved.Privilege()
		}
		if passRef.IsNone() && !req.PromptPassword {
			passRef = resolved.PrivilegePasswordRef()
		}
		if nodeExec.IsNone() {
			nodeExec = resolved.NodeExecution()
		}
		return e.session.ExecPrivilegedWithSpill(c, ucsess.PrivilegeExecRequest{
			Plan: resolved.Plan(), Privilege: req.Privilege, Policy: policy, Command: req.Command,
			TargetUser: req.TargetUser, Timeout: req.Timeout, NodeExecution: nodeExec, ExecutionOverride: req.ExecutionOverride,
			NodeID: resolved.NodeID(), Term: req.Term, PasswordRef: passRef, PromptPassword: req.PromptPassword,
			Paths: req.Paths, RecursivePaths: req.RecursivePaths, Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr,
			RequestTTY: ttyMode, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
		}, spill)
	})
}

// ProbePrivilegeMethod 经 CapInspect 鉴权探测远端可用提权工具并解析为具体三态 PrivilegeMethod（sudo > doas > su），
// 绝不隐式激活持久化转发或命令。
func (e *Engine) ProbePrivilegeMethod(ctx context.Context, req ProbeShellRequest) (PrivilegeMethod, error) {
	return runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (PrivilegeMethod, error) {
		return e.session.ProbePrivilegeMethod(c, ucsess.ProbeShellRequest{
			Plan: r.Plan(), NodeID: r.NodeID(), Timeout: req.Timeout,
			Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
		})
	})
}

// ProbeShell / OpenPTY / ReadPTY / WritePTY / ResizePTY / SignalPTY / InspectPTY / ClosePTY。
func (e *Engine) ProbeShell(ctx context.Context, req ProbeShellRequest) (ShellProbeResult, error) {
	return runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (ShellProbeResult, error) {
		return e.session.ProbeShell(c, ucsess.ProbeShellRequest{Plan: r.Plan(), NodeID: r.NodeID(), Timeout: req.Timeout, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream})
	})
}
func (e *Engine) OpenPTY(ctx context.Context, req OpenPTYRequest) (plan.ManagedHandle[plan.KindPTY], error) {
	return runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (plan.ManagedHandle[plan.KindPTY], error) {
		return e.session.OpenPTY(c, ucsess.OpenPTYRequest{Plan: r.Plan(), NodeID: r.NodeID(), Term: req.Term, Size: req.Size, MaxBufferBytes: req.MaxBufferBytes, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream})
	})
}
func (e *Engine) ReadPTY(ctx context.Context, req PTYReadRequest) (PTYReadResult, error) {
	return callSess(e, ctx, (*ucsess.Service).ReadPTY, req)
}
func (e *Engine) WritePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], data []byte) (int, error) {
	return runOp(e, ctx, func(c context.Context) (int, error) { return e.session.WritePTY(c, handle, data) })
}
func (e *Engine) ResizePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], size TerminalSize) error {
	return runOpErr(e, ctx, func(c context.Context) error { return e.session.ResizePTY(c, handle, size) })
}
func (e *Engine) SignalPTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], sig string) error {
	return runOpErr(e, ctx, func(c context.Context) error { return e.session.SignalPTY(c, handle, sig) })
}
func (e *Engine) InspectPTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY]) (PTYStatus, error) {
	return callSess(e, ctx, (*ucsess.Service).InspectPTY, handle)
}
func (e *Engine) ClosePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY]) error {
	return callSessErr(e, ctx, (*ucsess.Service).ClosePTY, handle)
}

// StartForward / ActivateSSHPolicyForwards / InspectForward / StopForward / StartControlMaster / InspectControlMaster / TouchControlMaster / StopControlMaster / ProbeMux / QueryMuxConnInfo / QueryMuxChannels / ControlMux / RunMuxProxy。
func (e *Engine) StartForward(ctx context.Context, req StartForwardRequest) (ForwardInfo, error) {
	return runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (ForwardInfo, error) {
		return e.session.StartForward(c, ucsess.StartForwardRequest{
			Plan: r.Plan(), Spec: req.Spec, BindOptions: req.BindOptions,
			NodeID: r.NodeID(), Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
		})
	})
}

// ActivateSSHPolicyForwards 在显式 CLI ssh 边界按 EffectivePolicy 门控激活持久化转发与 TUN：
// 必须显式设置 ExplicitCLI=true（零值零拨号失败关闭），逐条透传绑定策略并获取 CapTunnel；
// 安全/门控/审计/取消硬错误或 ExitOnForwardFailure==true 任一失败立即原子回滚，
// 仅 ExitOnForwardFailure==false 下的运行期绑定失败记录于返回结果的 Failed() 而不静默吞错。
func (e *Engine) ActivateSSHPolicyForwards(ctx context.Context, req ActivateSSHForwardsRequest) (SSHForwardsActivationResult, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (SSHForwardsActivationResult, error) {
		if !req.ExplicitCLI {
			return zeroVal[SSHForwardsActivationResult](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "activate_policy_forwards"), domi18n.Str("state", "non_cli_path"))
		}
		resolved, err := e.resolveTargetInput(c, req.TargetInput)
		if err != nil {
			return zeroVal[SSHForwardsActivationResult](), err
		}
		pol := req.Policy.OrElse(resolved.Policy())
		return e.session.ActivateSSHPolicyForwards(c, ucsess.ActivateSSHForwardsRequest{
			ExplicitCLI: req.ExplicitCLI, Plan: resolved.Plan(), Policy: pol,
			NodeID: resolved.NodeID(), Risk: req.Risk, Approval: req.Approval,
		})
	})
}
func (e *Engine) InspectForward(ctx context.Context, handle plan.ManagedHandle[plan.KindTunnel]) (ForwardStatus, error) {
	return callSess(e, ctx, (*ucsess.Service).InspectForward, handle)
}
func (e *Engine) StopForward(ctx context.Context, handle plan.ManagedHandle[plan.KindTunnel]) error {
	return callSessErr(e, ctx, (*ucsess.Service).StopForward, handle)
}
func (e *Engine) StartControlMaster(ctx context.Context, req ControlMasterRequest) (ControlMasterInfo, error) {
	rc := req.RemoteCall
	rc.CLIOptions = engineutil.MirrorForwardAgentIntoCLI(!rc.Target.IsZero(), rc.CLIOptions, req.ForwardAgent)
	return runTargetOp(e, ctx, rc, func(c context.Context, r ResolvedTarget) (ControlMasterInfo, error) {
		polOpt := req.Policy
		if polOpt.IsNone() {
			polOpt = algebraic.Some(r.Policy())
		}
		info, err := e.session.StartControlMaster(c, ucsess.ControlMasterRequest{
			Plan: r.Plan(), NodeID: r.NodeID(), Policy: polOpt,
			ForwardAgent: req.ForwardAgent, IdentityAgent: req.IdentityAgent, ExplicitForwardAgent: req.ExplicitForwardAgent,
			ForwardBindOptions: req.ForwardBindOptions,
			Risk:               req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
		})
		if err == nil && !info.ReusedExisting() {
			if h, ok := info.Handle().Get(); ok && h.IsValid() {
				e.muxActivity.Register(info.SocketPath().String(), h, info.Done())
			}
		}
		return info, err
	})
}
func (e *Engine) InspectControlMaster(ctx context.Context, handle plan.ManagedHandle[plan.KindMux]) (ControlMasterStatus, error) {
	return callSess(e, ctx, (*ucsess.Service).InspectControlMaster, handle)
}
func (e *Engine) TouchControlMaster(ctx context.Context, handle plan.ManagedHandle[plan.KindMux]) error {
	return callSessErr(e, ctx, (*ucsess.Service).TouchControlMaster, handle)
}
func (e *Engine) StopControlMaster(ctx context.Context, handle plan.ManagedHandle[plan.KindMux]) error {
	e.muxActivity.UnregisterHandle(handle)
	return callSessErr(e, ctx, (*ucsess.Service).StopControlMaster, handle)
}
func (e *Engine) ProbeMux(ctx context.Context, req MuxControlRequest) (MuxControlResponse, error) {
	return runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (MuxControlResponse, error) {
		return e.session.ProbeMux(c, toMuxReq(r, req))
	})
}
func (e *Engine) QueryMuxConnInfo(ctx context.Context, req MuxControlRequest) (MuxConnInfo, error) {
	return runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (MuxConnInfo, error) {
		return e.session.QueryMuxConnInfo(c, toMuxReq(r, req))
	})
}
func (e *Engine) QueryMuxChannels(ctx context.Context, req MuxControlRequest) (ActiveChannelSnapshot, error) {
	return runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (ActiveChannelSnapshot, error) {
		return e.session.QueryMuxChannels(c, toMuxReq(r, req))
	})
}
func (e *Engine) ControlMux(ctx context.Context, req MuxControlRequest) (MuxControlResponse, error) {
	return runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (MuxControlResponse, error) {
		return e.session.ControlMux(c, ucsess.MuxControlRequest{
			Target: toMuxReq(r, req), Action: req.Action, Forward: req.Forward,
			Forwards: req.Forwards, ExitOnForwardFailure: req.ExitOnForwardFailure,
		})
	})
}
func (e *Engine) RunMuxProxy(ctx context.Context, req MuxControlRequest, stdin io.ReadCloser, stdout io.Writer) error {
	_, err := runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (struct{}, error) {
		return struct{}{}, e.session.RunMuxProxy(c, toMuxReq(r, req), stdin, stdout)
	})
	return err
}
func toMuxReq(r ResolvedTarget, req MuxControlRequest) ucsess.MuxRequest {
	return ucsess.MuxRequest{Plan: r.Plan(), NodeID: r.NodeID(), SocketPath: req.SocketPath, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream}
}
