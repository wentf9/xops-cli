package engine

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func callSess[A, R any](e *Engine, ctx context.Context, fn func(*ucsess.Service, context.Context, A) (R, error), arg A) (R, error) {
	return runOp(e, ctx, func(c context.Context) (R, error) { return fn(e.session, c, arg) })
}

func callSessErr[A any](e *Engine, ctx context.Context, fn func(*ucsess.Service, context.Context, A) error, arg A) error {
	return runOpErr(e, ctx, func(c context.Context) error { return fn(e.session, c, arg) })
}

func (f *SessionFacade) CanSuspendProcessGroup() (security.Verdict, error) {
	e := f.engine()
	if e == nil || !e.initialized {
		return security.VerdictDeny, ErrEngineNotInitialized
	}
	if e.IsClosed() {
		return security.VerdictDeny, ErrEngineClosed
	}
	return mapRes(e.session.CanSuspendProcessGroup())
}

func (f *SessionFacade) ResolveExecutionProfile(spec ExecutionInheritanceSpec) (execution.LaunchProfile, error) {
	e := f.engine()
	if err := e.checkReadyForChild(); err != nil {
		return algebraic.Zero[execution.LaunchProfile](), err
	}
	return mapRes(e.session.ResolveExecutionProfile(spec))
}

func buildSessionPrivilegeExecRequest(resolved ResolvedTarget, ttyMode ucsess.RequestTTYMode, req PrivilegeExecRequest) ucsess.PrivilegeExecRequest {
	policy, nodeExec := req.Policy, req.NodeExecution
	if req.UseNodePrivilegeDefault {
		policy = inventory.ResolveNodeOrAutoPrivilegePolicy(policy, true, resolved.Privilege())
	} else if !req.Privilege.IsValid() && policy.IsNone() {
		policy = resolved.Privilege()
	}
	passRef := ports.ResolveEffectivePrivilegePasswordRef(req.PasswordRef, req.PromptMode, resolved.PrivilegePasswordRef())
	if nodeExec.IsNone() {
		nodeExec = resolved.NodeExecution()
	}
	escChar, escHelp := resolveSessionEscapeChar(resolved, req.EscapeChar, req.EscapeHelpText)
	return ucsess.PrivilegeExecRequest{
		Plan: resolved.Plan(), Privilege: req.Privilege, Policy: policy, Command: req.Command, CommandIntent: req.CommandIntent,
		WorkDir: req.WorkDir, TargetUser: req.TargetUser, Timeout: req.Timeout, NodeExecution: nodeExec, ExecutionOverride: req.ExecutionOverride,
		NodeID: resolved.NodeID(), Term: req.Term, PasswordRef: passRef, PromptMode: req.PromptMode,
		Paths: req.Paths, RecursivePaths: req.RecursivePaths, Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr,
		RequestTTY: ttyMode, EscapeChar: escChar, EscapeHelpText: escHelp,
		Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
	}
}

// 与零隐式提权的 Exec 不同，ExecPrivileged 在未指定 Method 时回退节点提权策略，且 sudo/doas 无独立口令时回退登录密码引用。
func (f *SessionFacade) ExecPrivileged(ctx context.Context, req PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (res execution.ExecutionOutcome, err error) {
		ttyMode, err := engineutil.RequestTTYToSession(req.RequestTTY)
		if err != nil {
			return notStartedOutcome(execution.StartPhaseValidate, "invalid_request_tty", err), err
		}
		resolved, err := e.resolveTargetInput(c, req.TargetInput)
		if err != nil {
			err = mapEngineError(err)
			return notStartedOutcome(execution.StartPhaseValidate, "resolve_target_failed", err), err
		}
		effPrivPassRef := engineutil.ResolvePrivilegeExecUnlockRef(resolved, req.Policy, req.UseNodePrivilegeDefault, req.Privilege, req.PasswordRef, req.PromptMode)
		if uErr := e.ensureTargetVaultsUnlockedInteractive(c, resolved, false, req.Approver, effPrivPassRef); uErr != nil {
			uErr = mapEngineError(uErr)
			return notStartedOutcome(execution.StartPhaseValidate, "vault_unlock_failed", uErr), uErr
		}
		remCtx, remFinish, remErr := e.remember.BeginOp(c, assembly.RememberOpSpec{
			Resolved: resolved, CLIOptions: req.CLIOptions, ModeOverride: req.RememberMode,
			AllowNonInteractive: req.RememberAllowNonInteractive,
			Alias:               req.RememberAlias, Approver: req.Approver, Stream: req.OperationStream,
		})
		if remErr != nil {
			return notStartedOutcome(execution.StartPhaseValidate, "invalid_remember_options", remErr), remErr
		}
		defer func() { remFinish(err == nil) }()
		return e.session.ExecPrivileged(remCtx, buildSessionPrivilegeExecRequest(resolved, ttyMode, req))
	})
}

func (f *SessionFacade) ExecPrivilegedWithSpill(ctx context.Context, req PrivilegeExecRequest, spill RemoteSpillSpec) (ExecSpillResult, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (res ExecSpillResult, err error) {
		ttyMode, err := engineutil.RequestTTYToSession(req.RequestTTY)
		if err != nil {
			return ExecSpillResult{Outcome: notStartedOutcome(execution.StartPhaseValidate, "invalid_request_tty", err)}, err
		}
		resolved, err := e.resolveTargetInput(c, req.TargetInput)
		if err != nil {
			err = mapEngineError(err)
			return ExecSpillResult{Outcome: notStartedOutcome(execution.StartPhaseValidate, "resolve_target_failed", err)}, err
		}
		effPrivPassRef := engineutil.ResolvePrivilegeExecUnlockRef(resolved, req.Policy, req.UseNodePrivilegeDefault, req.Privilege, req.PasswordRef, req.PromptMode)
		if uErr := e.ensureTargetVaultsUnlockedInteractive(c, resolved, false, req.Approver, effPrivPassRef); uErr != nil {
			uErr = mapEngineError(uErr)
			return ExecSpillResult{Outcome: notStartedOutcome(execution.StartPhaseValidate, "vault_unlock_failed", uErr)}, uErr
		}
		remCtx, remFinish, remErr := e.remember.BeginOp(c, assembly.RememberOpSpec{
			Resolved: resolved, CLIOptions: req.CLIOptions, ModeOverride: req.RememberMode,
			AllowNonInteractive: req.RememberAllowNonInteractive,
			Alias:               req.RememberAlias, Approver: req.Approver, Stream: req.OperationStream,
		})
		if remErr != nil {
			return ExecSpillResult{Outcome: notStartedOutcome(execution.StartPhaseValidate, "invalid_remember_options", remErr)}, remErr
		}
		defer func() { remFinish(err == nil) }()
		return e.session.ExecPrivilegedWithSpill(remCtx, buildSessionPrivilegeExecRequest(resolved, ttyMode, req), spill)
	})
}

func (f *SessionFacade) ProbePrivilegeMethod(ctx context.Context, req ProbeShellRequest) (PrivilegeMethod, error) {
	e := f.engine()
	return runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (PrivilegeMethod, error) {
		return e.session.ProbePrivilegeMethod(c, ucsess.ProbeShellRequest{
			Plan: r.Plan(), NodeID: r.NodeID(), Timeout: req.Timeout,
			Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
		})
	})
}

func (f *SessionFacade) ProbeShell(ctx context.Context, req ProbeShellRequest) (ShellProbeResult, error) {
	e := f.engine()
	return runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (ShellProbeResult, error) {
		return e.session.ProbeShell(c, ucsess.ProbeShellRequest{
			Plan:            r.Plan(),
			NodeID:          r.NodeID(),
			Timeout:         req.Timeout,
			Risk:            req.Risk,
			Approver:        req.Approver,
			OperationStream: req.OperationStream,
		})
	})
}

func (f *SessionFacade) OpenPTY(ctx context.Context, req OpenPTYRequest) (plan.ManagedHandle[plan.KindPTY], error) {
	e := f.engine()
	return runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (plan.ManagedHandle[plan.KindPTY], error) {
		return e.session.OpenPTY(c, ucsess.OpenPTYRequest{
			Plan:            r.Plan(),
			NodeID:          r.NodeID(),
			Term:            req.Term,
			Size:            req.Size,
			MaxBufferBytes:  req.MaxBufferBytes,
			Risk:            req.Risk,
			Approver:        req.Approver,
			OperationStream: req.OperationStream,
		})
	})
}

func (f *SessionFacade) ReadPTY(ctx context.Context, req PTYReadRequest) (PTYReadResult, error) {
	return callSess(f.engine(), ctx, (*ucsess.Service).ReadPTY, req)
}

func (f *SessionFacade) WritePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], data []byte) (int, error) {
	e := f.engine()
	return runOp(e, ctx, func(c context.Context) (int, error) { return e.session.WritePTY(c, handle, data) })
}

func (f *SessionFacade) ResizePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], size TerminalSize) error {
	e := f.engine()
	return runOpErr(e, ctx, func(c context.Context) error { return e.session.ResizePTY(c, handle, size) })
}

func (f *SessionFacade) SignalPTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], sig string) error {
	e := f.engine()
	return runOpErr(e, ctx, func(c context.Context) error { return e.session.SignalPTY(c, handle, sig) })
}

func (f *SessionFacade) InspectPTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY]) (PTYStatus, error) {
	return callSess(f.engine(), ctx, (*ucsess.Service).InspectPTY, handle)
}

func (f *SessionFacade) ClosePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY]) error {
	return callSessErr(f.engine(), ctx, (*ucsess.Service).ClosePTY, handle)
}

func (f *SessionFacade) StartForward(ctx context.Context, req StartForwardRequest) (ForwardInfo, error) {
	e := f.engine()
	return runTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (ForwardInfo, error) {
		return e.session.StartForward(c, ucsess.StartForwardRequest{
			Plan: r.Plan(), Spec: req.Spec, BindOptions: req.BindOptions,
			NodeID: r.NodeID(), Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
		})
	})
}

// 须显式置 ExplicitCLI=true；硬错误或 ExitOnForwardFailure==true 时原子回滚，否则运行期绑定失败记录于 Failed()。
func (f *SessionFacade) ActivateSSHPolicyForwards(ctx context.Context, req ActivateSSHForwardsRequest) (SSHForwardsActivationResult, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (res SSHForwardsActivationResult, err error) {
		if !req.ExplicitCLI {
			return algebraic.Zero[SSHForwardsActivationResult](), domi18n.EF(
				ErrInvalidRequest,
				domi18n.KeyCommonStateForbidden,
				domi18n.Str("action", "activate_policy_forwards"),
				domi18n.Str("state", "non_cli_path"),
			)
		}
		resolved, err := e.resolveTargetInput(c, req.TargetInput)
		if err != nil {
			return algebraic.Zero[SSHForwardsActivationResult](), err
		}
		pol := req.Policy.OrElse(resolved.Policy())
		if !pol.BatchMode() {
			if uErr := e.ensureTargetVaultsUnlockedInteractive(c, resolved, false, req.Approver); uErr != nil {
				return algebraic.Zero[SSHForwardsActivationResult](), uErr
			}
		}
		remCtx, remFinish, remErr := e.remember.BeginOp(c, assembly.RememberOpSpec{
			Resolved: resolved, CLIOptions: req.CLIOptions, ModeOverride: req.RememberMode,
			AllowNonInteractive: req.RememberAllowNonInteractive,
			Alias:               req.RememberAlias, Approver: req.Approver, Stream: req.OperationStream,
		})
		if remErr != nil {
			return algebraic.Zero[SSHForwardsActivationResult](), remErr
		}
		defer func() { remFinish(err == nil) }()
		return e.session.ActivateSSHPolicyForwards(remCtx, ucsess.ActivateSSHForwardsRequest{
			ExplicitCLI: req.ExplicitCLI, Plan: resolved.Plan(), Policy: pol,
			NodeID: resolved.NodeID(), Risk: req.Risk, Approver: req.Approver,
		})
	})
}

func (f *SessionFacade) InspectForward(ctx context.Context, handle plan.ManagedHandle[plan.KindTunnel]) (ForwardStatus, error) {
	return callSess(f.engine(), ctx, (*ucsess.Service).InspectForward, handle)
}

func (f *SessionFacade) StopForward(ctx context.Context, handle plan.ManagedHandle[plan.KindTunnel]) error {
	return callSessErr(f.engine(), ctx, (*ucsess.Service).StopForward, handle)
}

func (f *SessionFacade) StartControlMaster(ctx context.Context, req ControlMasterRequest) (ControlMasterInfo, error) {
	e := f.engine()
	rc := req.RemoteCall
	rc.CLIOptions = engineutil.MirrorForwardAgentIntoCLI(!rc.Target.IsZero(), rc.CLIOptions, req.ForwardAgent)
	rc.CLIOptions = engineutil.MirrorForwardX11IntoCLI(
		!rc.Target.IsZero(), rc.CLIOptions, req.ForwardX11, req.ForwardX11Trusted,
		algebraic.None[algebraic.Duration](), algebraic.None[option.XAuthLocationSpec](),
	)
	return runTargetOp(e, ctx, rc, func(c context.Context, r ResolvedTarget) (ControlMasterInfo, error) {
		polOpt := req.Policy
		if polOpt.IsNone() {
			polOpt = algebraic.Some(r.Policy())
		}
		info, err := e.session.StartControlMaster(c, ucsess.ControlMasterRequest{
			Plan: r.Plan(), NodeID: r.NodeID(), Policy: polOpt,
			ForwardAgent: req.ForwardAgent, IdentityAgent: req.IdentityAgent, ExplicitForwardAgent: req.ExplicitForwardAgent,
			ForwardX11: req.ForwardX11, ForwardX11Trusted: req.ForwardX11Trusted, ExplicitForwardX11: req.ExplicitForwardX11,
			ForwardBindOptions: req.ForwardBindOptions,
			Risk:               req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
		})
		if err == nil && !info.ReusedExisting() {
			if h, ok := info.Handle().Get(); ok && h.IsValid() {
				e.muxActivity.Register(info.SocketPath().String(), h, info.Done())
			}
		}
		return info, err
	})
}

func (f *SessionFacade) InspectControlMaster(ctx context.Context, handle plan.ManagedHandle[plan.KindMux]) (ControlMasterStatus, error) {
	return callSess(f.engine(), ctx, (*ucsess.Service).InspectControlMaster, handle)
}

func (f *SessionFacade) TouchControlMaster(ctx context.Context, handle plan.ManagedHandle[plan.KindMux]) error {
	return callSessErr(f.engine(), ctx, (*ucsess.Service).TouchControlMaster, handle)
}

func (f *SessionFacade) StopControlMaster(ctx context.Context, handle plan.ManagedHandle[plan.KindMux]) error {
	e := f.engine()
	if e != nil && e.initialized && e.muxActivity != nil {
		e.muxActivity.UnregisterHandle(handle)
	}
	return callSessErr(e, ctx, (*ucsess.Service).StopControlMaster, handle)
}

func (f *SessionFacade) ProbeMux(ctx context.Context, req MuxControlRequest) (MuxControlResponse, error) {
	e := f.engine()
	return runMuxTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (MuxControlResponse, error) {
		return e.session.ProbeMux(c, toMuxReq(r, req))
	})
}

func (f *SessionFacade) QueryMuxConnInfo(ctx context.Context, req MuxControlRequest) (MuxConnInfo, error) {
	e := f.engine()
	return runMuxTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (MuxConnInfo, error) {
		return e.session.QueryMuxConnInfo(c, toMuxReq(r, req))
	})
}

func (f *SessionFacade) QueryMuxChannels(ctx context.Context, req MuxControlRequest) (ActiveChannelSnapshot, error) {
	e := f.engine()
	return runMuxTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (ActiveChannelSnapshot, error) {
		return e.session.QueryMuxChannels(c, toMuxReq(r, req))
	})
}

func (f *SessionFacade) ControlMux(ctx context.Context, req MuxControlRequest) (MuxControlResponse, error) {
	e := f.engine()
	return runMuxTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (MuxControlResponse, error) {
		return e.session.ControlMux(c, ucsess.MuxControlRequest{
			Target: toMuxReq(r, req), Action: req.Action, Forward: req.Forward,
			Forwards: req.Forwards, ExitOnForwardFailure: req.ExitOnForwardFailure,
		})
	})
}

func (f *SessionFacade) RunMuxProxy(ctx context.Context, req MuxControlRequest, stdin io.ReadCloser, stdout io.Writer) error {
	e := f.engine()
	_, err := runMuxTargetOp(e, ctx, req.RemoteCall, func(c context.Context, r ResolvedTarget) (struct{}, error) {
		return struct{}{}, e.session.RunMuxProxy(c, toMuxReq(r, req), stdin, stdout)
	})
	return err
}

func toMuxReq(r ResolvedTarget, req MuxControlRequest) ucsess.MuxRequest {
	return ucsess.MuxRequest{Plan: r.Plan(), NodeID: r.NodeID(), SocketPath: req.SocketPath, Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream}
}
