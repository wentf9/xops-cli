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
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	ResolveTargetRequest      = ucinv.ResolveTargetRequest
	ExecRequest               = engineutil.ExecRequest
	InteractiveSSHRequest     = engineutil.InteractiveSSHRequest
	ExplicitSSHSessionRequest = engineutil.ExplicitSSHSessionRequest
	RunSSHRequest             = ExecRequest
)

func PlanSSHPolicyActivation(policy option.EffectivePolicy, hasExplicitCommand bool) (SSHPolicyPlan, error) {
	p, err := ucsess.PlanSSHPolicyActivation(policy, hasExplicitCommand)
	if err != nil {
		return algebraic.Zero[SSHPolicyPlan](), mapEngineError(err)
	}
	return assembly.SSHPolicyPlanFromSession(p), nil
}

func (f *SessionFacade) PlanSSHPolicyActivation(policy option.EffectivePolicy, hasExplicitCommand bool) (SSHPolicyPlan, error) {
	e := f.engine()
	if err := e.checkReadyForChild(); err != nil {
		return algebraic.Zero[SSHPolicyPlan](), err
	}
	return PlanSSHPolicyActivation(policy, hasExplicitCommand)
}

func (f *SessionFacade) ResolveTarget(ctx context.Context, req ResolveTargetRequest) (ResolvedTarget, error) {
	e := f.engine()
	resolved, err := callInv(e, ctx, nil, (*ucinv.Service).ResolveTarget, req)
	if err == nil {
		e.remember.RecordResolvedCLIOptions(resolved, req.CLIOptions)
	}
	return resolved, err
}

func SynthesizeTargetNodeID(rawID string, kind option.OriginKind, connPlan plan.SealedConnectionPlan) (inventory.NodeID, error) {
	return mapRes(resolver.SynthesizeTargetNodeID(rawID, kind, connPlan))
}

func (f *SessionFacade) Exec(ctx context.Context, req ExecRequest) (res execution.ExecutionOutcome, err error) {
	defer closeStreamIfNonNil(req.OperationStream)
	e := f.engine()
	cliOpts := engineutil.MirrorForwardAgentIntoCLI(!req.Target.IsZero(), req.CLIOptions, req.ForwardAgent)
	cliOpts = engineutil.MirrorForwardX11IntoCLI(!req.Target.IsZero(), cliOpts, req.ForwardX11, req.ForwardX11Trusted, req.ForwardX11Timeout, req.XAuthLocation)
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx,
		req.RequestTTY,
		req.Target,
		req.TargetSpec,
		cliOpts,
		req.ExplicitOrigin,
		req.ExplicitAuth,
		req.AllowDNSResolve,
		req.AllowAdHocRules,
		sessionRememberInput{
			mode: req.RememberMode, allowNonInteractive: req.RememberAllowNonInteractive, alias: req.RememberAlias, approver: req.Approver, stream: req.OperationStream,
		})
	if err != nil {
		return out, err
	}
	defer func() { cleanup(err == nil) }()
	cmdPlan, cmdIntent, err := engineutil.CompileExecCommandOrIntent(req.CommandPlan, req.CommandIntent, req.Command, req.CommandArgs, req.CommandTimeout)
	if err != nil {
		return notStartedOutcome(execution.StartPhaseValidate, "invalid_command", err), err
	}
	nodeExec := req.NodeExecution
	if nodeExec.IsNone() {
		nodeExec = resolved.NodeExecution()
	}
	faOpt, iaOpt := engineutil.ResolveSessionAgentOverrides(resolved.Policy(), req.ForwardAgent, req.IdentityAgent)
	fx11Opt, fx11TrOpt, fx11ToOpt, xauthOpt := engineutil.ResolveSessionX11Overrides(resolved.Policy(), req.ForwardX11, req.ForwardX11Trusted, req.ForwardX11Timeout, req.XAuthLocation)
	escOpt, escHelp := resolveSessionEscapeChar(resolved, req.EscapeChar, req.EscapeHelpText)
	return mapRes(e.session.Exec(runCtx, ucsess.ExecRequest{
		Plan: resolved.Plan(), Command: cmdPlan, CommandIntent: cmdIntent, WorkDir: req.WorkDir, NodeExecution: nodeExec, ExecutionOverride: req.ExecutionOverride,
		NodeID: resolved.NodeID(), Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr, RequestTTY: ttyMode, Term: req.Term,
		EscapeChar: escOpt, EscapeHelpText: escHelp,
		ForwardAgent: faOpt, IdentityAgent: iaOpt, ExplicitForwardAgent: req.ExplicitForwardAgent,
		ForwardX11: fx11Opt, ForwardX11Trusted: fx11TrOpt, ForwardX11Timeout: fx11ToOpt, XAuthLocation: xauthOpt, ExplicitForwardX11: req.ExplicitForwardX11,
		Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
	}))
}

func (f *SessionFacade) ExecWithSpill(ctx context.Context, req ExecRequest, spill RemoteSpillSpec) (res ExecSpillResult, err error) {
	defer closeStreamIfNonNil(req.OperationStream)
	e := f.engine()
	cliOpts := engineutil.MirrorForwardAgentIntoCLI(!req.Target.IsZero(), req.CLIOptions, req.ForwardAgent)
	cliOpts = engineutil.MirrorForwardX11IntoCLI(!req.Target.IsZero(), cliOpts, req.ForwardX11, req.ForwardX11Trusted, req.ForwardX11Timeout, req.XAuthLocation)
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx,
		req.RequestTTY,
		req.Target,
		req.TargetSpec,
		cliOpts,
		req.ExplicitOrigin,
		req.ExplicitAuth,
		req.AllowDNSResolve,
		req.AllowAdHocRules,
		sessionRememberInput{
			mode: req.RememberMode, allowNonInteractive: req.RememberAllowNonInteractive, alias: req.RememberAlias, approver: req.Approver, stream: req.OperationStream,
		})
	if err != nil {
		return ExecSpillResult{Outcome: out}, err
	}
	defer func() { cleanup(err == nil) }()
	cmdPlan, cmdIntent, err := engineutil.CompileExecCommandOrIntent(req.CommandPlan, req.CommandIntent, req.Command, req.CommandArgs, req.CommandTimeout)
	if err != nil {
		return ExecSpillResult{Outcome: notStartedOutcome(execution.StartPhaseValidate, "invalid_command", err)}, err
	}
	nodeExec := req.NodeExecution
	if nodeExec.IsNone() {
		nodeExec = resolved.NodeExecution()
	}
	faOpt, iaOpt := engineutil.ResolveSessionAgentOverrides(resolved.Policy(), req.ForwardAgent, req.IdentityAgent)
	fx11Opt, fx11TrOpt, fx11ToOpt, xauthOpt := engineutil.ResolveSessionX11Overrides(resolved.Policy(), req.ForwardX11, req.ForwardX11Trusted, req.ForwardX11Timeout, req.XAuthLocation)
	escOpt, escHelp := resolveSessionEscapeChar(resolved, req.EscapeChar, req.EscapeHelpText)
	return mapRes(e.session.ExecWithSpill(runCtx, ucsess.ExecRequest{
		Plan: resolved.Plan(), Command: cmdPlan, CommandIntent: cmdIntent, WorkDir: req.WorkDir, NodeExecution: nodeExec, ExecutionOverride: req.ExecutionOverride,
		NodeID: resolved.NodeID(), Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr, RequestTTY: ttyMode, Term: req.Term,
		EscapeChar: escOpt, EscapeHelpText: escHelp,
		ForwardAgent: faOpt, IdentityAgent: iaOpt, ExplicitForwardAgent: req.ExplicitForwardAgent,
		ForwardX11: fx11Opt, ForwardX11Trusted: fx11TrOpt, ForwardX11Timeout: fx11ToOpt, XAuthLocation: xauthOpt, ExplicitForwardX11: req.ExplicitForwardX11,
		Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
	}, spill))
}

func (f *SessionFacade) RunExplicitSSHSession(ctx context.Context, req ExplicitSSHSessionRequest) (res execution.ExecutionOutcome, err error) {
	defer closeStreamIfNonNil(req.OperationStream)
	e := f.engine()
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
	policyBatch := false
	if reqPol, ok := req.Policy.Get(); ok && reqPol.BatchMode() {
		policyBatch = true
	}
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx,
		req.RequestTTY,
		req.Target,
		req.TargetSpec,
		req.CLIOptions,
		req.ExplicitOrigin,
		req.ExplicitAuth,
		req.AllowDNSResolve,
		req.AllowAdHocRules,
		sessionRememberInput{
			mode: req.RememberMode, allowNonInteractive: req.RememberAllowNonInteractive, alias: req.RememberAlias, approver: req.Approver, stream: req.OperationStream,
			extraSecretRef: req.PasswordRef, privPolicy: req.PrivilegePolicy, useNodePrivDefault: req.UseNodePrivilegeDefault, privPromptMode: req.PromptMode, skipVaultUnlock: policyBatch,
		})
	if err != nil {
		return out, err
	}
	defer func() { cleanup(err == nil) }()
	explicitCmd, err := engineutil.CompileOptionalExecCommandPlan(req.ExplicitCommand, req.Command, req.CommandArgs, req.CommandTimeout)
	if err != nil {
		return notStartedOutcome(execution.StartPhaseValidate, "invalid_command", err), err
	}
	nodeExec := req.NodeExecution
	if nodeExec.IsNone() {
		nodeExec = resolved.NodeExecution()
	}
	pol := req.Policy.OrElse(resolved.Policy())
	effPrivPol := inventory.ResolveNodeOrAutoPrivilegePolicy(req.PrivilegePolicy, req.UseNodePrivilegeDefault, resolved.Privilege())
	passRef := req.PasswordRef
	if isActivePrivilegePolicy(effPrivPol) {
		passRef = ports.ResolveEffectivePrivilegePasswordRef(req.PasswordRef, req.PromptMode, resolved.PrivilegePasswordRef())
	}
	return mapRes(e.session.RunExplicitSSHSession(runCtx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI: req.ExplicitCLI, Plan: resolved.Plan(), Policy: pol, ExplicitCommand: explicitCmd, Subsystem: req.Subsystem,
		NodeExecution: nodeExec, ExecutionOverride: req.ExecutionOverride, NodeID: resolved.NodeID(), Term: req.Term,
		Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr, RequestTTY: ttyMode,
		EscapeHelpText: req.EscapeHelpText, ExplicitForwardAgent: req.ExplicitForwardAgent, ExplicitForwardX11: req.ExplicitForwardX11,
		ExecutePostAuthLocalCommand: req.ExecutePostAuthLocalCommand,
		OnStarted:                   req.OnStarted,
		PrivilegePolicy:             effPrivPol, PrivilegeTargetUser: req.PrivilegeTargetUser,
		PasswordRef: passRef, PromptMode: req.PromptMode, PrivilegeTimeout: req.PrivilegeTimeout,
		Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
	}))
}

func (f *SessionFacade) InteractiveSSH(ctx context.Context, req InteractiveSSHRequest) (res execution.ExecutionOutcome, err error) {
	defer closeStreamIfNonNil(req.OperationStream)
	e := f.engine()
	cliOpts := engineutil.MirrorForwardAgentIntoCLI(!req.Target.IsZero(), req.CLIOptions, req.ForwardAgent)
	cliOpts = engineutil.MirrorForwardX11IntoCLI(!req.Target.IsZero(), cliOpts, req.ForwardX11, req.ForwardX11Trusted, req.ForwardX11Timeout, req.XAuthLocation)
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx,
		req.RequestTTY,
		req.Target,
		req.TargetSpec,
		cliOpts,
		req.ExplicitOrigin,
		req.ExplicitAuth,
		req.AllowDNSResolve,
		req.AllowAdHocRules,
		sessionRememberInput{
			mode: req.RememberMode, allowNonInteractive: req.RememberAllowNonInteractive, alias: req.RememberAlias, approver: req.Approver, stream: req.OperationStream,
			extraSecretRef: req.PasswordRef, privPolicy: req.PrivilegePolicy, useNodePrivDefault: req.UseNodePrivilegeDefault, privPromptMode: req.PromptMode,
		})
	if err != nil {
		return out, err
	}
	defer func() { cleanup(err == nil) }()
	faOpt, iaOpt := engineutil.ResolveSessionAgentOverrides(resolved.Policy(), req.ForwardAgent, req.IdentityAgent)
	fx11Opt, fx11TrOpt, fx11ToOpt, xauthOpt := engineutil.ResolveSessionX11Overrides(resolved.Policy(), req.ForwardX11, req.ForwardX11Trusted, req.ForwardX11Timeout, req.XAuthLocation)
	effPrivPol := inventory.ResolveNodeOrAutoPrivilegePolicy(req.PrivilegePolicy, req.UseNodePrivilegeDefault, resolved.Privilege())
	passRef := req.PasswordRef
	if isActivePrivilegePolicy(effPrivPol) {
		passRef = ports.ResolveEffectivePrivilegePasswordRef(req.PasswordRef, req.PromptMode, resolved.PrivilegePasswordRef())
	}
	escOpt, escHelp := resolveSessionEscapeChar(resolved, req.EscapeChar, req.EscapeHelpText)
	return mapRes(e.session.Interactive(runCtx, ucsess.InteractiveRequest{
		Plan: resolved.Plan(), NodeID: resolved.NodeID(), NodeExecution: resolved.NodeExecution(), Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr,
		RequestTTY: ttyMode, Term: req.Term, EscapeChar: escOpt, EscapeHelpText: escHelp,
		ForwardAgent: faOpt, IdentityAgent: iaOpt, ExplicitForwardAgent: req.ExplicitForwardAgent,
		ForwardX11: fx11Opt, ForwardX11Trusted: fx11TrOpt, ForwardX11Timeout: fx11ToOpt, XAuthLocation: xauthOpt, ExplicitForwardX11: req.ExplicitForwardX11,
		PrivilegePolicy: effPrivPol, PrivilegeTargetUser: req.PrivilegeTargetUser,
		PasswordRef: passRef, PromptMode: req.PromptMode, PrivilegeTimeout: req.PrivilegeTimeout,
		Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
	}))
}

func (f *SessionFacade) RunStdioForward(ctx context.Context, req StdioForwardRequest) (res execution.ExecutionOutcome, err error) {
	defer closeStreamIfNonNil(req.OperationStream)
	e := f.engine()
	runCtx, cleanup, _, resolved, out, err := e.prepareSSHSession(ctx,
		RequestTTYUnset,
		req.Target,
		req.TargetSpec,
		req.CLIOptions,
		algebraic.None[option.OriginKind](),
		nil,
		req.AllowDNSResolve,
		req.AllowAdHocRules,
		sessionRememberInput{
			mode: req.RememberMode, allowNonInteractive: req.RememberAllowNonInteractive, alias: req.RememberAlias, approver: req.Approver, stream: req.OperationStream,
		})
	if err != nil {
		return out, err
	}
	defer func() { cleanup(err == nil) }()
	return mapRes(e.session.RunStdioForward(runCtx, ucsess.StdioForwardRequest{
		Plan: resolved.Plan(), TargetTemplate: req.TargetTemplate, NodeID: resolved.NodeID(),
		Stdin: req.Stdin, Stdout: req.Stdout, Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
	}))
}

func (f *SessionFacade) RunSubsystem(ctx context.Context, req SubsystemRequest) (res execution.ExecutionOutcome, err error) {
	defer closeStreamIfNonNil(req.OperationStream)
	e := f.engine()
	cliOpts := engineutil.MirrorForwardAgentIntoCLI(!req.Target.IsZero(), req.CLIOptions, req.ForwardAgent)
	runCtx, cleanup, ttyMode, resolved, out, err := e.prepareSSHSession(ctx,
		req.RequestTTY,
		req.Target,
		req.TargetSpec,
		cliOpts,
		algebraic.None[option.OriginKind](),
		nil,
		req.AllowDNSResolve,
		req.AllowAdHocRules,
		sessionRememberInput{
			mode: req.RememberMode, allowNonInteractive: req.RememberAllowNonInteractive, alias: req.RememberAlias, approver: req.Approver, stream: req.OperationStream,
		})
	if err != nil {
		return out, err
	}
	defer func() { cleanup(err == nil) }()
	faOpt, iaOpt := engineutil.ResolveSessionAgentOverrides(resolved.Policy(), req.ForwardAgent, req.IdentityAgent)
	escOpt, escHelp := resolveSessionEscapeChar(resolved, req.EscapeChar, req.EscapeHelpText)
	return mapRes(e.session.RunSubsystem(runCtx, ucsess.SubsystemRequest{
		Plan: resolved.Plan(), Subsystem: req.Subsystem, NodeID: resolved.NodeID(), Term: req.Term, ExtraEnv: req.ExtraEnv,
		Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr, RequestTTY: ttyMode,
		EscapeChar: escOpt, EscapeHelpText: escHelp,
		ForwardAgent: faOpt, IdentityAgent: iaOpt, ExplicitForwardAgent: req.ExplicitForwardAgent,
		Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
	}))
}

func (f *SessionFacade) ExecuteLocalCommand(ctx context.Context, req LocalCommandRequest) (ProcessResult, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (ProcessResult, error) {
		if !req.ExplicitCLI {
			return algebraic.Zero[ProcessResult](), domi18n.EF(
				ErrInvalidRequest,
				domi18n.KeyCommonStateForbidden,
				domi18n.Str("action", "execute_local_command"),
				domi18n.Str("state", "non_cli_path"),
			)
		}
		resolved, err := e.resolveTargetInput(c, req.TargetInput)
		if err != nil {
			return algebraic.Zero[ProcessResult](), err
		}
		return e.session.ExecuteLocalCommand(c, ucsess.LocalCommandRequest{
			ExplicitCLI: req.ExplicitCLI, Plan: resolved.Plan(), Policy: req.Policy.OrElse(resolved.Policy()),
			NodeID: resolved.NodeID(), TunnelDevice: req.TunnelDevice, OnAuthorized: req.OnAuthorized,
			ResolveExecPath: req.ResolveExecPath, Timeout: req.Timeout, MaxOutputBytes: req.MaxOutputBytes,
			Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
		})
	})
}

func (f *SessionFacade) ExecLocalCommandInShell(ctx context.Context, req LocalShellCommandRequest) (ProcessResult, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (ProcessResult, error) {
		if e.isMCPSandboxRestricted() {
			return algebraic.Zero[ProcessResult](), domi18n.EF(ErrAuthorizationDenied, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "exec_local_shell_command"))
		}
		return e.session.ExecLocalCommandInShell(c, req)
	})
}

func (f *SessionFacade) RunLocalShellCommand(ctx context.Context, req InteractiveLocalShellCommandRequest) (execution.ExitStatus, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (execution.ExitStatus, error) {
		if e.isMCPSandboxRestricted() {
			return nil, domi18n.EF(ErrAuthorizationDenied, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "run_local_shell_command"))
		}
		return e.session.RunLocalShellCommand(c, req)
	})
}

func (f *SessionFacade) RunInteractiveLocalShell(ctx context.Context, req InteractiveLocalShellRequest) (execution.ExitStatus, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (execution.ExitStatus, error) {
		if e.isMCPSandboxRestricted() {
			return nil, domi18n.EF(ErrAuthorizationDenied, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "run_interactive_local_shell"))
		}
		return e.session.RunInteractiveLocalShell(c, req)
	})
}

type sessionRememberInput struct {
	mode                algebraic.Option[inventory.RememberPromptedMode]
	allowNonInteractive bool
	alias               string
	approver            ports.ApprovalPort
	stream              *events.OperationStream
	extraSecretRef      algebraic.Option[secret.Ref]
	privPolicy          algebraic.Option[inventory.PrivilegePolicy]
	useNodePrivDefault  bool
	privPromptMode      ports.PrivilegePromptMode
	skipVaultUnlock     bool
}

func (e *Engine) prepareSSHSession(
	ctx context.Context,
	reqTTY RequestTTYMode,
	pre ResolvedTarget,
	spec string,
	cliOpts option.OptionLayer,
	origin algebraic.Option[option.OriginKind],
	auth inventory.AuthMethod,
	allowDNS, allowAdHocRules bool,
	rem sessionRememberInput,
) (context.Context, func(bool), ucsess.RequestTTYMode, ResolvedTarget, execution.ExecutionOutcome, error) {
	zr := algebraic.Zero[ResolvedTarget]()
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
	if !rem.skipVaultUnlock {
		extraRef := engineutil.ResolveSessionPrivilegeUnlockRef(resolved, rem.privPolicy, rem.useNodePrivDefault, rem.extraSecretRef, rem.privPromptMode)
		if uErr := e.ensureTargetVaultsUnlockedInteractive(runCtx, resolved, true, rem.approver, extraRef); uErr != nil {
			cleanup()
			uErr = mapEngineError(uErr)
			return nil, nil, ucsess.RequestTTYUnset, zr, notStartedOutcome(execution.StartPhaseValidate, "vault_unlock_failed", uErr), uErr
		}
	}
	remCtx, remFinish, remErr := e.remember.BeginOp(runCtx, assembly.RememberOpSpec{
		Resolved:            resolved,
		CLIOptions:          cliOpts,
		ModeOverride:        rem.mode,
		AllowNonInteractive: rem.allowNonInteractive,
		Alias:               rem.alias,
		Approver:            rem.approver,
		Stream:              rem.stream,
	})
	if remErr != nil {
		cleanup()
		return nil, nil, ucsess.RequestTTYUnset, zr, notStartedOutcome(execution.StartPhaseValidate, "invalid_remember_options", remErr), remErr
	}
	return remCtx, func(ok bool) { remFinish(ok); cleanup() }, ttyMode, resolved, nil, nil
}

func (f *SessionFacade) RunSSH(ctx context.Context, req RunSSHRequest) (execution.ExecutionOutcome, error) {
	if req.CommandPlan.IsSome() || req.CommandIntent.IsSome() || req.Command != "" || len(req.CommandArgs) > 0 {
		return f.Exec(ctx, req)
	}
	return f.InteractiveSSH(ctx, InteractiveSSHRequest{
		Target: req.Target, TargetSpec: req.TargetSpec, CLIOptions: req.CLIOptions,
		AllowDNSResolve: req.AllowDNSResolve, AllowAdHocRules: req.AllowAdHocRules,
		ExplicitOrigin: req.ExplicitOrigin, ExplicitAuth: req.ExplicitAuth,
		Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr, RequestTTY: req.RequestTTY, Term: req.Term,
		EscapeChar: req.EscapeChar, EscapeHelpText: req.EscapeHelpText,
		ForwardAgent: req.ForwardAgent, IdentityAgent: req.IdentityAgent, ExplicitForwardAgent: req.ExplicitForwardAgent,
		ForwardX11: req.ForwardX11, ForwardX11Trusted: req.ForwardX11Trusted,
		ForwardX11Timeout: req.ForwardX11Timeout, XAuthLocation: req.XAuthLocation, ExplicitForwardX11: req.ExplicitForwardX11,
		Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
		RememberMode: req.RememberMode, RememberAllowNonInteractive: req.RememberAllowNonInteractive, RememberAlias: req.RememberAlias,
	})
}
func (e *Engine) resolveTargetForSession(
	ctx context.Context,
	preResolved ResolvedTarget,
	targetSpec string,
	cliOpts option.OptionLayer,
	explicitOrigin algebraic.Option[option.OriginKind],
	explicitAuth inventory.AuthMethod,
	allowDNS, allowAdHocRules bool,
) (ResolvedTarget, error) {
	hasPre, hasSpec := !preResolved.IsZero(), strings.TrimSpace(targetSpec) != ""
	if hasPre == hasSpec {
		return algebraic.Zero[ResolvedTarget](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "Target, TargetSpec"))
	}
	if hasPre {
		if !preResolved.IsValid() || !cliOpts.IsUnset() || explicitOrigin.IsSome() || explicitAuth != nil {
			return algebraic.Zero[ResolvedTarget](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Target"))
		}
		return preResolved, nil
	}
	return e.inventory.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: targetSpec, CLIOptions: cliOpts, ExplicitOrigin: explicitOrigin, ExplicitAuth: explicitAuth,
		AllowDNSResolve: allowDNS, AllowAdHocRules: allowAdHocRules,
	})
}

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
