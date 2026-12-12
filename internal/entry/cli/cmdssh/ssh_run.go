package cmdssh

import (
	"bytes"
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/sshlaunch"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type stdioForwardClient interface {
	RunStdioForward(ctx context.Context, req engine.StdioForwardRequest) (execution.ExecutionOutcome, error)
}

var _ stdioForwardClient = (*engine.SessionFacade)(nil)

func RunSSH(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := ParseSSHArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.SSH(), args), err)
	}
	rt = rt.WithCommon(parsed.Common)
	if parsed.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, SSHHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(parsed.Common)
	if jsonOut && sshfmt.HasExplicitSSHJSONTTYConflict(parsed) {
		return rt.Fail(clikit.ExitUsage, true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "ssh")))
	}
	if parsed.Background {
		return runSSHBackground(ctx, rt, parsed, parsed.CLIOptions.BatchMode().OrElse(false), jsonOut)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.Common)
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.Diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, clients clikit.EngineClients) int {
		return dispatchSSHClients(ctx, scopedRT, clients, parsed, jsonOut)
	})
}

func dispatchSSHClients(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, parsed SSHCommandArgs, jsonOut bool) int {
	return dispatchSSHClientsWith(ctx, rt, clients, parsed, jsonOut, nil)
}

func dispatchSSHClientsWith(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	parsed SSHCommandArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) int {
	if parsed.DumpConfig {
		return runSSHConfigDump(ctx, rt, clients, parsed, jsonOut, resolveFn)
	}
	if parsed.StdioForward != "" {
		return runSSHStdioForward(ctx, rt, clients, parsed, jsonOut)
	}
	if parsed.MuxAction.IsValid() {
		return runSSHMuxControl(ctx, rt, clients, parsed, jsonOut)
	}
	return runSSHActivated(ctx, rt, clients, parsed, jsonOut, resolveFn)
}

func runSSHConfigDump(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	parsed SSHCommandArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) int {
	if resolveFn == nil {
		resolver, err := clikit.RequireCap[targetResolverClient](clients.Session, "TargetResolverClient")
		if err != nil {
			return rt.Fail(clikit.ExitSSHError, jsonOut, err)
		}
		resolveFn = resolveViaTargetResolver(resolver)
	}
	cliOpts, err := sshfmt.MergeSSHConfigDumpCLIOptions(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	resolved, _, err := resolveFn(ctx, engine.ResolveTargetRequest{
		Target:          parsed.TargetSpec,
		CLIOptions:      cliOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	})
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	if !resolved.IsValid() {
		return rt.Fail(clikit.ExitSSHError, jsonOut, domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "resolved_target")))
	}
	return sshfmt.RenderSSHConfigDump(rt, resolved, jsonOut)
}

func runSSHStdioForward(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, parsed SSHCommandArgs, jsonOut bool) int {
	compat, err := clikit.RequireCap[stdioForwardClient](clients.Session, "SSHExecClient")
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	var outBuf bytes.Buffer
	stdout := rt.Stdout
	if jsonOut {
		stdout = &outBuf
	}
	remCall := clikit.RememberCallOptionsForRuntime(rt, parsed.Remember)
	outcome, runErr := compat.RunStdioForward(ctx, engine.StdioForwardRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec:      parsed.TargetSpec,
				CLIOptions:      parsed.CLIOptions,
				AllowDNSResolve: true,
				AllowAdHocRules: true,
			},
			CallOptions: remCall.CallOptions(),
		},
		TargetTemplate: parsed.StdioForward,
		Stdin:          rt.Stdin,
		Stdout:         stdout,
	})
	if runErr != nil && outcome == nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, runErr)
	}
	return sshfmt.FinishExecOutcome(rt, outcome, runErr, outBuf.String(), "", jsonOut)
}

func runSSHActivated(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	parsed SSHCommandArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) (exitCode int) {
	if err := requireSSHActivationClients(clients, parsed); err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	launch, failCode, err := prepareSSHLaunchContext(ctx, clients, parsed, jsonOut, resolveFn)
	if err != nil {
		return rt.Fail(failCode, jsonOut, err)
	}
	clikit.RememberCallOptionsForRuntime(rt, parsed.Remember).ApplyToCallOptions(&launch.rc.CallOptions)
	if launch.hasPolicy && launch.sshPlan.ForkAfterAuth() {
		return runSSHBackground(ctx, rt, parsed, launch.policy.BatchMode(), jsonOut)
	}
	var res sshActiveResources
	tunnel, _ := clikit.OptionalCap[tunnelClient](clients.Session)
	mux, _ := clikit.OptionalCap[muxClient](clients.Session)
	defer res.cleanup(ctx, rt, tunnel, mux, &exitCode)
	if err := activateSSHResources(ctx, rt, clients, launch, parsed, &res); err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	if parsed.NoCommand {
		return waitActiveSSHSession(ctx, rt, jsonOut, parsed.TargetSpec, res.allForwards(), res.masterPtr)
	}
	if launch.hasPolicy && launch.sshPlan.SessionType() == option.SessionTypeNone && len(parsed.CommandArgs) == 0 {
		allForwards := res.allForwards()
		if len(allForwards) > 0 || res.masterPtr != nil {
			return waitActiveSSHSession(ctx, rt, jsonOut, parsed.TargetSpec, allForwards, res.masterPtr)
		}
	}
	return runLaunchedSSHSession(ctx, rt, clients, launch, parsed, res.ranLocalCmd, jsonOut)
}

func runLaunchedSSHSession(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
	ranLocalCmd, jsonOut bool,
) int {
	var outBuf, errBuf bytes.Buffer
	stdout, stderr := rt.Stdout, rt.Stderr
	if jsonOut {
		stdout, stderr = &outBuf, &errBuf
	}
	isSub := parsed.Subsystem || (launch.hasPolicy && launch.sshPlan.SessionType() == option.SessionTypeSubsystem)
	subsystem, cmdArgs := sshfmt.SplitSubsystemArgs(isSub, parsed.CommandArgs)

	var (
		polOpt algebraic.Option[option.EffectivePolicy]
		escOpt algebraic.Option[option.EscapeCharSpec]
	)
	if launch.hasPolicy {
		polOpt = algebraic.Some(launch.policy)
		escOpt = algebraic.Some(launch.sshPlan.EscapeChar())
	}
	priv := clikit.ToSessionPrivilegeFields(parsed.Privilege)
	outcome, runErr := sshlaunch.RunExplicitSession(ctx, clients.SSHLaunchTarget(), sshlaunch.ExplicitSessionInput{
		RemoteCall:                  launch.rc,
		Policy:                      polOpt,
		EffectiveEscapeChar:         escOpt,
		Subsystem:                   subsystem,
		CommandArgs:                 cmdArgs,
		Stdin:                       rt.Stdin,
		Stdout:                      stdout,
		Stderr:                      stderr,
		RequestTTY:                  parsed.RequestTTY,
		ExplicitForwardAgent:        parsed.ExplicitForwardAgent,
		ExplicitForwardX11:          parsed.ExplicitForwardX11,
		ExecutePostAuthLocalCommand: needsLocalCommand(launch) && !ranLocalCmd,
		PrivilegePolicy:             priv.Policy,
		UseNodePrivilegeDefault:     priv.UseNodeDefault,
		PrivilegeTargetUser:         priv.TargetUser,
		PasswordRef:                 priv.PasswordRef,
		PromptMode:                  priv.PromptMode,
		PrivilegeTimeout:            priv.Timeout,
		Localizer:                   rt.Loc(),
	})
	return sshfmt.FinishExecOutcome(rt, outcome, runErr, outBuf.String(), errBuf.String(), jsonOut)
}

func waitActiveSSHSession(
	ctx context.Context,
	rt *clikit.Runtime,
	jsonOut bool,
	targetSpec string,
	forwards []engine.ForwardInfo,
	masterPtr *engine.ControlMasterInfo,
) int {
	sshfmt.AnnounceActiveSession(rt, jsonOut, targetSpec, forwards, masterPtr)
	if err := waitForwards(ctx, forwards, masterPtr); err != nil {
		return sshfmt.FailAfterAnnounce(rt, jsonOut, err)
	}
	return clikit.ExitOK
}
