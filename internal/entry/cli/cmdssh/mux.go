package cmdssh

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/sshlaunch"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type muxArgs = sshfmt.MuxArgs

func RunMux(ctx context.Context, rt *clikit.Runtime, args []string) int {
	d := rt.PrepareSubcommand("mux", args, MuxHelpText)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	parsed, err := sshfmt.ParseMuxArgs(sub, rest)
	if err != nil {
		errSpec := clispec.Mux()
		if leafSpec, ok := clispec.MuxSubcommand(sub); ok {
			errSpec = leafSpec
		}
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(errSpec, rest), err)
	}
	rt = rt.WithCommon(parsed.Common)
	if parsed.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, MuxHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(parsed.Common)
	if parsed.Sub == "daemon" {
		return runMuxDaemon(ctx, rt, parsed, jsonOut)
	}
	if parsed.Sub == "start" && parsed.Daemon {
		return runMuxStartBackground(ctx, rt, parsed, jsonOut)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.Common)
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.Diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[muxClient](clients.Session, "MuxClient")
		if err != nil {
			return scopedRT.Fail(clikit.ExitSSHError, jsonOut, err)
		}
		return dispatchMuxAction(ctx, scopedRT, clients, client, parsed, jsonOut)
	})
}

func runMuxStartBackground(ctx context.Context, rt *clikit.Runtime, parsed muxArgs, jsonOut bool) int {
	if rt.Hooks.SpawnDetachedMux == nil {
		return runMuxDaemon(ctx, rt, parsed, jsonOut)
	}
	sockOpt, err := sshfmt.ParseOptionalControlSocket(parsed.SocketPath)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	if failCode := sshfmt.ValidateControlSocketPathLen(rt, jsonOut, parsed.Target, sockOpt, parsed.CLIOpts); failCode != clikit.ExitOK {
		return failCode
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.Common)
	initOpts.Quiet = parsed.Diag.Quiet
	res, err := rt.Hooks.SpawnDetachedMux(ctx, clikit.DetachedMuxSpawnRequest{
		InitOptions:        initOpts,
		Locale:             rt.EffectiveLocale(),
		TargetSpec:         parsed.Target,
		CLIOptions:         parsed.CLIOpts,
		Forwards:           parsed.Forwards,
		SocketPath:         sockOpt,
		NoCommand:          true,
		ExplicitForwardX11: parsed.ExplicitForwardX11,
		BatchMode:          parsed.CLIOpts.BatchMode().OrElse(false),
		VerboseLevel:       parsed.Diag.Verbosity,
		Stdin:              rt.Stdin,
		Stdout:             rt.Stdout,
		Stderr:             rt.Stderr,
	})
	if err != nil {
		return sshfmt.FailMuxError(rt, jsonOut, parsed.Target, err)
	}
	return sshfmt.RenderDetachedMuxResult(rt, jsonOut, parsed.Target, res)
}

func runMuxDaemon(ctx context.Context, rt *clikit.Runtime, parsed muxArgs, jsonOut bool) int {
	if rt.Hooks.RunMuxDaemon == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "RunMuxDaemon")))
	}
	sockOpt, err := sshfmt.ParseOptionalControlSocket(parsed.SocketPath)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	if parsed.DetachedHandshake == "" {
		if failCode := sshfmt.ValidateControlSocketPathLen(rt, jsonOut, parsed.Target, sockOpt, parsed.CLIOpts); failCode != clikit.ExitOK {
			return failCode
		}
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.Common)
	initOpts.Quiet = parsed.Diag.Quiet
	req := clikit.MuxDaemonStartRequest{
		InitOptions:             initOpts,
		Locale:                  rt.EffectiveLocale(),
		TargetSpec:              parsed.Target,
		CLIOptions:              parsed.CLIOpts,
		Forwards:                parsed.Forwards,
		SocketPath:              sockOpt,
		DetachedHandshakeSocket: parsed.DetachedHandshake,
		NoCommand:               true,
		ExplicitForwardX11:      parsed.ExplicitForwardX11,
		Stdin:                   rt.Stdin,
		Stdout:                  rt.Stdout,
		Stderr:                  rt.Stderr,
	}
	if err := rt.Hooks.RunMuxDaemon(ctx, req); err != nil {
		if parsed.DetachedHandshake != "" {
			return clikit.ExitSSHError
		}
		return sshfmt.FailMuxError(rt, jsonOut, parsed.Target, err)
	}
	return clikit.ExitOK
}

func dispatchMuxAction(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, client muxClient, parsed muxArgs, jsonOut bool) int {
	rc := engine.RemoteCall{
		TargetInput: engine.TargetInput{
			TargetSpec:      parsed.Target,
			CLIOptions:      parsed.CLIOpts,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		},
	}
	sockOpt, err := sshfmt.ParseOptionalControlSocket(parsed.SocketPath)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	if failCode := sshfmt.ValidateControlSocketPathLen(rt, jsonOut, parsed.Target, sockOpt, parsed.CLIOpts); failCode != clikit.ExitOK {
		return failCode
	}
	if parsed.Sub == "start" {
		return runMuxStartForeground(ctx, rt, clients, client, rc, parsed, jsonOut)
	}
	act, err := sshfmt.MuxSubcommandToAction(parsed.Sub)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := engine.MuxControlRequest{RemoteCall: rc, SocketPath: sockOpt, Action: act}
	resolver, _ := clikit.OptionalCap[targetResolverClient](clients.Session)
	return dispatchMuxControlRequest(ctx, rt, client, resolver, req, parsed.Forwards, parsed.CLIOpts, parsed.Sub, jsonOut, true)
}

func runMuxStartForeground(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, client muxClient, rc engine.RemoteCall, parsed muxArgs, jsonOut bool) (exitCode int) {
	resolved, pol, err := sshlaunch.ResolveTargetPolicy(ctx, clients.Session, parsed.Target, parsed.CLIOpts)
	if err != nil {
		return sshfmt.FailMuxError(rt, jsonOut, parsed.Target, err)
	}
	clearAll := parsed.CLIOpts.ClearAllForwardings().OrElse(false)
	if pol.IsValid() {
		clearAll = pol.ClearAllForwardings()
	}
	bindOpts, err := sshlaunch.BuildForwardBindOptions(pol, parsed.CLIOpts)
	if err != nil {
		return sshfmt.FailMuxError(rt, jsonOut, parsed.Target, err)
	}
	forwards := sshlaunch.FilterForwardsByClearAll(parsed.Forwards, clearAll)
	var tunnel tunnelClient
	if len(forwards) > 0 {
		if tunnel, err = clikit.RequireCap[tunnelClient](clients.Session, "TunnelClient"); err != nil {
			return sshfmt.FailMuxError(rt, jsonOut, parsed.Target, err)
		}
	}
	launchRC := sshlaunch.BuildPreResolvedRemoteCall(resolved, parsed.Target, parsed.CLIOpts, rc.CallOptions)
	cm, err := sshlaunch.StartControlMaster(ctx, client, engine.ControlMasterRequest{
		RemoteCall:         launchRC,
		ExplicitForwardX11: parsed.ExplicitForwardX11,
		ForwardBindOptions: bindOpts,
	})
	if err != nil {
		return sshfmt.FailMuxError(rt, jsonOut, parsed.Target, err)
	}
	defer func() { sshfmt.ReportCleanupError(rt, stopControlMaster(ctx, client, cm), &exitCode) }()
	var infos []engine.ForwardInfo
	if len(forwards) > 0 {
		infos, err = startForwardsWithBindOptions(ctx, tunnel, launchRC, forwards, bindOpts)
		if err != nil {
			return sshfmt.FailMuxError(rt, jsonOut, parsed.Target, err)
		}
		defer func() { sshfmt.ReportCleanupError(rt, stopForwards(ctx, tunnel, infos), &exitCode) }()
	}
	sshfmt.AnnounceActiveSession(rt, jsonOut, parsed.Target, infos, &cm)
	if err := waitForwards(ctx, infos, &cm); err != nil {
		return sshfmt.FailAfterAnnounce(rt, jsonOut, err)
	}
	return clikit.ExitOK
}
