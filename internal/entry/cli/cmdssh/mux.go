package cmdssh

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type muxArgs = sshfmt.MuxArgs

// RunMux 执行 `xops mux` 子命令族：start / check(status) / info(conninfo) / channels / forward / cancel / exit / stop / proxy / daemon。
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
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.Diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, runner clikit.SessionRunner) int {
		client, err := requireSSHClient(runner)
		if err != nil {
			return scopedRT.Fail(clikit.ExitSSHError, jsonOut, err)
		}
		return dispatchMuxAction(ctx, scopedRT, runner, client, parsed, jsonOut)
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
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.Common)
	initOpts.Quiet = parsed.Diag.Quiet
	res, err := rt.Hooks.SpawnDetachedMux(ctx, clikit.DetachedMuxSpawnRequest{
		InitOptions:  initOpts,
		Locale:       rt.EffectiveLocale(),
		TargetSpec:   parsed.Target,
		CLIOptions:   parsed.CLIOpts,
		Forwards:     parsed.Forwards,
		SocketPath:   sockOpt,
		NoCommand:    true,
		BatchMode:    parsed.CLIOpts.BatchMode().OrElse(false),
		VerboseLevel: parsed.Diag.Verbosity,
		Stdin:        rt.Stdin,
		Stdout:       rt.Stdout,
		Stderr:       rt.Stderr,
	})
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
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
		Stdin:                   rt.Stdin,
		Stdout:                  rt.Stdout,
		Stderr:                  rt.Stderr,
	}
	if err := rt.Hooks.RunMuxDaemon(ctx, req); err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	return clikit.ExitOK
}

func dispatchMuxAction(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, client clikit.SSHClient, parsed muxArgs, jsonOut bool) int {
	rc := engine.RemoteCall{
		TargetInput: engine.TargetInput{
			TargetSpec:      parsed.Target,
			CLIOptions:      parsed.CLIOpts,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		},
	}
	if parsed.Sub == "start" {
		return runMuxStartForeground(ctx, rt, client, rc, parsed, jsonOut)
	}
	sockOpt, err := sshfmt.ParseOptionalControlSocket(parsed.SocketPath)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	act, err := sshfmt.MuxSubcommandToAction(parsed.Sub)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := engine.MuxControlRequest{RemoteCall: rc, SocketPath: sockOpt, Action: act}
	return dispatchMuxControlRequest(ctx, rt, runner, client, req, parsed.Forwards, parsed.CLIOpts, parsed.Sub, jsonOut)
}

func runMuxStartForeground(ctx context.Context, rt *clikit.Runtime, client clikit.SSHClient, rc engine.RemoteCall, parsed muxArgs, jsonOut bool) (exitCode int) {
	cm, err := client.StartControlMaster(ctx, engine.ControlMasterRequest{RemoteCall: rc})
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	defer func() { sshfmt.ReportCleanupError(rt, stopControlMaster(ctx, client, cm), &exitCode) }()
	infos, err := startForwards(ctx, client, rc, parsed.Forwards)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	defer func() { sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, infos), &exitCode) }()
	sshfmt.AnnounceActiveSession(rt, jsonOut, parsed.Target, infos, &cm)
	if err := waitForwards(ctx, infos, &cm); err != nil {
		return sshfmt.FailAfterAnnounce(rt, jsonOut, err)
	}
	return clikit.ExitOK
}
