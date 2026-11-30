package cmdssh

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
)

type tunnelArgs = sshfmt.TunnelArgs

func parseTunnelArgs(args []string) (tunnelArgs, error) {
	return sshfmt.ParseTunnelArgs(args)
}

// RunTunnel 执行 `xops tunnel`（别名 `forward`），支持 start / local / remote / dynamic / tun 及 OpenSSH -L/-R/-D/-w 风格。
func RunTunnel(ctx context.Context, rt *clikit.Runtime, args []string) int {
	prefix, rest, err := clikit.ConsumeSubcommandPrefix(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(prefix.JSON || clikit.HasJSONFlagForCommand("tunnel", args)), err)
	}
	rt = rt.WithPrefix(prefix)
	if prefix.ShowHelp || len(rest) == 0 || rest[0] == "help" {
		_, _ = io.WriteString(rt.Stdout, TunnelHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	parsed, err := parseTunnelArgs(rest)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("tunnel", rest)), err)
	}
	if parsed.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, TunnelHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.Common.JSON)
	initOpts := rt.EffectiveInitOptions(parsed.Common.ConfigFile, parsed.Common.Policy)
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.Diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, runner clikit.SessionRunner) int {
		return runTunnelWithRunner(ctx, scopedRT, runner, parsed, jsonOut, nil)
	})
}

func runTunnelWithRunner(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	parsed tunnelArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) (exitCode int) {
	client, err := requireSSHClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	launch, failCode, err := prepareTunnelLaunchContext(ctx, client, parsed, resolveFn)
	if err != nil {
		return rt.Fail(failCode, jsonOut, err)
	}
	infos, err := startForwardsWithBindOptions(ctx, client, launch.rc, launch.forwards, launch.bindOpts)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	defer func() { sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, infos), &exitCode) }()
	sshfmt.AnnounceActiveSession(rt, jsonOut, parsed.Target, infos, nil)
	if err := waitForwards(ctx, infos, nil); err != nil {
		return sshfmt.FailAfterAnnounce(rt, jsonOut, err)
	}
	return clikit.ExitOK
}
