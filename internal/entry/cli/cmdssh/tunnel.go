package cmdssh

import (
	"context"
	"io"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
)

type tunnelArgs = sshfmt.TunnelArgs

func parseTunnelArgs(args []string) (tunnelArgs, error) {
	return sshfmt.ParseTunnelArgs(args)
}

func RunTunnel(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := parseTunnelArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.Tunnel(), args), err)
	}
	rt = rt.WithCommon(parsed.Common)
	if parsed.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, TunnelHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(parsed.Common)
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.Common)
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.Diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, clients clikit.EngineClients) int {
		return runTunnelWithClients(ctx, scopedRT, clients, parsed, jsonOut, nil)
	})
}

func runTunnelWithClients(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	parsed tunnelArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) (exitCode int) {
	client, err := clikit.RequireCap[tunnelClient](clients.Session, "TunnelClient")
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	launch, failCode, err := prepareTunnelLaunchContext(ctx, clients, parsed, resolveFn)
	if err != nil {
		return rt.Fail(failCode, jsonOut, err)
	}
	clikit.RememberCallOptionsForRuntime(rt, parsed.Remember).ApplyToCallOptions(&launch.rc.CallOptions)
	infos, err := startForwardsWithBindOptions(ctx, client, launch.rc, launch.forwards, launch.bindOpts)
	if err != nil {
		if !jsonOut && sshfmt.IsUserCanceledError(err) {
			rt.WriteErr(rt.Loc().T(domi18n.KeyCommonCanceled))
			return sshfmt.ExitInterrupted
		}
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	defer func() { sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, infos), &exitCode) }()
	sshfmt.AnnounceActiveSession(rt, jsonOut, parsed.Target, infos, nil)
	if err := waitForwards(ctx, infos, nil); err != nil {
		return sshfmt.FailAfterAnnounce(rt, jsonOut, err)
	}
	return clikit.ExitOK
}
