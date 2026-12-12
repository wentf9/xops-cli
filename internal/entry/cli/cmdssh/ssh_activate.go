package cmdssh

import (
	"context"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/sshlaunch"
)

type sshActiveResources struct {
	masterPtr      *engine.ControlMasterInfo
	policyForwards []engine.ForwardInfo
	cliForwards    []engine.ForwardInfo
	ranLocalCmd    bool
}

func (r *sshActiveResources) allForwards() []engine.ForwardInfo {
	if len(r.policyForwards) == 0 && len(r.cliForwards) == 0 {
		return nil
	}
	all := make([]engine.ForwardInfo, 0, len(r.policyForwards)+len(r.cliForwards))
	all = append(all, r.policyForwards...)
	all = append(all, r.cliForwards...)
	return all
}

func (r *sshActiveResources) cleanup(ctx context.Context, rt *clikit.Runtime, tunnel tunnelClient, mux muxClient, exitCode *int) {
	if tunnel != nil {
		sshfmt.ReportCleanupError(rt, stopForwards(ctx, tunnel, r.cliForwards), exitCode)
		sshfmt.ReportCleanupError(rt, stopForwards(ctx, tunnel, r.policyForwards), exitCode)
	}
	if r.masterPtr != nil && mux != nil {
		sshfmt.ReportCleanupError(rt, stopControlMaster(ctx, mux, *r.masterPtr), exitCode)
	}
}

func activateSSHResources(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
	res *sshActiveResources,
) error {
	mux, hasMux := clikit.OptionalCap[muxClient](clients.Session)
	autoSpawned, err := maybeAutoSpawnControlMaster(ctx, rt, mux, launch, parsed)
	if err != nil {
		return err
	}
	startupFn := func(authCtx context.Context) (string, error) {
		return startSSHMasterAndForwards(authCtx, rt, clients, launch, parsed, autoSpawned, res)
	}
	willStartMaster := parsed.MasterCount > 0 && hasMux
	hasAnyForward := len(launch.cliForwards) > 0 || len(launch.sshPlan.Forwards()) > 0

	if needsLocalCommand(launch) && (willStartMaster || hasAnyForward) {
		if compat, ok := clients.SSHLaunchTarget().(sshlaunch.LocalCommandClient); ok {
			procRes, ran, lcErr := sshlaunch.ExecuteWithLocalCommand(ctx, compat, launch.rc, launch.policy, startupFn)
			if lcErr != nil {
				return lcErr
			}
			res.ranLocalCmd = ran
			if ran {
				sshfmt.ReportLocalCommandResult(rt, procRes)
			}
			return nil
		}
	}
	_, err = startupFn(ctx)
	return err
}

func needsLocalCommand(launch sshLaunchContext) bool {
	return launch.hasPolicy && sshlaunch.NeedsLocalCommand(launch.policy)
}

func maybeAutoSpawnControlMaster(
	ctx context.Context,
	rt *clikit.Runtime,
	mux muxClient,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
) (bool, error) {
	if !launch.hasPolicy || !launch.sshPlan.AutoSpawnControlMaster() || rt.Hooks.SpawnDetachedMux == nil {
		return false, nil
	}
	sockOpt, err := sshfmt.ParseOptionalControlSocket(parsed.ControlSocket)
	if err != nil {
		return false, err
	}
	if mux != nil {
		probeReq := engine.MuxControlRequest{RemoteCall: launch.rc, SocketPath: sockOpt, Action: engine.MuxActionCheck}
		if resp, pErr := mux.ProbeMux(ctx, probeReq); pErr == nil && resp.Alive() {
			return true, nil
		}
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(clikit.CommonFlags{
		DNSServers: parsed.DNSServers,
		Policy:     parsed.Policy,
	})
	initOpts.Quiet = parsed.Diag.Quiet
	if _, err := rt.Hooks.SpawnDetachedMux(ctx, clikit.DetachedMuxSpawnRequest{
		InitOptions: initOpts, Locale: rt.EffectiveLocale(), TargetSpec: parsed.TargetSpec,
		CLIOptions: parsed.CLIOptions, SocketPath: sockOpt, NoCommand: true, MasterOnly: true,
		ExplicitForwardAgent: parsed.ExplicitForwardAgent, ExplicitForwardX11: parsed.ExplicitForwardX11, BatchMode: launch.policy.BatchMode(),
		VerboseLevel: parsed.Diag.Verbosity, Stdin: rt.Stdin, Stdout: rt.Stdout, Stderr: rt.Stderr,
	}); err != nil {
		return false, err
	}
	return true, nil
}

func startSSHMasterAndForwards(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
	autoSpawned bool,
	res *sshActiveResources,
) (string, error) {
	if mux, ok := clikit.OptionalCap[muxClient](clients.Session); !autoSpawned && parsed.MasterCount > 0 && ok {
		cm, err := sshlaunch.StartControlMaster(ctx, mux, engine.ControlMasterRequest{
			RemoteCall:           launch.rc,
			ExplicitForwardAgent: parsed.ExplicitForwardAgent,
			ExplicitForwardX11:   parsed.ExplicitForwardX11,
			ForwardBindOptions:   launch.bindOpts,
		})
		if err != nil {
			return "", err
		}
		res.masterPtr = &cm
	}
	pAct, err := activatePreparedPolicyForwards(ctx, rt, clients, launch)
	if err != nil {
		return "", err
	}
	res.policyForwards = pAct.started
	if tunnel, ok := clikit.OptionalCap[tunnelClient](clients.Session); ok && len(launch.cliForwards) > 0 {
		cliForwards, fErr := startForwardsWithBindOptions(ctx, tunnel, launch.rc, launch.cliForwards, launch.bindOpts)
		if fErr != nil {
			return "", fErr
		}
		res.cliForwards = cliForwards
	}
	if !autoSpawned && res.masterPtr == nil && len(res.policyForwards) == 0 && len(res.cliForwards) == 0 && pAct.firstFail != nil {
		return "", pAct.firstFail
	}
	return sshlaunch.FirstTUNDeviceName(res.policyForwards, res.cliForwards), nil
}

type policyForwardActivation struct {
	started   []engine.ForwardInfo
	firstFail error
}

func activatePreparedPolicyForwards(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	launch sshLaunchContext,
) (policyForwardActivation, error) {
	if !launch.hasPolicy || len(launch.sshPlan.Forwards()) == 0 {
		return policyForwardActivation{}, nil
	}
	policyClient, ok := clients.SSHLaunchTarget().(sshlaunch.PolicyForwardsClient)
	if !ok {
		return policyForwardActivation{}, nil
	}
	actRes, err := sshlaunch.ActivatePolicyForwards(ctx, policyClient, launch.rc, launch.policy)
	if err != nil {
		return policyForwardActivation{}, err
	}
	sshfmt.ReportPolicyForwardFailures(rt, actRes.Failed)
	return policyForwardActivation{started: actRes.Started, firstFail: actRes.FirstFailErr}, nil
}
