package cmdssh

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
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

func (r *sshActiveResources) cleanup(ctx context.Context, rt *clikit.Runtime, client clikit.SSHClient, exitCode *int) {
	if client == nil {
		return
	}
	sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, r.cliForwards), exitCode)
	sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, r.policyForwards), exitCode)
	if r.masterPtr != nil {
		sshfmt.ReportCleanupError(rt, stopControlMaster(ctx, client, *r.masterPtr), exitCode)
	}
}

// activateSSHResources 在显式 CLI ssh 路径上统一编排自动后台拉起 ControlMaster（ADR-019 D1）、
// ControlMaster/配置转发/CLI 转发/TUN 激活以及受控 LocalCommand（ADR-019 C2，严守 gate 包裹 pool.WithLease）。
func activateSSHResources(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	client clikit.SSHClient,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
	res *sshActiveResources,
) error {
	autoSpawned, err := maybeAutoSpawnControlMaster(ctx, rt, client, launch, parsed)
	if err != nil {
		return err
	}
	startupFn := func(authCtx context.Context) (string, error) {
		return startSSHMasterAndForwards(authCtx, rt, runner, client, launch, parsed, autoSpawned, res)
	}
	willStartMaster := parsed.MasterCount > 0 && client != nil
	hasAnyForward := len(launch.cliForwards) > 0 || len(launch.sshPlan.Forwards()) > 0

	if needsLocalCommand(launch) && (willStartMaster || hasAnyForward) {
		if compat, ok := runner.(clikit.SSHCompatClient); ok {
			procRes, lcErr := compat.ExecuteLocalCommand(ctx, engine.LocalCommandRequest{
				RemoteCall:   launch.rc,
				ExplicitCLI:  true,
				Policy:       algebraic.Some(launch.policy),
				OnAuthorized: startupFn,
			})
			if lcErr != nil {
				return lcErr
			}
			res.ranLocalCmd = true
			sshfmt.ReportLocalCommandResult(rt, procRes)
			return nil
		}
	}
	_, err = startupFn(ctx)
	return err
}

func needsLocalCommand(launch sshLaunchContext) bool {
	return launch.hasPolicy && launch.policy.PermitLocalCommand() && launch.policy.LocalCommand().IsSome()
}

func maybeAutoSpawnControlMaster(
	ctx context.Context,
	rt *clikit.Runtime,
	client clikit.SSHClient,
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
	if client != nil {
		probeReq := engine.MuxControlRequest{RemoteCall: launch.rc, SocketPath: sockOpt, Action: engine.MuxActionCheck}
		if resp, pErr := client.ProbeMux(ctx, probeReq); pErr == nil && resp.Alive() {
			return true, nil
		}
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(clikit.CommonFlags{
		ConfigFile: parsed.ConfigFile,
		DNSServers: parsed.DNSServers,
		Policy:     parsed.Policy,
	})
	initOpts.Quiet = parsed.Diag.Quiet
	if _, err := rt.Hooks.SpawnDetachedMux(ctx, clikit.DetachedMuxSpawnRequest{
		InitOptions: initOpts, Locale: rt.EffectiveLocale(), TargetSpec: parsed.TargetSpec,
		CLIOptions: parsed.CLIOptions, SocketPath: sockOpt, NoCommand: true, MasterOnly: true,
		ExplicitForwardAgent: parsed.ExplicitForwardAgent, BatchMode: launch.policy.BatchMode(),
		VerboseLevel: parsed.Diag.Verbosity, Stdin: rt.Stdin, Stdout: rt.Stdout, Stderr: rt.Stderr,
	}); err != nil {
		return false, err
	}
	return true, nil
}

func startSSHMasterAndForwards(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	client clikit.SSHClient,
	launch sshLaunchContext,
	parsed SSHCommandArgs,
	autoSpawned bool,
	res *sshActiveResources,
) (string, error) {
	if !autoSpawned && parsed.MasterCount > 0 && client != nil {
		cm, err := client.StartControlMaster(ctx, engine.ControlMasterRequest{
			RemoteCall:           launch.rc,
			ExplicitForwardAgent: parsed.ExplicitForwardAgent,
			ForwardBindOptions:   launch.bindOpts,
		})
		if err != nil {
			return "", err
		}
		res.masterPtr = &cm
	}
	pAct, err := activatePreparedPolicyForwards(ctx, rt, runner, launch)
	if err != nil {
		return "", err
	}
	res.policyForwards = pAct.started
	if client != nil && len(launch.cliForwards) > 0 {
		cliForwards, fErr := startForwardsWithBindOptions(ctx, client, launch.rc, launch.cliForwards, launch.bindOpts)
		if fErr != nil {
			return "", fErr
		}
		res.cliForwards = cliForwards
	}
	if !autoSpawned && res.masterPtr == nil && len(res.policyForwards) == 0 && len(res.cliForwards) == 0 && pAct.firstFail != nil {
		return "", pAct.firstFail
	}
	return firstTUNDeviceName(res.policyForwards, res.cliForwards), nil
}

type policyForwardActivation struct {
	started   []engine.ForwardInfo
	firstFail error
}

func activatePreparedPolicyForwards(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	launch sshLaunchContext,
) (policyForwardActivation, error) {
	if !launch.hasPolicy || len(launch.sshPlan.Forwards()) == 0 {
		return policyForwardActivation{}, nil
	}
	policyClient, ok := runner.(clikit.SSHPolicyClient)
	if !ok {
		return policyForwardActivation{}, nil
	}
	actRes, err := policyClient.ActivateSSHPolicyForwards(ctx, engine.ActivateSSHForwardsRequest{
		RemoteCall:  launch.rc,
		ExplicitCLI: true,
		Policy:      algebraic.Some(launch.policy),
	})
	if err != nil {
		return policyForwardActivation{}, err
	}
	failed := actRes.Failed()
	sshfmt.ReportPolicyForwardFailures(rt, failed)
	var firstFail error
	if len(failed) > 0 {
		firstFail = failed[0].Err()
	}
	return policyForwardActivation{started: actRes.Started(), firstFail: firstFail}, nil
}
