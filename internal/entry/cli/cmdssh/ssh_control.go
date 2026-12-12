package cmdssh

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func runSSHBackground(ctx context.Context, rt *clikit.Runtime, parsed SSHCommandArgs, batchMode, jsonOut bool) int {
	sockOpt, err := sshfmt.ParseOptionalControlSocket(parsed.ControlSocket)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	if failCode := sshfmt.ValidateControlSocketPathLen(rt, jsonOut, parsed.TargetSpec, sockOpt, parsed.CLIOptions); failCode != clikit.ExitOK {
		return failCode
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(clikit.CommonFlags{
		DNSServers: parsed.DNSServers,
		Policy:     parsed.Policy,
	})
	initOpts.Quiet = parsed.Diag.Quiet
	subsystem, cmdArgs := sshfmt.SplitSubsystemArgs(parsed.Subsystem, parsed.CommandArgs)
	if rt.Hooks.SpawnDetachedMux != nil {
		res, spawnErr := rt.Hooks.SpawnDetachedMux(ctx, clikit.DetachedMuxSpawnRequest{
			InitOptions: initOpts, Locale: rt.EffectiveLocale(), TargetSpec: parsed.TargetSpec,
			CLIOptions: parsed.CLIOptions, Forwards: parsed.Forwards, SocketPath: sockOpt,
			CommandArgs: cmdArgs, Subsystem: subsystem, NoCommand: parsed.NoCommand,
			ExplicitForwardAgent: parsed.ExplicitForwardAgent, ExplicitForwardX11: parsed.ExplicitForwardX11, BatchMode: batchMode,
			VerboseLevel: parsed.Diag.Verbosity, Stdin: rt.Stdin, Stdout: rt.Stdout, Stderr: rt.Stderr,
		})
		if spawnErr != nil {
			if errors.Is(spawnErr, engine.ErrInvalidRequest) {
				return rt.Fail(clikit.ExitUsage, jsonOut, spawnErr)
			}
			return rt.Fail(clikit.ExitSSHError, jsonOut, spawnErr)
		}
		return sshfmt.RenderDetachedMuxResult(rt, jsonOut, parsed.TargetSpec, res)
	}
	if rt.Hooks.RunMuxDaemon == nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "RunMuxDaemon")))
	}
	if err := rt.Hooks.RunMuxDaemon(ctx, clikit.MuxDaemonStartRequest{
		InitOptions: initOpts, Locale: rt.EffectiveLocale(), TargetSpec: parsed.TargetSpec,
		CLIOptions: parsed.CLIOptions, Forwards: parsed.Forwards, SocketPath: sockOpt,
		CommandArgs: cmdArgs, Subsystem: subsystem, NoCommand: parsed.NoCommand,
		ExplicitForwardAgent: parsed.ExplicitForwardAgent, ExplicitForwardX11: parsed.ExplicitForwardX11, Stdin: rt.Stdin, Stdout: rt.Stdout, Stderr: rt.Stderr,
	}); err != nil {
		if errors.Is(err, engine.ErrInvalidRequest) {
			return rt.Fail(clikit.ExitUsage, jsonOut, err)
		}
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	return clikit.ExitOK
}

func runSSHMuxControl(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, parsed SSHCommandArgs, jsonOut bool) int {
	client, err := clikit.RequireCap[muxClient](clients.Session, "MuxClient")
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	sockOpt, err := sshfmt.ParseOptionalControlSocket(parsed.ControlSocket)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	if failCode := sshfmt.ValidateControlSocketPathLen(rt, jsonOut, parsed.TargetSpec, sockOpt, parsed.CLIOptions); failCode != clikit.ExitOK {
		return failCode
	}
	req := engine.MuxControlRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec:      parsed.TargetSpec,
				CLIOptions:      parsed.CLIOptions,
				AllowDNSResolve: true,
				AllowAdHocRules: true,
			},
		},
		SocketPath: sockOpt,
		Action:     parsed.MuxAction,
	}
	resolver, _ := clikit.OptionalCap[targetResolverClient](clients.Session)
	return dispatchMuxControlRequest(ctx, rt, client, resolver, req, parsed.Forwards, parsed.CLIOptions, parsed.MuxAction.String(), jsonOut, false)
}

func dispatchMuxControlRequest(
	ctx context.Context,
	rt *clikit.Runtime,
	client muxClient,
	resolver targetResolverClient,
	req engine.MuxControlRequest,
	forwards []engine.ForwardSpec,
	cliOpts option.OptionLayer,
	actionLabel string,
	jsonOut bool,
	humanMode bool,
) int {
	switch req.Action {
	case engine.MuxActionProxy:
		if err := client.RunMuxProxy(ctx, req, toReadCloser(rt.Stdin), rt.Stdout); err != nil {
			return sshfmt.FailMuxError(rt, jsonOut, req.TargetSpec, err)
		}
		return clikit.ExitOK
	case engine.MuxActionCheck:
		resp, err := client.ProbeMux(ctx, req)
		if err != nil {
			return sshfmt.FailMuxError(rt, jsonOut, req.TargetSpec, err)
		}
		if humanMode {
			return sshfmt.RenderMuxResponseHuman(rt, jsonOut, req.Action, resp)
		}
		return sshfmt.RenderMuxResponse(rt, jsonOut, req.Action, resp)
	case engine.MuxActionConnInfo, engine.MuxActionChannels:
		return runMuxInspectQuery(ctx, rt, client, req, jsonOut, humanMode)
	case engine.MuxActionForward, engine.MuxActionCancel:
		if err := applyMuxForwardArgs(ctx, resolver, &req, forwards, cliOpts, actionLabel); err != nil {
			if errors.Is(err, clikit.ErrUsage) || errors.Is(err, engine.ErrInvalidRequest) {
				return rt.Fail(clikit.ExitUsage, jsonOut, err)
			}
			return sshfmt.FailMuxError(rt, jsonOut, req.TargetSpec, err)
		}
	}
	resp, err := client.ControlMux(ctx, req)
	if err != nil {
		return sshfmt.FailMuxError(rt, jsonOut, req.TargetSpec, err)
	}
	if humanMode {
		return sshfmt.RenderMuxResponseHuman(rt, jsonOut, req.Action, resp)
	}
	return sshfmt.RenderMuxResponse(rt, jsonOut, req.Action, resp)
}

func runMuxInspectQuery(ctx context.Context, rt *clikit.Runtime, inspect muxClient, req engine.MuxControlRequest, jsonOut, humanMode bool) int {
	if req.Action == engine.MuxActionConnInfo {
		info, qErr := inspect.QueryMuxConnInfo(ctx, req)
		if qErr != nil {
			return sshfmt.FailMuxError(rt, jsonOut, req.TargetSpec, qErr)
		}
		if humanMode {
			return sshfmt.RenderMuxConnInfoHuman(rt, jsonOut, info)
		}
		return sshfmt.RenderMuxConnInfo(rt, jsonOut, info)
	}
	snap, qErr := inspect.QueryMuxChannels(ctx, req)
	if qErr != nil {
		return sshfmt.FailMuxError(rt, jsonOut, req.TargetSpec, qErr)
	}
	if humanMode {
		return sshfmt.RenderMuxChannelsHuman(rt, jsonOut, snap)
	}
	return sshfmt.RenderMuxChannels(rt, jsonOut, snap)
}

func applyMuxForwardArgs(
	ctx context.Context,
	resolver targetResolverClient,
	req *engine.MuxControlRequest,
	forwards []engine.ForwardSpec,
	cliOpts option.OptionLayer,
	actionLabel string,
) error {
	if len(forwards) == 0 {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMuxRequiresForwards, i18n.BoundStr("action", actionLabel))
	}
	if len(forwards) == 1 {
		req.Forward = algebraic.Some(forwards[0])
	} else {
		req.Forwards = slices.Clone(forwards)
	}
	eoff, err := resolveMuxExitOnForwardFailure(ctx, resolver, req.TargetSpec, cliOpts)
	if err != nil {
		return err
	}
	req.ExitOnForwardFailure = eoff
	return nil
}

func resolveMuxExitOnForwardFailure(ctx context.Context, resolver targetResolverClient, targetSpec string, cliOpts option.OptionLayer) (bool, error) {
	if eoff, ok := cliOpts.ExitOnForwardFailure().Get(); ok {
		return eoff, nil
	}
	if resolver == nil || strings.TrimSpace(targetSpec) == "" {
		return false, nil
	}
	resolved, err := resolver.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target:          targetSpec,
		CLIOptions:      cliOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	})
	if err != nil {
		return false, err
	}
	if !resolved.IsValid() {
		return false, nil
	}
	return resolved.Policy().ExitOnForwardFailure(), nil
}

func toReadCloser(r io.Reader) io.ReadCloser {
	if rc, ok := r.(io.ReadCloser); ok {
		return rc
	}
	if r == nil {
		return io.NopCloser(strings.NewReader(""))
	}
	return io.NopCloser(r)
}

func stopControlMaster(ctx context.Context, client muxClient, cm engine.ControlMasterInfo) error {
	if !cm.IsValid() || cm.ReusedExisting() {
		return nil
	}
	h, ok := cm.Handle().Get()
	if !ok || !h.IsValid() {
		return nil
	}
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCleanupTimeout)
	defer cancel()
	if err := client.StopControlMaster(stopCtx, h); err != nil && !errors.Is(err, engine.ErrHandleNotFound) {
		return err
	}
	return nil
}
