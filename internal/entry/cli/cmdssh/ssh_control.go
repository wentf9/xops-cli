package cmdssh

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func requireSSHCompatClient(runner clikit.SessionRunner) (clikit.SSHCompatClient, error) {
	c, ok := runner.(clikit.SSHCompatClient)
	if !ok {
		return nil, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "SSHCompatClient"))
	}
	return c, nil
}

func requireMuxInspectClient(runner clikit.SessionRunner) (clikit.MuxInspectClient, error) {
	c, ok := runner.(clikit.MuxInspectClient)
	if !ok {
		return nil, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "MuxInspectClient"))
	}
	return c, nil
}

// runSSHBackground 将 `-f` 或 `ForkAfterAuthentication=yes` 请求优先移交至 SpawnDetachedMux 跨进程脱离，
// 未装配时向后兼容回退至 RunMuxDaemon 钩子；两者均未配置时失败关闭。
func runSSHBackground(ctx context.Context, rt *clikit.Runtime, parsed SSHCommandArgs, batchMode, jsonOut bool) int {
	sockOpt, err := parseOptionalControlSocket(parsed.ControlSocket)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(parsed.ConfigFile, parsed.Policy)
	initOpts.Quiet = parsed.Diag.Quiet
	subsystem, cmdArgs := splitSubsystemArgs(parsed.Subsystem, parsed.CommandArgs)
	if rt.Hooks.SpawnDetachedMux != nil {
		res, spawnErr := rt.Hooks.SpawnDetachedMux(ctx, clikit.DetachedMuxSpawnRequest{
			InitOptions: initOpts, Locale: rt.EffectiveLocale(), TargetSpec: parsed.TargetSpec,
			CLIOptions: parsed.CLIOptions, Forwards: parsed.Forwards, SocketPath: sockOpt,
			CommandArgs: cmdArgs, Subsystem: subsystem, NoCommand: parsed.NoCommand,
			ExplicitForwardAgent: parsed.ExplicitForwardAgent, BatchMode: batchMode,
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
		ExplicitForwardAgent: parsed.ExplicitForwardAgent, Stdin: rt.Stdin, Stdout: rt.Stdout, Stderr: rt.Stderr,
	}); err != nil {
		if errors.Is(err, engine.ErrInvalidRequest) {
			return rt.Fail(clikit.ExitUsage, jsonOut, err)
		}
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	return clikit.ExitOK
}

// runSSHMuxControl 执行 `xops ssh -O <ctl_cmd>` 多路复用控制路径（proxy / check / conninfo / channels / forward / cancel / exit / stop）。
func runSSHMuxControl(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, parsed SSHCommandArgs, jsonOut bool) int {
	client, err := requireSSHClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	sockOpt, err := parseOptionalControlSocket(parsed.ControlSocket)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := engine.MuxControlRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec:          parsed.TargetSpec,
				CLIOptions:          parsed.CLIOptions,
				AllowDNSResolve:     true,
				AllowFullAdHocTier4: true,
			},
		},
		SocketPath: sockOpt,
		Action:     parsed.MuxAction,
	}
	return dispatchMuxControlRequest(ctx, rt, runner, client, req, parsed.Forwards, parsed.CLIOptions, parsed.MuxAction.String(), jsonOut)
}

func dispatchMuxControlRequest(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	client clikit.SSHClient,
	req engine.MuxControlRequest,
	forwards []engine.ForwardSpec,
	cliOpts option.OptionLayer,
	actionLabel string,
	jsonOut bool,
) int {
	switch req.Action {
	case engine.MuxActionProxy:
		if err := client.RunMuxProxy(ctx, req, toReadCloser(rt.Stdin), rt.Stdout); err != nil {
			return rt.Fail(clikit.ExitSSHError, jsonOut, err)
		}
		return clikit.ExitOK
	case engine.MuxActionCheck:
		resp, err := client.ProbeMux(ctx, req)
		if err != nil {
			return rt.Fail(clikit.ExitSSHError, jsonOut, err)
		}
		return sshfmt.RenderMuxResponse(rt, jsonOut, req.Action, resp)
	case engine.MuxActionConnInfo, engine.MuxActionChannels:
		return runMuxInspectQuery(ctx, rt, runner, req, jsonOut)
	case engine.MuxActionForward, engine.MuxActionCancel:
		if err := applyMuxForwardArgs(ctx, client, &req, forwards, cliOpts, actionLabel); err != nil {
			if errors.Is(err, clikit.ErrUsage) || errors.Is(err, engine.ErrInvalidRequest) {
				return rt.Fail(clikit.ExitUsage, jsonOut, err)
			}
			return rt.Fail(clikit.ExitSSHError, jsonOut, err)
		}
	}
	resp, err := client.ControlMux(ctx, req)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	return sshfmt.RenderMuxResponse(rt, jsonOut, req.Action, resp)
}

func runMuxInspectQuery(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, req engine.MuxControlRequest, jsonOut bool) int {
	inspect, err := requireMuxInspectClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	if req.Action == engine.MuxActionConnInfo {
		info, qErr := inspect.QueryMuxConnInfo(ctx, req)
		if qErr != nil {
			return rt.Fail(clikit.ExitSSHError, jsonOut, qErr)
		}
		return sshfmt.RenderMuxConnInfo(rt, jsonOut, info)
	}
	snap, qErr := inspect.QueryMuxChannels(ctx, req)
	if qErr != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, qErr)
	}
	return sshfmt.RenderMuxChannels(rt, jsonOut, snap)
}

func applyMuxForwardArgs(
	ctx context.Context,
	client clikit.SSHClient,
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
	eoff, err := resolveMuxExitOnForwardFailure(ctx, client, req.TargetSpec, cliOpts)
	if err != nil {
		return err
	}
	req.ExitOnForwardFailure = eoff
	return nil
}

func resolveMuxExitOnForwardFailure(ctx context.Context, client clikit.SSHClient, targetSpec string, cliOpts option.OptionLayer) (bool, error) {
	if eoff, ok := cliOpts.ExitOnForwardFailure().Get(); ok {
		return eoff, nil
	}
	if client == nil || strings.TrimSpace(targetSpec) == "" {
		return false, nil
	}
	resolved, err := client.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target:              targetSpec,
		CLIOptions:          cliOpts,
		AllowDNSResolve:     true,
		AllowFullAdHocTier4: true,
	})
	if err != nil {
		return false, err
	}
	if !resolved.IsValid() {
		return false, nil
	}
	return resolved.Policy().ExitOnForwardFailure(), nil
}

func parseOptionalControlSocket(raw string) (algebraic.Option[pathalg.LocalSourcePath], error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return algebraic.None[pathalg.LocalSourcePath](), nil
	}
	p, err := pathalg.ParseLocalSourcePath(trimmed)
	if err != nil {
		return algebraic.None[pathalg.LocalSourcePath](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldControlSocketPath)), i18n.BoundStr("value", raw))
	}
	return algebraic.Some(p), nil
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

func stopControlMaster(ctx context.Context, client clikit.SSHClient, cm engine.ControlMasterInfo) error {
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

func splitSubsystemArgs(isSubsystem bool, cmdArgs []string) (subsystem string, remaining []string) {
	if !isSubsystem {
		return "", cmdArgs
	}
	if len(cmdArgs) == 0 {
		return "", nil
	}
	return strings.TrimSpace(strings.Join(cmdArgs, " ")), nil
}
