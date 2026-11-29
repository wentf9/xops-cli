package cmdssh

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// runSSHBackground 将 `-f` 请求移交至组合根注入的 RunMuxDaemon 钩子启动后台 ControlMaster/转发守护。
func runSSHBackground(ctx context.Context, rt *clikit.Runtime, parsed SSHCommandArgs, jsonOut bool) int {
	if rt.Hooks.RunMuxDaemon == nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "RunMuxDaemon")))
	}
	sockOpt, err := parseOptionalControlSocket(parsed.ControlSocket)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := clikit.MuxDaemonStartRequest{
		InitOptions: rt.EffectiveInitOptions(parsed.ConfigFile, parsed.Policy),
		Locale:      rt.EffectiveLocale(),
		TargetSpec:  parsed.TargetSpec,
		CLIOptions:  parsed.CLIOptions,
		Forwards:    parsed.Forwards,
		SocketPath:  sockOpt,
		Stdout:      rt.Stdout,
		Stderr:      rt.Stderr,
	}
	if err := rt.Hooks.RunMuxDaemon(ctx, req); err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	return clikit.ExitOK
}

// runSSHMuxControl 执行 `xops ssh -O <ctl_cmd>` 多路复用控制路径（proxy / check / forward / cancel / exit / stop）。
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
			TargetInput: engine.TargetInput{TargetSpec: parsed.TargetSpec, CLIOptions: parsed.CLIOptions},
		},
		SocketPath: sockOpt,
		Action:     parsed.MuxAction,
	}
	if parsed.MuxAction == engine.MuxActionProxy {
		if err := client.RunMuxProxy(ctx, req, toReadCloser(rt.Stdin), rt.Stdout); err != nil {
			return rt.Fail(clikit.ExitSSHError, jsonOut, err)
		}
		return clikit.ExitOK
	}
	if parsed.MuxAction == engine.MuxActionCheck {
		resp, pErr := client.ProbeMux(ctx, req)
		if pErr != nil {
			return rt.Fail(clikit.ExitSSHError, jsonOut, pErr)
		}
		return sshfmt.RenderMuxResponse(rt, jsonOut, parsed.MuxAction, resp)
	}
	if parsed.MuxAction == engine.MuxActionForward || parsed.MuxAction == engine.MuxActionCancel {
		if len(parsed.Forwards) != 1 {
			return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMuxRequiresSingleForward, i18n.Str("action", parsed.MuxAction.String())))
		}
		req.Forward = algebraic.Some(parsed.Forwards[0])
	}
	resp, err := client.ControlMux(ctx, req)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	return sshfmt.RenderMuxResponse(rt, jsonOut, parsed.MuxAction, resp)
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
