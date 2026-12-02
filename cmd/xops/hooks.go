package main

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// runTUISubEntry 装配完整 CLI 运行期并启动 Bubble Tea v2 实时工作台，支持按大写 L 热同步交互提示语种，退出时严格逆序停机。
func runTUISubEntry(
	ctx context.Context,
	req cli.TUIStartRequest,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
) (retErr error) {
	initLocale := effectiveLocale(req.Locale, effectiveLocale(req.InitOptions.Locale, defaultLocale))
	loc := resolveLocalizer(catalog, initLocale, defaultLocale)
	rt, err := wireRuntimeWithLocalizer(ctx, req.InitOptions, runtimeModeCLI, req.Stdin, req.Stdout, loc)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	return tui.Run(ctx, tui.Config{
		Engine:               rt.engine,
		Input:                req.Stdin,
		Output:               req.Stdout,
		Environment:          envMapToSlice(rt.env),
		DisableAltScreen:     req.NoAltScreen,
		DisableSignalHandler: true,
		InitialTarget:        req.InitialNode,
		MetricsInterval:      req.RefreshInterval,
		Catalog:              catalog,
		Locale:               initLocale,
		OnLocaleChange:       buildTUILocaleSync(catalog, rt.interaction),
		OnTakeover:           buildTUITakeover(rt.engine, req.Stdin, req.Stdout, req.Stderr),
	})
}

// buildTUILocaleSync 构造 TUI 按大写 L 切换界面语言时同步更新宿主交互适配器 Localizer 的回调。
func buildTUILocaleSync(catalog *i18n.Catalog, ui *interact.Interaction) func(domi18n.Locale) {
	return func(loc domi18n.Locale) {
		if ui == nil || catalog == nil || !catalog.IsValid() {
			return
		}
		ui.SetLocalizer(catalog.For(loc))
	}
}

// buildTUITakeover 构造 TUI 终端接管回调：调用 Engine.InteractiveSSH 启动交互式远端 Shell。
func buildTUITakeover(eng *engine.Engine, stdin io.Reader, stdout, stderr io.Writer) tui.TakeoverFunc {
	return func(tCtx context.Context, tReq tui.TakeoverRequest) error {
		target := strings.TrimSpace(tReq.TargetSpec)
		if target == "" {
			target = strings.TrimSpace(tReq.NodeID)
		}
		out, sshErr := eng.InteractiveSSH(tCtx, engine.InteractiveSSHRequest{
			TargetSpec:          target,
			AllowDNSResolve:     true,
			AllowFullAdHocTier4: true,
			Stdin:               stdin,
			Stdout:              stdout,
			Stderr:              stderr,
			RequestTTY:          engine.RequestTTYAuto,
		})
		if sshErr != nil {
			return sshErr
		}
		return checkTakeoverOutcome(out)
	}
}

func checkTakeoverOutcome(out execution.ExecutionOutcome) error {
	switch v := out.(type) {
	case *execution.OutcomeCompleted:
		if !v.IsValid() {
			return i18n.E(i18n.KeyCmdTakeoverInvalidOutcome)
		}
		return nil
	case *execution.OutcomeNotStarted:
		if !v.IsValid() {
			return i18n.E(i18n.KeyCmdTakeoverInvalidOutcome)
		}
		return i18n.E(
			i18n.KeyCmdTakeoverNotStarted,
			i18n.BoundStr("phase", v.Phase().String()),
			i18n.BoundStr("code", v.Code()),
			i18n.BoundStr("reason", v.Reason()),
		)
	case *execution.OutcomeUnknown:
		if !v.IsValid() {
			return i18n.E(i18n.KeyCmdTakeoverInvalidOutcome)
		}
		return i18n.E(
			i18n.KeyCmdTakeoverOutcomeUnknown,
			i18n.BoundStr("phase", v.Phase().String()),
			i18n.BoundStr("code", v.Code()),
			i18n.BoundStr("reason", v.Reason()),
		)
	default:
		return i18n.E(i18n.KeyCmdTakeoverInvalidOutcome)
	}
}

// runSFTPShellSubEntry 装配完整 CLI 运行期与基于 ScopedRootFS 的本机目录适配器，并注入生效 Localizer 启动交互式 SFTP Shell。
func runSFTPShellSubEntry(
	ctx context.Context,
	req cli.SFTPShellStartRequest,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
) (retErr error) {
	initLocale := effectiveLocale(req.Locale, effectiveLocale(req.InitOptions.Locale, defaultLocale))
	loc := resolveLocalizer(catalog, initLocale, defaultLocale)
	rt, err := wireRuntimeWithLocalizer(ctx, req.InitOptions, runtimeModeCLI, req.Stdin, req.Stdout, loc)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	var initRemote algebraic.Option[pathalg.RemotePath]
	if trimmed := strings.TrimSpace(req.InitialDir); trimmed != "" {
		rp, pErr := pathalg.ParseRemotePath(trimmed)
		if pErr != nil {
			return i18n.Wrap(pErr, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetInitialRemoteDir)), i18n.BoundStr("path", req.InitialDir))
		}
		initRemote = algebraic.Some(rp)
	}
	var initLocal algebraic.Option[pathalg.LocalDir]
	if wd, wdErr := resolveWorkDir(); wdErr == nil && wd.IsValid() {
		initLocal = algebraic.Some(wd)
	}

	return sftpshell.Run(ctx, sftpshell.Config{
		Engine:           rt.engine,
		TargetSpec:       req.TargetSpec,
		CLIOptions:       req.CLIOptions,
		Privilege:        req.Privilege,
		SFTPServerPath:   req.SFTPServerPath,
		Stdin:            req.Stdin,
		Stdout:           req.Stdout,
		Stderr:           req.Stderr,
		RawTerminal:      newSFTPRawTermBridge(rt.engineCfg.Terminal, req.Stdin, req.Stdout),
		StderrIsTTY:      isSFTPStderrTTY(req.Stderr),
		HistoryStore:     newSFTPHistoryStore(rt.scopedFS, rt.homeDir, rt.stateDir, req.NoHistory),
		NoHistory:        req.NoHistory,
		InitialRemoteDir: initRemote,
		InitialLocalDir:  initLocal,
		LocalFS:          newScopedLocalFSAdapter(rt.scopedFS),
		SymlinkPolicy:    pathalg.SymlinkFollowOperatorSource,
		ShowProgress:     !req.NoProgress,
		Localizer:        loc,
	})
}

// runMCPSubEntry 装配零 OperatorReadFS 且强制只读 Vault 的严格 MCP 运行期，
// 并严格保证 MCPServer.Close -> Engine.Close -> verifier.Wipe() -> Vault -> Store -> Audit -> Sys 逆序停机。
func runMCPSubEntry(ctx context.Context, req cli.MCPStartRequest, buildInfo cli.BuildInfo) (retErr error) {
	rt, err := wireRuntime(ctx, req.InitOptions, runtimeModeMCP, req.Stdin, req.Stdout)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	launch, err := prepareMCPLaunch(rt, req, buildInfo)
	if err != nil {
		return err
	}
	if launch.verifier != nil {
		v := launch.verifier
		rt.shutdown.AddBefore("engine", "mcp_token_verifier", func(context.Context) error {
			v.Wipe()
			return nil
		})
	}

	return mcpcmd.Run(ctx, mcpcmd.Config{
		Engine:          rt.engine,
		ServerConfig:    launch.serverCfg,
		Transport:       launch.transport,
		ListenAddr:      launch.listenAddr,
		ShutdownTimeout: launch.shutTimeout,
		Stdin:           req.Stdin,
		Stdout:          req.Stdout,
		Stderr:          req.Stderr,
	})
}
