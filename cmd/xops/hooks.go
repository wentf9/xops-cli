package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func runTUISubEntry(
	ctx context.Context,
	req cli.TUIStartRequest,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
	hostColor termstyle.HostCaps,
) (retErr error) {
	initLocale := effectiveLocale(req.Locale, effectiveLocale(req.InitOptions.Locale, defaultLocale))
	loc := resolveLocalizer(catalog, initLocale, defaultLocale)
	colorMode := effectiveSubEntryColorMode(req.ColorMode, req.InitOptions.ColorMode)
	initOpts := req.InitOptions
	initOpts.ColorMode = colorMode
	rt, err := wireRuntimeWith(ctx, initOpts, runtimeModeCLI, req.Stdin, req.Stdout, runtimeWireExtra{
		stderr:    req.Stderr,
		loc:       loc,
		hostColor: hostColor,
	})
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	effHost := resolveSubEntryHostColor(hostColor, rt.engineCfg.Runtime.Env, req.Stdout, req.Stderr)
	if hostColor == (termstyle.HostCaps{}) && rt.interaction != nil {
		rt.interaction.SetColorPolicy(termstyle.Policy{
			Mode:    colorMode,
			JSONOut: initOpts.JSONOut,
			Host:    effHost,
		})
	}
	return tui.Run(ctx, buildTUIRunConfig(rt, req, catalog, initLocale, colorMode, effHost))
}

func buildTUIRunConfig(
	rt *wiredRuntime,
	req cli.TUIStartRequest,
	catalog *i18n.Catalog,
	initLocale domi18n.Locale,
	colorMode termstyle.Mode,
	effHost termstyle.HostCaps,
) tui.Config {
	colorProfile := termstyle.Policy{
		Mode:    colorMode,
		JSONOut: req.InitOptions.JSONOut,
		Host:    effHost,
	}.ResolveStdout()
	var (
		eng       *engine.Engine
		env       ports.EnvPort
		ui        *interact.Interaction
		noticeLoc *atomic.Pointer[i18n.Localizer]
	)
	if rt != nil {
		eng = rt.engine
		env = rt.engineCfg.Runtime.Env
		ui = rt.interaction
		noticeLoc = rt.noticeLoc
	}
	cfg := tui.Config{
		Input:                req.Stdin,
		Output:               req.Stdout,
		Environment:          envMapToSlice(env),
		ColorProfile:         algebraic.Some(colorProfile),
		DisableAltScreen:     req.NoAltScreen,
		DisableSignalHandler: true,
		InitialTarget:        req.InitialNode,
		MetricsInterval:      req.RefreshInterval,
		Catalog:              catalog,
		Locale:               initLocale,
		OnLocaleChange:       buildTUILocaleSync(catalog, ui, noticeLoc),
		OnTakeover:           buildTUITakeover(eng, req.Stdin, req.Stdout, req.Stderr),
		TerminalHooks:        buildTUITerminalHooks(ui),
	}
	tui.BindEngine(&cfg, eng)
	return cfg
}

func buildTUITerminalHooks(ui *interact.Interaction) tui.TerminalHooks {
	return tui.TerminalHooks{
		OnEnter: func() error {
			ui.SetTTYBlocked(true)
			return nil
		},
		OnRelease: func() error {
			ui.SetTTYBlocked(false)
			return nil
		},
		OnRestore: func() error {
			ui.SetTTYBlocked(false)
			return nil
		},
	}
}

func buildTUILocaleSync(catalog *i18n.Catalog, ui *interact.Interaction, liveLocs ...*atomic.Pointer[i18n.Localizer]) func(domi18n.Locale) {
	return func(loc domi18n.Locale) {
		if catalog == nil || !catalog.IsValid() {
			return
		}
		next := catalog.For(loc)
		if ui != nil {
			ui.SetLocalizer(next)
		}
		for _, ptr := range liveLocs {
			if ptr != nil {
				ptr.Store(next)
			}
		}
	}
}

func buildTUITakeover(eng *engine.Engine, stdin io.Reader, stdout, stderr io.Writer) tui.TakeoverFunc {
	return func(tCtx context.Context, tReq tui.TakeoverRequest) error {
		out, sshErr := cli.RunInteractiveSSHTakeover(tCtx, eng, tReq.TargetSpec, tReq.NodeID, stdin, stdout, stderr, nil)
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

func runSFTPShellSubEntry(
	ctx context.Context,
	sigRouter *sigIntRouter,
	req cli.SFTPShellStartRequest,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
) (retErr error) {
	return runSFTPShellSubEntryWithColor(ctx, sigRouter, req, catalog, defaultLocale, termstyle.HostCaps{})
}

func runSFTPShellSubEntryWithColor(
	ctx context.Context,
	sigRouter *sigIntRouter,
	req cli.SFTPShellStartRequest,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
	hostColor termstyle.HostCaps,
) (retErr error) {
	initLocale := effectiveLocale(req.Locale, effectiveLocale(req.InitOptions.Locale, defaultLocale))
	loc := resolveLocalizer(catalog, initLocale, defaultLocale)
	colorMode := effectiveSubEntryColorMode(req.ColorMode, req.InitOptions.ColorMode)
	initOpts := req.InitOptions
	initOpts.ColorMode = colorMode
	rt, err := wireRuntimeWith(ctx, initOpts, runtimeModeCLI, req.Stdin, req.Stdout, runtimeWireExtra{
		stderr:    req.Stderr,
		loc:       loc,
		hostColor: hostColor,
	})
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	effHost := resolveSubEntryHostColor(hostColor, rt.engineCfg.Runtime.Env, req.Stdout, req.Stderr)
	if hostColor == (termstyle.HostCaps{}) && rt.interaction != nil {
		rt.interaction.SetColorPolicy(termstyle.Policy{
			Mode:    colorMode,
			JSONOut: initOpts.JSONOut,
			Host:    effHost,
		})
	}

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

	stdoutTTY := sys.IsStreamTTY(req.Stdout)
	stderrTTY := sys.IsStreamTTY(req.Stderr)
	rawOut, suppressEditOut := resolveSFTPRawTermOut(req.Stdout, req.Stderr, stdoutTTY, stderrTTY)
	rawTerm := newSFTPRawTerminal(rt.engineCfg.Runtime.Terminal, req.Stdin, rawOut)
	var interruptCh <-chan struct{}
	if rawTerm != nil && rawTerm.IsTTY() && sigRouter != nil {
		var release func()
		interruptCh, release = sigRouter.AcquireInterruptChannel()
		defer release()
	}

	remMode, remAllowNonInteractive, remAlias := req.RememberMode, req.RememberAllowNonInteractive, req.RememberAlias
	interactiveRemActive := !initOpts.JSONOut && !initOpts.Quiet && isInteractiveRememberTTY(req.Stdin, req.Stdout, req.Stderr, rt.interaction)
	if !interactiveRemActive && !remAllowNonInteractive {
		remMode = algebraic.Some(engine.RememberNever)
		remAlias = ""
	}
	stdoutStyle, stderrStyle, termDumb := resolveSFTPShellColor(colorMode, initOpts.JSONOut, effHost)
	return sftpshell.Run(ctx, sftpshell.Config{
		Engine:                      rt.engine,
		TargetSpec:                  req.TargetSpec,
		CLIOptions:                  req.CLIOptions,
		Privilege:                   req.Privilege,
		SFTPServerPath:              req.SFTPServerPath,
		Stdin:                       req.Stdin,
		Stdout:                      req.Stdout,
		Stderr:                      req.Stderr,
		RawTerminal:                 rawTerm,
		StdoutIsTTY:                 stdoutTTY,
		StderrIsTTY:                 stderrTTY,
		StdoutStyle:                 stdoutStyle,
		StderrStyle:                 stderrStyle,
		TermDumb:                    termDumb,
		SuppressEditOutput:          suppressEditOut,
		BindPromptPause:             resolveSFTPPromptPauseBinder(req.BindPromptPause, rt.interaction),
		StderrColsFunc:              buildStreamColsFunc(req.Stderr),
		HistoryStore:                newSFTPHistoryStore(rt.engineCfg.Runtime.ScopedFS, rt.homeDir, rt.stateDir, req.NoHistory),
		NoHistory:                   req.NoHistory,
		InitialRemoteDir:            initRemote,
		InitialLocalDir:             initLocal,
		LocalFS:                     newScopedLocalFSAdapter(rt.engineCfg.Runtime.ScopedFS),
		LocalShell:                  lookupSFTPLocalShellEnv(rt.engineCfg.Runtime.Env),
		SymlinkPolicy:               req.SymlinkPolicy,
		DefaultOverwrite:            req.DefaultOverwrite,
		DefaultConcurrency:          req.DefaultConcurrency,
		DefaultChunkSize:            req.DefaultChunkSize,
		DefaultPreserve:             req.DefaultPreserve,
		DefaultResume:               req.DefaultResume,
		DefaultRecursive:            req.DefaultRecursive,
		RememberMode:                remMode,
		RememberAllowNonInteractive: remAllowNonInteractive,
		RememberAlias:               remAlias,
		InterruptCh:                 interruptCh,
		ShowProgress:                !req.NoProgress,
		Localizer:                   loc,
	})
}

func runMCPSubEntry(
	ctx context.Context,
	req cli.MCPStartRequest,
	buildInfo cli.BuildInfo,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
) (retErr error) {
	initOpts := req.InitOptions
	initOpts.Locale = effectiveLocale(req.Locale, effectiveLocale(req.InitOptions.Locale, defaultLocale))
	loc := resolveLocalizer(catalog, initOpts.Locale, defaultLocale)
	rt, err := wireRuntimeWith(ctx, initOpts, runtimeModeMCP, req.Stdin, req.Stdout, runtimeWireExtra{loc: loc})
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	if err := unlockMCPStartupVaults(ctx, rt, req, loc); err != nil {
		return err
	}

	launch, err := prepareMCPLaunch(rt, req, buildInfo)
	if err != nil {
		return err
	}
	if launch.Verifier != nil {
		v := launch.Verifier
		rt.shutdown.AddBefore("engine", "mcp_token_verifier", func(context.Context) error {
			v.Wipe()
			return nil
		})
	}

	return mcpcmd.Run(ctx, mcpcmd.Config{
		Engine:          rt.engine,
		ServerConfig:    launch.ServerCfg,
		Transport:       launch.Transport,
		ListenAddr:      launch.ListenAddr,
		ShutdownTimeout: launch.ShutTimeout,
		Stdin:           req.Stdin,
		Stdout:          req.Stdout,
		Stderr:          req.Stderr,
	})
}

func resolveSFTPPromptPauseBinder(
	override func(onStart, onEnd func()) (unregister func()),
	ui *interact.Interaction,
) func(onStart, onEnd func()) (unregister func()) {
	if override != nil {
		return override
	}
	return buildPromptPauseBinder(ui)
}

func buildStreamColsFunc(w io.Writer) func() int {
	if w == nil {
		return nil
	}
	return func() int {
		cols, ok := sys.StreamTTYCols(w)
		if !ok {
			return 0
		}
		return cols
	}
}

// resolveSubEntryHostColor 优先复用启动期已探测的 hostColor，避免重复探测破坏 Windows VT 控制台状态。
func resolveSubEntryHostColor(
	hostColor termstyle.HostCaps,
	env ports.EnvPort,
	stdout, stderr io.Writer,
) termstyle.HostCaps {
	if hostColor != (termstyle.HostCaps{}) {
		return hostColor
	}
	return termstyle.HostCaps{
		Env:    sys.DetectColorEnv(env),
		Stdout: sys.ProbeStreamColorCaps(stdout),
		Stderr: sys.ProbeStreamColorCaps(stderr),
	}
}

func effectiveSubEntryColorMode(reqMode, initMode termstyle.Mode) termstyle.Mode {
	if reqMode != termstyle.ModeUnset {
		if !reqMode.IsValid() {
			return termstyle.ModeNever
		}
		return reqMode
	}
	if initMode != termstyle.ModeUnset && !initMode.IsValid() {
		return termstyle.ModeNever
	}
	return initMode
}

func resolveSFTPShellColor(
	colorMode termstyle.Mode,
	jsonOut bool,
	hostColor termstyle.HostCaps,
) (stdoutStyle, stderrStyle termstyle.Styler, termDumb bool) {
	policy := termstyle.Policy{
		Mode:    colorMode,
		JSONOut: jsonOut,
		Host:    hostColor,
	}
	return policy.StdoutStyler(), policy.StderrStyler(), hostColor.Env.IsTermDumb()
}
