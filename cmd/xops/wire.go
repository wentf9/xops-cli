package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/host/vault"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	engineRollbackTimeout = 5 * time.Second
	defaultPoolIdleTTL    = 10 * time.Minute
	defaultPoolMaxConns   = 64
)

var (
	_ engine.VaultUnlockConfigSyncer = (*store.YAMLInventoryStore)(nil)
	_ engine.VaultDefaultStoreSyncer = (*store.YAMLInventoryStore)(nil)
)

type hostExtras struct {
	interaction   *interact.Interaction
	vaultRouter   *vault.RouterVault
	vaultKeyFiles []string
	sshKeyFiles   []string
	mcpDoc        *store.MCPConfigDTO
	homeDir       pathalg.LocalDir
	stateDir      pathalg.LocalDir
	auditRoot     pathalg.LocalDir
}

type wiredRuntime struct {
	engine    *engine.Engine
	engineCfg engine.Config
	hostExtras
	noticeLoc  *atomic.Pointer[i18n.Localizer]
	shutdown   *shutdownStack
	reconciled bool
}

type runtimeWireExtra struct {
	stderr              io.Writer
	loc                 *i18n.Localizer
	disableAutoRemember bool
	hostColor           termstyle.HostCaps
}

func (r *wiredRuntime) Close(ctx context.Context) error {
	if r == nil || r.shutdown == nil {
		return nil
	}
	return r.shutdown.Close(ctx)
}

func effectiveLocale(requested, fallback domi18n.Locale) domi18n.Locale {
	if requested.IsValid() {
		return requested
	}
	if fallback.IsValid() {
		return fallback
	}
	return domi18n.LocaleEn
}

func resolveLocalizer(catalog *i18n.Catalog, requested, fallback domi18n.Locale) *i18n.Localizer {
	if catalog == nil || !catalog.IsValid() {
		return nil
	}
	return catalog.For(effectiveLocale(requested, fallback))
}

func wireEngine(
	ctx context.Context,
	opts cli.EngineInitOptions,
	stdin io.Reader,
	stdout io.Writer,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
) (cli.EngineHandle, error) {
	return wireEngineWithColor(ctx, opts, stdin, stdout, nil, catalog, defaultLocale, termstyle.HostCaps{})
}

func wireEngineWithColor(
	ctx context.Context,
	opts cli.EngineInitOptions,
	stdin io.Reader,
	stdout, stderr io.Writer,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
	hostColor termstyle.HostCaps,
) (cli.EngineHandle, error) {
	loc := resolveLocalizer(catalog, opts.Locale, defaultLocale)
	rt, err := wireRuntimeWith(ctx, opts, runtimeModeCLI, stdin, stdout, runtimeWireExtra{
		stderr:    stderr,
		loc:       loc,
		hostColor: hostColor,
	})
	if err != nil {
		return cli.EngineHandle{}, err
	}
	h := cli.NewEngineHandle(rt.engine)
	h.Close = rt.Close
	h.BindPromptPause = buildPromptPauseBinder(rt.interaction)
	h.StreamTTYCols = sys.StreamTTYCols
	h.InteractiveRememberActive = !opts.JSONOut && !opts.Quiet && isInteractiveRememberTTY(stdin, stdout, stderr, rt.interaction)
	return h, nil
}

// isInteractiveRememberTTY 额外要求 stdio 含真实 TTY，防止全重定向无头子进程因继承控制终端 /dev/tty 而误弹自动记忆确认。
func isInteractiveRememberTTY(stdin io.Reader, stdout, stderr io.Writer, ui *interact.Interaction) bool {
	if ui == nil || !ui.CanInteract() {
		return false
	}
	return sys.IsStreamTTY(stdin) || sys.IsStreamTTY(stdout) || sys.IsStreamTTY(stderr)
}

func buildRememberNoticeHandler(stderr io.Writer, loc *i18n.Localizer, suppress bool) func(domi18n.Message) {
	var ptr atomic.Pointer[i18n.Localizer]
	if loc != nil && loc.IsValid() {
		ptr.Store(loc)
	}
	return buildLiveRememberNoticeHandler(stderr, &ptr, suppress)
}

func buildLiveRememberNoticeHandler(stderr io.Writer, locPtr *atomic.Pointer[i18n.Localizer], suppress bool) func(domi18n.Message) {
	return buildLiveRememberNoticeHandlerStyled(stderr, locPtr, termstyle.Disabled(), suppress)
}

func buildLiveRememberNoticeHandlerStyled(
	stderr io.Writer,
	locPtr *atomic.Pointer[i18n.Localizer],
	stderrStyle termstyle.Styler,
	suppress bool,
) func(domi18n.Message) {
	if stderr == nil || suppress {
		return nil
	}
	var mu sync.Mutex
	return func(msg domi18n.Message) {
		text := msg.Canonical()
		if locPtr != nil {
			if loc := locPtr.Load(); loc != nil && loc.IsValid() {
				text = loc.Render(msg)
			}
		}
		text = strings.TrimSpace(text)
		if text == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		_, _ = fmt.Fprintf(stderr, "%s %s\n", stderrStyle.Info("xops:"), text)
	}
}

func buildPromptPauseBinder(ui *interact.Interaction) func(onStart, onEnd func()) (unregister func()) {
	if ui == nil {
		return nil
	}
	return ui.RegisterPromptHooks
}

func wireRuntime(
	ctx context.Context,
	opts cli.EngineInitOptions,
	mode runtimeMode,
	stdin io.Reader,
	stdout io.Writer,
) (*wiredRuntime, error) {
	return wireRuntimeWith(ctx, opts, mode, stdin, stdout, runtimeWireExtra{})
}

func wireRuntimeForMuxDaemon(
	ctx context.Context,
	opts cli.EngineInitOptions,
	stdin io.Reader,
	stdout io.Writer,
	loc *i18n.Localizer,
) (*wiredRuntime, error) {
	opts.ColorMode = termstyle.ModeNever
	return wireRuntimeWith(ctx, opts, runtimeModeCLI, stdin, stdout, runtimeWireExtra{
		loc:                 loc,
		disableAutoRemember: true,
	})
}

func wireRuntimeWith(
	ctx context.Context,
	opts cli.EngineInitOptions,
	mode runtimeMode,
	stdin io.Reader,
	stdout io.Writer,
	extra runtimeWireExtra,
) (rt *wiredRuntime, err error) {
	stack := newShutdownStack(defaultShutdownGrace)
	defer func() {
		if err != nil {
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), engineRollbackTimeout)
			defer cancel()
			_ = stack.Close(rbCtx)
		}
	}()

	engCfg, extras, err := assembleHostAdapters(ctx, opts, mode, stdin, stdout, extra.loc, stack)
	if err != nil {
		return nil, err
	}
	if mode == runtimeModeCLI {
		configureCLIInteractionPolicy(&engCfg, extras.interaction, opts, stdin, stdout, extra.stderr, extra.disableAutoRemember)
		if extras.interaction != nil {
			extras.interaction.SetColorPolicy(termstyle.Policy{
				Mode:    opts.ColorMode,
				JSONOut: opts.JSONOut,
				Host:    extra.hostColor,
			})
		}
	}
	noticeLoc := &atomic.Pointer[i18n.Localizer]{}
	if extra.loc != nil && extra.loc.IsValid() {
		noticeLoc.Store(extra.loc)
	}
	stderrStyle := termstyle.Policy{
		Mode:    opts.ColorMode,
		JSONOut: opts.JSONOut || mode != runtimeModeCLI,
		Host:    extra.hostColor,
	}.StderrStyler()
	engCfg.Storage.OnRememberNotice = buildLiveRememberNoticeHandlerStyled(
		extra.stderr,
		noticeLoc,
		stderrStyle,
		extra.disableAutoRemember || opts.JSONOut || opts.Quiet || mode != runtimeModeCLI,
	)

	eng, err := engine.New(engCfg)
	if err != nil {
		return nil, err
	}
	stack.Add("engine", eng.Close)

	reconciled := false
	if mode == runtimeModeCLI {
		if _, err := eng.ReconcileCrashedAudits(ctx); err != nil {
			return nil, i18n.Wrap(err, i18n.KeyCmdReconcileFailed)
		}
		reconciled = true
	}

	return &wiredRuntime{
		engine:     eng,
		engineCfg:  engCfg,
		hostExtras: extras,
		noticeLoc:  noticeLoc,
		shutdown:   stack,
		reconciled: reconciled,
	}, nil
}

func configureCLIInteractionPolicy(
	cfg *engine.Config,
	ui *interact.Interaction,
	opts cli.EngineInitOptions,
	stdin io.Reader,
	stdout, stderr io.Writer,
	disableAutoRemember bool,
) {
	ttyBlocked := opts.JSONOut || (cfg.Security.Profile == engine.PolicyProfileStrictAgent && !sys.IsStreamTTY(stdin))
	if ttyBlocked && ui != nil {
		ui.SetTTYBlocked(true)
	}
	nonInteractiveTTY := ui != nil &&
		ui.CanInteract() &&
		!isInteractiveRememberTTY(stdin, stdout, stderr, ui)
	if disableAutoRemember || ttyBlocked || opts.Quiet || nonInteractiveTTY {
		cfg.Storage.RememberPrompted = engine.RememberNever
	}
}
