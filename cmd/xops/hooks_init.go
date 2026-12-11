package main

import (
	"context"
	"io"
	"os"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type initConfigOptions struct {
	catalog       *i18n.Catalog
	defaultLocale domi18n.Locale
	hostColor     termstyle.HostCaps
	interaction   ports.InteractionPort
}

func initConfigHook(
	ctx context.Context,
	req cli.ConfigInitRequest,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
	hostColor termstyle.HostCaps,
) (cli.ConfigInitResult, error) {
	return initConfigWithOptions(ctx, req, sys.NewHomeAwareEnv(sys.NewSystemEnv()), vaultWireDeps{
		ScopedFS: osfs.NewScopedRootFS(),
		Clock:    sys.NewSystemClock(),
		Entropy:  sys.NewCryptoEntropy(),
		Proc:     sys.NewSystemProcess(),
		Mode:     runtimeModeCLI,
	}, initConfigOptions{
		catalog:       catalog,
		defaultLocale: defaultLocale,
		hostColor:     hostColor,
	})
}

func initConfigWithDeps(
	ctx context.Context,
	req cli.ConfigInitRequest,
	env ports.EnvPort,
	deps vaultWireDeps,
) (cli.ConfigInitResult, error) {
	return initConfigWithOptions(ctx, req, env, deps, initConfigOptions{})
}

func initConfigWithOptions(
	ctx context.Context,
	req cli.ConfigInitRequest,
	env ports.EnvPort,
	deps vaultWireDeps,
	opts initConfigOptions,
) (cli.ConfigInitResult, error) {
	if ctx == nil {
		return cli.ConfigInitResult{}, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return cli.ConfigInitResult{}, err
	}
	homeDir, stateDir, _, err := resolveHostDirs(env)
	if err != nil {
		return cli.ConfigInitResult{}, err
	}
	deps.Env, deps.HomeDir, deps.StateDir = env, homeDir, stateDir

	loc := resolveInitLocalizer(opts.catalog, req.Locale, opts.defaultLocale)
	promptOut := resolveInitPromptOut(req)
	ui, canInteract, err := resolveInitInteraction(req, promptOut, loc, opts)
	if err != nil {
		return cli.ConfigInitResult{}, err
	}
	return runInitWire(ctx, initRunSpec{
		Req:          req,
		Deps:         deps,
		Localizer:    loc,
		PromptOut:    promptOut,
		PromptStyler: resolveInitPromptStyler(req, promptOut, opts.hostColor),
		Interaction:  ui,
		CanInteract:  canInteract,
		BuildSessionCache: func(sd pathalg.LocalDir, ent ports.Entropy) (offline.DEKSessionCache, func() error, error) {
			return buildCLIVaultSessionCache(runtimeModeCLI, sd, ent, "")
		},
	})
}

func resolveInitLocalizer(catalog *i18n.Catalog, requested, fallback domi18n.Locale) *i18n.Localizer {
	if loc := resolveLocalizer(catalog, requested, fallback); loc != nil && loc.IsValid() {
		return loc
	}
	if defLoc, err := i18n.DefaultLocalizer(); err == nil && defLoc.IsValid() {
		if eff := effectiveLocale(requested, fallback); eff.IsValid() {
			return defLoc.WithLocale(eff)
		}
		return defLoc
	}
	return nil
}

func resolveInitPromptOut(req cli.ConfigInitRequest) io.Writer {
	if req.Stderr != nil && (sys.IsStreamTTY(req.Stderr) || !sys.IsStreamTTY(req.Stdout)) {
		return req.Stderr
	}
	if req.Stdout != nil {
		return req.Stdout
	}
	if req.Stderr != nil {
		return req.Stderr
	}
	return io.Discard
}

func resolveInitPromptStyler(req cli.ConfigInitRequest, promptOut io.Writer, hostColor termstyle.HostCaps) termstyle.Styler {
	policy := termstyle.Policy{Mode: req.ColorMode, JSONOut: req.JSONOut, Host: hostColor}
	if promptOut == req.Stderr {
		return policy.StderrStyler()
	}
	return policy.StdoutStyler()
}

func resolveInitInteraction(
	req cli.ConfigInitRequest,
	promptOut io.Writer,
	loc *i18n.Localizer,
	opts initConfigOptions,
) (ports.InteractionPort, bool, error) {
	if opts.interaction != nil {
		return opts.interaction, !req.JSONOut && opts.interaction.CanInteract(), nil
	}
	ui, err := buildInitInteractionAdapter(req.Stdin, promptOut, loc, req.ColorMode, req.JSONOut, opts.hostColor)
	if err != nil {
		return nil, false, err
	}
	if req.JSONOut {
		ui.SetTTYBlocked(true)
		return ui, false, nil
	}
	return ui, isInteractiveRememberTTY(req.Stdin, req.Stdout, req.Stderr, ui), nil
}

func buildInitInteractionAdapter(
	stdin io.Reader,
	out io.Writer,
	loc *i18n.Localizer,
	colorMode termstyle.Mode,
	jsonOut bool,
	hostColor termstyle.HostCaps,
) (*interact.Interaction, error) {
	var (
		ui  *interact.Interaction
		err error
	)
	inFile, inOK := stdin.(*os.File)
	outFile, outOK := out.(*os.File)
	if inOK && outOK && inFile == os.Stdin && (outFile == os.Stderr || outFile == os.Stdout) {
		ui = interact.NewTTYInteractionWithOut(outFile)
		ui.SetLocalizer(loc)
	} else {
		ui, err = buildInteractionAdapter(stdin, out, loc)
		if err != nil {
			return nil, err
		}
	}
	ui.SetColorPolicy(termstyle.Policy{Mode: colorMode, JSONOut: jsonOut, Host: hostColor})
	return ui, nil
}
