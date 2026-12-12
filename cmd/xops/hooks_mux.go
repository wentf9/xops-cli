package main

import (
	"context"
	"errors"
	"os"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func runMuxDaemonSubEntry(ctx context.Context, req cli.MuxDaemonStartRequest, catalog *i18n.Catalog, defaultLocale domi18n.Locale) (retErr error) {
	if req.DetachedHandshakeSocket != "" {
		return runDetachedHandshakeSubEntry(ctx, req.DetachedHandshakeSocket, catalog, defaultLocale)
	}
	loc := resolveLocalizer(catalog, req.InitOptions.Locale, defaultLocale)
	rt, err := wireRuntimeForMuxDaemon(ctx, req.InitOptions, req.Stdin, req.Stdout, loc)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	return muxdaemon.Run(ctx, muxdaemon.Config{
		Client:               rt.engine.Session(),
		TargetSpec:           req.TargetSpec,
		CLIOptions:           req.CLIOptions,
		SocketPath:           req.SocketPath,
		Forwards:             req.Forwards,
		CommandArgs:          req.CommandArgs,
		Subsystem:            req.Subsystem,
		NoCommand:            req.NoCommand,
		ExplicitForwardAgent: req.ExplicitForwardAgent,
		ExplicitForwardX11:   req.ExplicitForwardX11,
		Stdout:               req.Stdout,
		Stderr:               req.Stderr,
	})
}

func newProcessSpawnerManager(env ports.EnvPort) *processSpawnerManager {
	_, stateDir, _, _ := resolveHostDirs(env)
	runDir, _ := stateDir.JoinComponent("run")
	return newDetachedProcessSpawnerManager(runDir, func(ctx context.Context) (bool, error) {
		return checkOfflineVaultLocked(ctx, env)
	})
}

func checkOfflineVaultLocked(ctx context.Context, env ports.EnvPort) (bool, error) {
	homeDir, stateDir, _, err := resolveHostDirs(env)
	if err != nil {
		return false, err
	}
	entropy := sys.NewCryptoEntropy()
	sessionCache, closeSessionCache, err := buildCLIVaultSessionCache(runtimeModeCLI, stateDir, entropy, "")
	if err != nil {
		return false, err
	}
	if closeSessionCache != nil {
		defer func() { _ = closeSessionCache() }()
	}
	return checkOfflineVaultLockedWithCache(ctx, env, homeDir, stateDir, entropy, sessionCache)
}

func checkOfflineVaultLockedWithCache(
	ctx context.Context,
	env ports.EnvPort,
	homeDir, stateDir pathalg.LocalDir,
	entropy ports.Entropy,
	sessionCache offline.DEKSessionCache,
) (bool, error) {
	wv, cleanup, err := loadVaultControl(ctx, vaultWireDeps{
		ScopedFS:     osfs.NewScopedRootFS(),
		StateDir:     stateDir,
		HomeDir:      homeDir,
		Env:          env,
		Entropy:      entropy,
		Proc:         sys.NewSystemProcess(),
		Mode:         runtimeModeCLI,
		SessionCache: sessionCache,
	})
	if err != nil {
		return false, err
	}
	defer cleanup()
	return isAnyOfflineVaultLocked(ctx, wv.Control, wv.ControlRouter)
}

func runDetachedHandshakeSubEntry(
	ctx context.Context,
	socketPath string,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
) (retErr error) {
	conn, tr, spec, err := connectAndReadSpec(ctx, socketPath)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, conn.Close()) }()

	initOpts, inStream, outStream, cleanup, err := prepareDetachedRuntimeOptions(ctx, spec)
	if err != nil {
		_ = muxdaemon.WriteErrorReceipt(context.WithoutCancel(ctx), tr, clikit.ClassifyErrorCode(err), err)
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}

	loc := resolveLocalizer(catalog, initOpts.Locale, defaultLocale)
	rt, err := wireRuntimeForMuxDaemon(ctx, initOpts, inStream, outStream, loc)
	if err != nil {
		_ = muxdaemon.WriteErrorReceipt(context.WithoutCancel(ctx), tr, clikit.ClassifyErrorCode(err), err)
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	if uErr := unlockDetachedInteractiveVaults(ctx, rt, spec); uErr != nil {
		_ = muxdaemon.WriteErrorReceipt(context.WithoutCancel(ctx), tr, clikit.ClassifyErrorCode(uErr), uErr)
		return uErr
	}

	cfg := muxdaemon.DetachedConfig{
		Config: muxdaemon.Config{
			Client:     rt.engine.Session(),
			TargetSpec: spec.TargetSpec,
			CLIOptions: spec.CLIOptions,
			Forwards:   spec.Forwards,
			Stdout:     outStream,
			Stderr:     os.Stderr,
		},
		Spec:          spec,
		Transport:     tr,
		Detach:        sys.NewDetachController(),
		ProcessPID:    uint32(os.Getpid()),
		ClassifyError: clikit.ClassifyErrorCode,
	}
	return muxdaemon.RunDetached(ctx, cfg)
}
func unlockDetachedInteractiveVaults(ctx context.Context, rt *wiredRuntime, spec muxdaemon.HandshakeSpec) error {
	var knownStores []string
	if rt.vaultRouter != nil {
		knownStores = rt.vaultRouter.KnownStores()
	}
	return unlockInteractiveVaults(ctx, rt.engine.Session(), rt.engine.Vault(), rt.interaction, spec, knownStores, rt.engineCfg.Vault.RequireExplicitStore)
}
