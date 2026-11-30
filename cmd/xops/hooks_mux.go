package main

import (
	"context"
	"errors"
	"os"

	"github.com/wentf9/xops-cli/cmd/xops/internal/muxwire"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// runMuxDaemonSubEntry 装配完整 CLI 运行期并启动受 Nursery 监督的 ControlMaster/ControlPersist 守护进程。
// 后台守护进程透传真实标准输入并在交互模式与子命令/子系统时传递完整规格；若策略要求 ControlMaster=ask/autoask 将自动失败关闭。
// 当指定 DetachedHandshakeSocket 时自动转发至脱离式后台握手子入口（ADR-019 D1）。
func runMuxDaemonSubEntry(ctx context.Context, req cli.MuxDaemonStartRequest, catalog *i18n.Catalog, defaultLocale domi18n.Locale) (retErr error) {
	if req.DetachedHandshakeSocket != "" {
		return runDetachedHandshakeSubEntry(ctx, req.DetachedHandshakeSocket, catalog, defaultLocale)
	}
	loc := resolveLocalizer(catalog, req.InitOptions.Locale, defaultLocale)
	rt, err := wireRuntimeWithLocalizer(ctx, req.InitOptions, runtimeModeCLI, req.Stdin, req.Stdout, loc)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	return muxdaemon.Run(ctx, muxdaemon.Config{
		Client:               rt.engine,
		TargetSpec:           req.TargetSpec,
		CLIOptions:           req.CLIOptions,
		SocketPath:           req.SocketPath,
		Forwards:             req.Forwards,
		CommandArgs:          req.CommandArgs,
		Subsystem:            req.Subsystem,
		NoCommand:            req.NoCommand,
		ExplicitForwardAgent: req.ExplicitForwardAgent,
		Stdout:               req.Stdout,
		Stderr:               req.Stderr,
	})
}

func newProcessSpawnerManager(env ports.EnvPort) *muxwire.ProcessSpawnerManager {
	_, stateDir, _, _ := resolveHostDirs(env)
	runDir, _ := stateDir.JoinComponent("run")
	return muxwire.NewProcessSpawnerManager(runDir, func(ctx context.Context) (bool, error) {
		return checkOfflineVaultLocked(ctx, env)
	})
}

func checkOfflineVaultLocked(ctx context.Context, env ports.EnvPort) (bool, error) {
	scopedFS := osfs.NewScopedRootFS()
	homeDir, stateDir, _, err := resolveHostDirs(env)
	if err != nil {
		return false, err
	}
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: scopedFS,
		RootDir:  stateDir,
	})
	if err != nil {
		return false, err
	}
	doc, _, err := invStore.LoadDocument(ctx)
	if err != nil {
		return false, err
	}
	wv, err := buildVaultAdapters(doc.Vault, doc.Inventory.KnownStores, vaultWireDeps{
		scopedFS: scopedFS, stateDir: stateDir, homeDir: homeDir, env: env, entropy: sys.NewCryptoEntropy(), proc: sys.NewSystemProcess(), mode: runtimeModeCLI,
	})
	if err != nil {
		return false, err
	}
	defer func() {
		if wv.router != nil {
			_ = wv.router.Close()
		}
	}()
	return muxwire.IsAnyOfflineVaultLocked(ctx, wv.control, wv.controlRouter)
}

// runDetachedHandshakeSubEntry 连接一次性握手套接字，读取启动规格并运行脱离后台 muxdaemon（ADR-019 D1）。
func runDetachedHandshakeSubEntry(
	ctx context.Context,
	socketPath string,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
) (retErr error) {
	conn, tr, spec, err := muxwire.ConnectAndReadSpec(ctx, socketPath)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, conn.Close()) }()

	initOpts, inStream, outStream, cleanup, err := muxwire.PrepareDetachedRuntimeOptions(ctx, spec)
	if err != nil {
		_ = muxdaemon.WriteErrorReceipt(context.WithoutCancel(ctx), tr, clikit.ClassifyErrorCode(err), err)
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}

	loc := resolveLocalizer(catalog, initOpts.Locale, defaultLocale)
	rt, err := wireRuntimeWithLocalizer(ctx, initOpts, runtimeModeCLI, inStream, outStream, loc)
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
			Client:     rt.engine,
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
	return muxwire.UnlockInteractiveVaults(ctx, rt.engine, rt.interaction, spec, knownStores, rt.engineCfg.RequireExplicitVaultStore)
}
