package main

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/host/audit"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/agent"
	sysdns "github.com/wentf9/xops-cli/internal/host/sys/dns"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/host/sys/tun"
	"github.com/wentf9/xops-cli/internal/host/sys/x11"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func assembleHostAdapters(
	ctx context.Context,
	opts cli.EngineInitOptions,
	mode runtimeMode,
	stdin io.Reader,
	stdout io.Writer,
	loc *i18n.Localizer,
	stack *shutdownStack,
) (engine.Config, hostExtras, error) {
	env := sys.NewHomeAwareEnv(sys.NewSystemEnv())
	cfg := engine.Config{
		Runtime: engine.RuntimeConfig{
			Clock:          sys.NewSystemClock(),
			Entropy:        sys.NewCryptoEntropy(),
			ScopedFS:       osfs.NewScopedRootFS(),
			Env:            env,
			Process:        sys.NewSystemProcess(),
			DiagnosticSink: opts.DiagnosticSink,
		},
		Vault: engine.VaultConfig{
			Agent: agent.NewSystemAgent(agent.Spec{Env: env}),
		},
		Network: engine.NetworkConfig{
			TUNDevice: tun.NewSystemTUNDevice(),
		},
		Pool: engine.PoolConfig{
			MaxConns: defaultPoolMaxConns,
			IdleTTL:  algebraic.Some(algebraic.FromStdDuration(defaultPoolIdleTTL)),
		},
	}
	var extras hostExtras
	var closeDNS func() error
	stack.Add("sys", func(context.Context) error {
		if closeDNS != nil {
			return closeDNS()
		}
		return nil
	})

	var localID ports.LocalIdentityInfo
	var err error
	if extras.homeDir, extras.stateDir, localID, err = resolveHostDirs(env); err != nil {
		return engine.Config{}, hostExtras{}, err
	}
	cfg.Network.HomeDir = algebraic.Some(extras.homeDir)
	cfg.Vault.DoctorConfigDir = algebraic.Some(extras.stateDir)

	if err = initModeSpecificAdapters(mode, stdin, stdout, loc, &cfg, &extras); err != nil {
		return engine.Config{}, hostExtras{}, err
	}
	dnsCfg, err := initStoreAndPolicy(ctx, opts, mode, localID, &cfg, &extras, stack)
	if err != nil {
		return engine.Config{}, hostExtras{}, err
	}
	if err = initUnifiedDNSAdapter(opts, mode, dnsCfg, &cfg, &closeDNS); err != nil {
		return engine.Config{}, hostExtras{}, err
	}
	return cfg, extras, nil
}

func initStoreAndPolicy(
	ctx context.Context,
	opts cli.EngineInitOptions,
	mode runtimeMode,
	localID ports.LocalIdentityInfo,
	cfg *engine.Config,
	extras *hostExtras,
	stack *shutdownStack,
) (domdns.Config, error) {
	var zeroDNS domdns.Config
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: cfg.Runtime.ScopedFS,
		RootDir:  extras.stateDir,
	})
	if err != nil {
		return zeroDNS, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompInventoryStore)))
	}
	cfg.Storage.InventoryStore = invStore
	cfg.Vault.UnlockConfigSyncer = invStore
	cfg.Vault.DefaultStoreSyncer = invStore

	cfgExists, err := invStore.StatConfig(ctx)
	if err != nil {
		return zeroDNS, i18n.Wrap(err, i18n.KeyCmdLoadConfigFailed)
	}
	detectedLegacy := detectLegacyConfigPath(cfg.Runtime.ScopedFS, cfg.Runtime.Env, extras.stateDir, extras.homeDir)
	cfg.Storage.LegacyConfigDetectedPath = detectedLegacy
	if !cfgExists {
		return zeroDNS, errConfigNotInitialized(extras.stateDir, detectedLegacy)
	}
	doc, snap, err := invStore.LoadDocument(ctx)
	if err != nil {
		return zeroDNS, i18n.Wrap(err, i18n.KeyCmdLoadConfigFailed)
	}
	extras.mcpDoc = doc.MCP
	policyCfg, err := resolveDocumentConfig(doc, opts.PolicyProfile, mode, extras.stateDir, extras.homeDir)
	if err != nil {
		return zeroDNS, err
	}
	applyResolvedPolicy(mode, policyCfg, cfg, extras)

	if err = initMCPAllowedKeyFiles(mode, snap, cfg, extras); err != nil {
		return zeroDNS, err
	}
	if cfgDest, cErr := pathalg.ParseLocalRootedDest("config.yaml"); cErr == nil {
		cfg.Vault.DoctorConfigFile = algebraic.Some(cfgDest)
	}
	if runDir, rErr := policyCfg.AuditRootDir.JoinComponent("run"); rErr == nil {
		cfg.Vault.DoctorRunDir = algebraic.Some(runDir)
	}
	if cfg.Storage.JournalStore, err = store.NewWALJournalStore(store.JournalStoreSpec{
		ScopedFS: cfg.Runtime.ScopedFS,
		RootDir:  extras.stateDir,
	}); err != nil {
		return zeroDNS, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompWALJournalStore)))
	}
	if cfg.Storage.Importers, err = buildFormatImporters(mode, localID, extras.homeDir, cfg.Runtime.ScopedFS, cfg.Runtime.OperatorReadFS); err != nil {
		return zeroDNS, err
	}
	auditSink, reconciler, err := buildAuditAdapters(
		cfg.Runtime.ScopedFS, policyCfg.AuditRootDir, policyCfg.AuditFileOpt, cfg.Runtime.Entropy,
	)
	if err != nil {
		return zeroDNS, err
	}
	cfg.Security.AuditSink = auditSink
	cfg.Security.Reconciler = reconciler
	stack.Add("audit", func(shutCtx context.Context) error { return auditSink.DrainAndClose(shutCtx) })
	stack.Add("store", func(context.Context) error { return nil })

	if err = initVaultAndSessionCache(ctx, doc, mode, cfg, extras, stack); err != nil {
		return zeroDNS, err
	}
	return policyCfg.DNSConfig, nil
}

func applyResolvedPolicy(mode runtimeMode, policyCfg resolvedPolicyConfig, cfg *engine.Config, extras *hostExtras) {
	cfg.Security.Profile = policyCfg.Profile
	cfg.Security.Guardrail = policyCfg.Guardrail
	cfg.Storage.AdHocRules = policyCfg.AdHocRules
	cfg.Storage.DefaultExecution = policyCfg.DefaultExecution
	cfg.Network.GlobalOptions = policyCfg.GlobalOptions
	extras.auditRoot = policyCfg.AuditRootDir
	if mode == runtimeModeCLI {
		cfg.Storage.RememberPrompted = policyCfg.RememberPrompted
	}
}

func applyWiredVault(cfg *engine.Config, extras *hostExtras, wv wiredVault) {
	cfg.Vault.Vault = wv.Router
	cfg.Vault.Control = wv.Control
	cfg.Vault.ControlRouter = wv.ControlRouter
	cfg.Vault.RequireExplicitStore = wv.RequireExplicitStore
	cfg.Vault.DefaultStore = wv.DefaultStore
	cfg.Vault.KnownStores = wv.KnownStores
	cfg.Vault.DoctorVaultDirs = wv.VaultDirs
	extras.vaultRouter = wv.Router
	extras.vaultKeyFiles = wv.KeyFilePaths
}

func errConfigNotInitialized(stateDir pathalg.LocalDir, detectedLegacy string) error {
	cfgDest, _ := pathalg.ParseLocalRootedDest("config.yaml")
	cfgPath := pathwire.JoinLocalDirDestString(stateDir, cfgDest)
	if detectedLegacy != "" {
		return i18n.EF(
			cli.ErrNotConfigured,
			i18n.KeyCmdConfigNotInitializedWithLegacy,
			i18n.BoundStr("path", cfgPath),
			i18n.BoundStr("legacy", detectedLegacy),
		)
	}
	return i18n.EF(
		cli.ErrNotConfigured,
		i18n.KeyCmdConfigNotInitialized,
		i18n.BoundStr("path", cfgPath),
	)
}

func initVaultAndSessionCache(
	ctx context.Context,
	doc store.ConfigDocument,
	mode runtimeMode,
	cfg *engine.Config,
	extras *hostExtras,
	stack *shutdownStack,
) error {
	sessionCache, closeSessionCache, err := buildCLIVaultSessionCache(mode, extras.stateDir, cfg.Runtime.Entropy, "")
	if err != nil {
		return err
	}
	wv, err := buildVaultAdapters(ctx, doc.Vault, doc.Inventory.KnownStores, vaultWireDeps{
		ScopedFS:     cfg.Runtime.ScopedFS,
		StateDir:     extras.stateDir,
		HomeDir:      extras.homeDir,
		Clock:        cfg.Runtime.Clock,
		Env:          cfg.Runtime.Env,
		Entropy:      cfg.Runtime.Entropy,
		Proc:         cfg.Runtime.Process,
		Mode:         mode,
		SessionCache: sessionCache,
	})
	if err != nil {
		if closeSessionCache != nil {
			_ = closeSessionCache()
		}
		return err
	}
	applyWiredVault(cfg, extras, wv)
	stack.Add("vault", func(context.Context) error {
		closeErr := wv.Router.Close()
		if closeSessionCache != nil {
			closeErr = errors.Join(closeErr, closeSessionCache())
		}
		return closeErr
	})
	return nil
}

func initMCPAllowedKeyFiles(mode runtimeMode, snap ports.InventorySnapshot, cfg *engine.Config, extras *hostExtras) error {
	if mode != runtimeModeMCP {
		return nil
	}
	var err error
	cfg.Vault.AllowedKeyFiles, extras.sshKeyFiles, err = collectMCPAllowedKeyFiles(mcpKeyAllowlistInput{
		Graph:         snap.Graph(),
		GlobalOptions: cfg.Network.GlobalOptions,
		StateDir:      extras.stateDir,
		HomeDir:       extras.homeDir,
		Env:           cfg.Runtime.Env,
		Flavor:        ports.LocalPathFlavorOf(cfg.Runtime.ScopedFS),
	})
	return err
}

func initModeSpecificAdapters(
	mode runtimeMode,
	stdin io.Reader,
	stdout io.Writer,
	loc *i18n.Localizer,
	cfg *engine.Config,
	extras *hostExtras,
) error {
	if mode == runtimeModeMCP {
		cfg.Storage.AllowAdHocRules = false
		cfg.Security.DisallowForwardAgent = true
		cfg.Security.DisallowForwardX11 = true
		cfg.Storage.RememberPrompted = engine.RememberNever
		return nil
	}
	if mode != runtimeModeCLI {
		return nil
	}
	cfg.Storage.AllowAdHocRules = true
	cfg.Runtime.OperatorReadFS = osfs.NewOperatorReadFS()
	var err error
	if cfg.Network.X11Forward, err = x11.NewSystemX11Forward(x11.Spec{
		Env:      cfg.Runtime.Env,
		Process:  cfg.Runtime.Process,
		ReadFS:   cfg.Runtime.OperatorReadFS,
		ScopedFS: cfg.Runtime.ScopedFS,
		StateDir: algebraic.Some(extras.stateDir),
		Entropy:  cfg.Runtime.Entropy,
	}); err != nil {
		return i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Str("component", "x11_forward"))
	}
	if cfg.Runtime.Terminal, err = buildTerminalAdapter(stdin, stdout); err != nil {
		return i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompTerminalAdapter)))
	}
	if extras.interaction, err = buildInteractionAdapter(stdin, stdout, loc); err != nil {
		return i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompInteractionAdapter)))
	}
	extras.interaction.SetAskpassConfig(interact.AskpassConfig{
		Env:    cfg.Runtime.Env,
		ReadFS: cfg.Runtime.OperatorReadFS,
	})
	if extras.interaction != nil {
		cfg.Runtime.Interaction = extras.interaction
		cfg.Security.Approver = extras.interaction
	}
	return nil
}

func initUnifiedDNSAdapter(opts cli.EngineInitOptions, mode runtimeMode, dnsCfg domdns.Config, cfg *engine.Config, closeDNS *func() error) error {
	effCfg := dnsCfg
	if !effCfg.IsValid() {
		effCfg = domdns.DefaultConfig()
	}
	overrideSpecs, hasOverride, err := collectOverrideDNSServers(opts.DNSServers, cfg.Runtime.Env)
	if err != nil {
		return err
	}
	if hasOverride {
		if effCfg, err = effCfg.WithOverrideServerSpecs(overrideSpecs); err != nil {
			return i18n.WrapS(engine.ErrInvalidConfig, err, i18n.KeyCmdConfigDecodeFailed, i18n.Str("field", "dns"))
		}
		cfg.Network.HasDNSOverride = true
	}
	var opFS ports.OperatorReadFS
	if mode == runtimeModeCLI {
		opFS = cfg.Runtime.OperatorReadFS
	}
	dnsRes, err := sysdns.NewResolver(sysdns.Spec{
		Config:     algebraic.Some(effCfg),
		OperatorFS: opFS,
		Entropy:    cfg.Runtime.Entropy,
	})
	if err != nil {
		return i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompSSHFPLookupAdapter)))
	}
	cfg.Network.DNSResolver = dnsRes
	*closeDNS = dnsRes.Close
	return nil
}

func collectOverrideDNSServers(cliSpecs []string, env ports.EnvPort) ([]domdns.ServerSpec, bool, error) {
	if len(cliSpecs) > 0 {
		specs, err := domdns.ParseServerSpecList(cliSpecs)
		if err != nil {
			return nil, false, i18n.WrapS(
				engine.ErrInvalidConfig, err,
				i18n.KeyCmdConfigInvalidValue,
				i18n.Str("field", "dns.servers"),
				i18n.BoundStr("value", strings.Join(cliSpecs, ",")),
			)
		}
		return specs, true, nil
	}
	if env != nil {
		if raw, ok := env.LookupEnv("XOPS_DNS_SERVERS"); ok && strings.TrimSpace(raw) != "" {
			specs, err := domdns.ParseServerSpecList([]string{raw})
			if err != nil {
				return nil, false, i18n.WrapS(
					engine.ErrInvalidConfig, err,
					i18n.KeyCmdConfigInvalidValue,
					i18n.Str("field", "XOPS_DNS_SERVERS"),
					i18n.BoundStr("value", raw),
				)
			}
			return specs, true, nil
		}
	}
	return nil, false, nil
}

func buildFormatImporters(
	mode runtimeMode,
	localID ports.LocalIdentityInfo,
	homeDir pathalg.LocalDir,
	scopedFS ports.ScopedRootFS,
	readFS ports.OperatorReadFS,
) ([]ports.FormatImporter, error) {
	openSSHSpec := store.OpenSSHImporterSpec{
		LocalIdentity: algebraic.Some(localID),
	}
	csvSpec := store.CSVImporterSpec{}
	xlsxSpec := store.XLSXImporterSpec{}
	if mode == runtimeModeCLI {
		openSSHSpec.ReadFS = readFS
		openSSHSpec.ScopedFS = scopedFS
		openSSHSpec.HomeDir = homeDir.String()
		csvSpec.ReadFS = readFS
		xlsxSpec.ReadFS = readFS
	}
	openSSHImp, err := store.NewOpenSSHImporter(openSSHSpec)
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompOpenSSHImporter)))
	}
	csvImp, err := store.NewCSVImporter(csvSpec)
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompCSVImporter)))
	}
	xlsxImp, err := store.NewXLSXImporter(xlsxSpec)
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompXLSXImporter)))
	}
	return []ports.FormatImporter{openSSHImp, csvImp, xlsxImp}, nil
}

func buildTerminalAdapter(stdin io.Reader, stdout io.Writer) (ports.TerminalPort, error) {
	inFile, inOK := stdin.(*os.File)
	outFile, outOK := stdout.(*os.File)
	if inOK && outOK && inFile != nil && outFile != nil {
		if inFile == os.Stdin && outFile == os.Stdout {
			return sys.NewSystemTerminal(), nil
		}
		return sys.NewFileTerminal(inFile, outFile)
	}
	return sys.NewStreamTerminal(sys.StreamTerminalSpec{
		In:          stdin,
		Out:         stdout,
		Interactive: false,
	})
}

// buildInteractionAdapter 仅对进程 os.Stdin/os.Stdout 启用 /dev/tty 回退，避免显式文件或测试流误触发宿主控制终端。
func buildInteractionAdapter(stdin io.Reader, stdout io.Writer, loc *i18n.Localizer) (*interact.Interaction, error) {
	inFile, inOK := stdin.(*os.File)
	outFile, outOK := stdout.(*os.File)
	if inOK && outOK && inFile != nil && outFile != nil {
		if inFile == os.Stdin && outFile == os.Stdout {
			ui := interact.NewTTYInteraction()
			ui.SetLocalizer(loc)
			return ui, nil
		}
		ui, err := interact.NewFileInteraction(inFile, outFile)
		if err != nil {
			return nil, err
		}
		ui.SetLocalizer(loc)
		return ui, nil
	}
	in := stdin
	if in == nil {
		in = strings.NewReader("")
	}
	out := stdout
	if out == nil {
		out = io.Discard
	}
	return interact.NewStreamInteraction(interact.StreamSpec{
		In:          in,
		Out:         out,
		Interactive: false,
		Localizer:   loc,
	})
}

func buildAuditAdapters(
	scopedFS ports.ScopedRootFS,
	rootDir pathalg.LocalDir,
	auditFile algebraic.Option[pathalg.LocalRootedDest],
	entropy ports.Entropy,
) (*audit.FileSink, *audit.FileReconciler, error) {
	procID, err := ports.NewProcessInstanceIDFrom(entropy)
	if err != nil {
		return nil, nil, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompProcessInstanceID)))
	}
	sink, err := audit.NewFileSink(audit.SinkSpec{
		ScopedFS:  scopedFS,
		RootDir:   rootDir,
		ProcessID: procID,
		AuditFile: auditFile,
	})
	if err != nil {
		return nil, nil, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompAuditSink)))
	}
	reconciler, err := audit.NewFileReconciler(audit.ReconcilerSpec{
		ScopedFS:  scopedFS,
		RootDir:   rootDir,
		AuditFile: auditFile,
	})
	if err != nil {
		_ = sink.Close()
		return nil, nil, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompAuditReconciler)))
	}
	return sink, reconciler, nil
}
