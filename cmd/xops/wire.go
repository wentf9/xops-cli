package main

import (
	"context"
	"io"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/host/audit"
	"github.com/wentf9/xops-cli/internal/host/store"
	sysdns "github.com/wentf9/xops-cli/internal/host/sys/dns"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/host/vault"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const engineRollbackTimeout = 5 * time.Second

// 编译期契约断言：*store.YAMLInventoryStore 原生实现 engine.VaultUnlockConfigSyncer（ADR-020）。
var _ engine.VaultUnlockConfigSyncer = (*store.YAMLInventoryStore)(nil)

type wiredRuntime struct {
	engine               *engine.Engine
	engineCfg            engine.Config
	env                  ports.EnvPort
	entropy              ports.Entropy
	scopedFS             ports.ScopedRootFS
	readFS               ports.OperatorReadFS
	interaction          *interact.Interaction
	vaultRouter          *vault.RouterVault
	vaultKeyFiles        []string
	mcpDoc               *store.MCPConfigDTO
	legacyConfigHintPath string
	homeDir              pathalg.LocalDir
	stateDir             pathalg.LocalDir
	auditRoot            pathalg.LocalDir
	auditFile            algebraic.Option[pathalg.LocalRootedDest]
	shutdown             *shutdownStack
	reconciled           bool
}

func (r *wiredRuntime) Close(ctx context.Context) error {
	if r == nil || r.shutdown == nil {
		return nil
	}
	return r.shutdown.Close(ctx)
}

type hostAdapters struct {
	scopedFS                 ports.ScopedRootFS
	readFS                   ports.OperatorReadFS
	clock                    ports.Clock
	entropy                  ports.Entropy
	env                      ports.EnvPort
	proc                     ports.ProcessPort
	term                     ports.TerminalPort
	interaction              *interact.Interaction
	sshAgent                 ports.SSHAgentPort
	tunDevice                ports.TUNDevicePort
	dnsResolver              *sysdns.Resolver
	hasDNSOverride           bool
	diagnosticSink           ports.DiagnosticSink
	invStore                 *store.YAMLInventoryStore
	journalStore             *store.WALJournalStore
	importers                []ports.FormatImporter
	auditSink                *audit.FileSink
	reconciler               *audit.FileReconciler
	vault                    wiredVault
	homeDir                  pathalg.LocalDir
	stateDir                 pathalg.LocalDir
	doctorConfigFile         algebraic.Option[pathalg.LocalRootedDest]
	doctorRunDir             algebraic.Option[pathalg.LocalDir]
	policyCfg                resolvedPolicyConfig
	mcpDoc                   *store.MCPConfigDTO
	legacyConfigDetectedPath string
	legacyConfigHintPath     string
}

// effectiveLocale 按请求语言 -> 宿主默认语言 -> 英文兜底确定生效界面语种。
func effectiveLocale(requested, fallback domi18n.Locale) domi18n.Locale {
	if requested.IsValid() {
		return requested
	}
	if fallback.IsValid() {
		return fallback
	}
	return domi18n.LocaleEn
}

// resolveLocalizer 基于已加载双语词库与生效语种构造不可变 Localizer；词库未注入时返回 nil（由调用方回退默认英文）。
func resolveLocalizer(catalog *i18n.Catalog, requested, fallback domi18n.Locale) *i18n.Localizer {
	if catalog == nil || !catalog.IsValid() {
		return nil
	}
	return catalog.For(effectiveLocale(requested, fallback))
}

// wireEngine 供 CLI EngineFactory 按需装配完整 CLI 模式核心引擎，同步宿主交互提示语种，并执行启动期 O(1) 崩溃审计对账。
func wireEngine(
	ctx context.Context,
	opts cli.EngineInitOptions,
	stdin io.Reader,
	stdout io.Writer,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
) (cli.EngineHandle, error) {
	loc := resolveLocalizer(catalog, opts.Locale, defaultLocale)
	rt, err := wireRuntimeWithLocalizer(ctx, opts, runtimeModeCLI, stdin, stdout, loc)
	if err != nil {
		return cli.EngineHandle{}, err
	}
	return cli.EngineHandle{
		Runner:               rt.engine,
		Close:                rt.Close,
		LegacyConfigHintPath: rt.legacyConfigHintPath,
	}, nil
}

// wireRuntime 统一装配全部真实宿主适配器与核心引擎（使用默认英文交互渲染器），按严格启动正序登记逆序停机栈：
// Sys/Relay -> Audit -> Store -> Vault -> Engine（停机时自动逆序关闭，含可选 Entry 阶段）。
func wireRuntime(
	ctx context.Context,
	opts cli.EngineInitOptions,
	mode runtimeMode,
	stdin io.Reader,
	stdout io.Writer,
) (*wiredRuntime, error) {
	return wireRuntimeWithLocalizer(ctx, opts, mode, stdin, stdout, nil)
}

// wireRuntimeWithLocalizer 统一装配全部真实宿主适配器与核心引擎，并将可选 Localizer 注入宿主交互适配器。
// MCP 模式严格保证 engine.Config.OperatorReadFS == nil、Terminal == nil、Interaction == nil 与 AllowAdHocRules == false，
// 且将对账交由 MCPServer.Prepare(ctx) 统一执行。
func wireRuntimeWithLocalizer(
	ctx context.Context,
	opts cli.EngineInitOptions,
	mode runtimeMode,
	stdin io.Reader,
	stdout io.Writer,
	loc *i18n.Localizer,
) (rt *wiredRuntime, err error) {
	stack := newShutdownStack(defaultShutdownGrace)
	defer func() {
		if err != nil {
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), engineRollbackTimeout)
			defer cancel()
			_ = stack.Close(rbCtx)
		}
	}()

	adapters, err := assembleHostAdapters(ctx, opts, mode, stdin, stdout, loc, stack)
	if err != nil {
		return nil, err
	}

	engCfg := buildEngineConfig(adapters, mode)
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
		engine:               eng,
		engineCfg:            engCfg,
		env:                  adapters.env,
		entropy:              adapters.entropy,
		scopedFS:             adapters.scopedFS,
		readFS:               adapters.readFS,
		interaction:          adapters.interaction,
		vaultRouter:          adapters.vault.router,
		vaultKeyFiles:        adapters.vault.keyFilePaths,
		mcpDoc:               adapters.mcpDoc,
		legacyConfigHintPath: adapters.legacyConfigHintPath,
		homeDir:              adapters.homeDir,
		stateDir:             adapters.stateDir,
		auditRoot:            adapters.policyCfg.AuditRootDir,
		auditFile:            adapters.policyCfg.AuditFileOpt,
		shutdown:             stack,
		reconciled:           reconciled,
	}, nil
}

// buildEngineConfig 将装配完成的宿主出站适配器投影为不可变 engine.Config；
// 仅在 CLI 模式下注入 OperatorReadFS、Terminal、Interaction 并正向置 AllowAdHocRules=true，
// MCP 模式维持严格物理隔离（AllowAdHocRules=false、DisallowForwardAgent=true、零 OperatorReadFS/Terminal/Interaction，
// 顶层只读 AdHocRules 仍透传至核心供 InventoryService.ForMCPSandbox 保留防跨界投毒守卫；统一 DNSResolver 在双模式下按 OperatorFS 隔离注入）。
// （Process 供托管节点 ProxyCommand 与 RuleCommand MFA 在 dial.Dialer 中消费，MCPSession 侧已在 core/engine/internal/assembly 中强制置 nil）。
func buildEngineConfig(a hostAdapters, mode runtimeMode) engine.Config {
	cfg := engine.Config{
		Profile:                   a.policyCfg.Profile,
		Guardrail:                 a.policyCfg.Guardrail,
		Clock:                     a.clock,
		Entropy:                   a.entropy,
		AuditSink:                 a.auditSink,
		Reconciler:                a.reconciler,
		ScopedFS:                  a.scopedFS,
		HomeDir:                   algebraic.Some(a.homeDir),
		Env:                       a.env,
		Process:                   a.proc,
		AdHocRules:                a.policyCfg.AdHocRules,
		Vault:                     a.vault.router,
		VaultControl:              a.vault.control,
		VaultControlRouter:        a.vault.controlRouter,
		RequireExplicitVaultStore: a.vault.requireExplicitStore,
		VaultUnlockConfigSyncer:   a.invStore,
		DefaultVaultStore:         a.vault.defaultStore,
		DoctorConfigDir:           algebraic.Some(a.stateDir),
		DoctorConfigFile:          a.doctorConfigFile,
		DoctorVaultDirs:           a.vault.vaultDirs,
		DoctorRunDir:              a.doctorRunDir,
		Agent:                     a.sshAgent,
		InventoryStore:            a.invStore,
		JournalStore:              a.journalStore,
		Importers:                 a.importers,
		KnownStores:               a.vault.knownStores,
		DefaultExecution:          a.policyCfg.DefaultExecution,
		LegacyConfigDetectedPath:  a.legacyConfigDetectedPath,
		TUNDevice:                 a.tunDevice,
		DNSResolver:               a.dnsResolver,
		HasDNSOverride:            a.hasDNSOverride,
		GlobalOptions:             a.policyCfg.GlobalOptions,
		DiagnosticSink:            a.diagnosticSink,
	}
	switch mode {
	case runtimeModeCLI:
		cfg.OperatorReadFS = a.readFS
		cfg.Terminal = a.term
		cfg.AllowAdHocRules = true
		if a.interaction != nil {
			cfg.Interaction = a.interaction
		}
	case runtimeModeMCP:
		cfg.AllowAdHocRules = false
		cfg.DisallowForwardAgent = true
	}
	return cfg
}
