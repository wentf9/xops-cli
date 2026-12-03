package main

import (
	"context"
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
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/agent"
	sysdns "github.com/wentf9/xops-cli/internal/host/sys/dns"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/host/sys/tun"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// assembleHostAdapters 按依赖正序初始化全部宿主出站适配器，并在停机栈中登记逆序清理钩子。
func assembleHostAdapters(
	ctx context.Context,
	opts cli.EngineInitOptions,
	mode runtimeMode,
	stdin io.Reader,
	stdout io.Writer,
	loc *i18n.Localizer,
	stack *shutdownStack,
) (hostAdapters, error) {
	var a hostAdapters
	a.scopedFS = osfs.NewScopedRootFS()
	a.clock = sys.NewSystemClock()
	a.entropy = sys.NewCryptoEntropy()
	a.env = newHomeAwareEnv(sys.NewSystemEnv())
	a.proc = sys.NewSystemProcess()
	a.sshAgent = agent.NewSystemAgent(agent.Spec{Env: a.env})
	a.tunDevice = tun.NewSystemTUNDevice()
	a.diagnosticSink = opts.DiagnosticSink
	// 登记 Sys/Relay 阶段：停机逆序中恒处于最后释放（晚于 Audit 与 Store），经延迟槽位关闭统一 DNS 解析器释放连接池。
	var closeDNS func() error
	stack.Add("sys", func(context.Context) error {
		if closeDNS != nil {
			return closeDNS()
		}
		return nil
	})

	var localID ports.LocalIdentityInfo
	var err error
	if a.homeDir, a.stateDir, localID, err = resolveHostDirs(a.env); err != nil {
		return hostAdapters{}, err
	}
	// 先按运行模式装配受控本机交互与操作员读取端口（MCP 模式物理零注入），避免配置错误时提前触碰 audit 目录。
	if err = initModeSpecificAdapters(mode, stdin, stdout, loc, &a); err != nil {
		return hostAdapters{}, err
	}
	if err = initStoreAndPolicy(ctx, opts, mode, localID, &a, stack); err != nil {
		return hostAdapters{}, err
	}
	if err = initUnifiedDNSAdapter(opts, mode, &a, &closeDNS); err != nil {
		return hostAdapters{}, err
	}
	return a, nil
}

func initStoreAndPolicy(
	ctx context.Context,
	opts cli.EngineInitOptions,
	mode runtimeMode,
	localID ports.LocalIdentityInfo,
	a *hostAdapters,
	stack *shutdownStack,
) error {
	var err error
	if a.invStore, err = store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: a.scopedFS,
		RootDir:  a.stateDir,
	}); err != nil {
		return i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompInventoryStore)))
	}
	cfgExists, err := a.invStore.StatConfig(ctx)
	if err != nil {
		return i18n.Wrap(err, i18n.KeyCmdLoadConfigFailed)
	}
	// 无条件只读 Lstat 探测旧版 xops_config.yaml：共存诊断通道始终送入 engine.Config 供 xops doctor 报告，
	// 而 CLI stderr 迁移提示通道仅在 config.yaml 尚未建立时开启，避免共存态普通命令噪音（ADR-018 §4）。
	detectedLegacy := detectLegacyConfigPath(a.scopedFS, a.env, a.stateDir, a.homeDir)
	a.legacyConfigDetectedPath = detectedLegacy
	if !cfgExists {
		a.legacyConfigHintPath = detectedLegacy
	}
	doc, _, err := a.invStore.LoadDocument(ctx)
	if err != nil {
		return i18n.Wrap(err, i18n.KeyCmdLoadConfigFailed)
	}
	a.mcpDoc = doc.MCP
	if a.policyCfg, err = resolveDocumentConfig(doc, opts.PolicyProfile, mode, a.stateDir, a.homeDir); err != nil {
		return err
	}
	if cfgDest, cErr := pathalg.ParseLocalRootedDest("config.yaml"); cErr == nil {
		a.doctorConfigFile = algebraic.Some(cfgDest)
	}
	if runDir, rErr := a.policyCfg.AuditRootDir.JoinComponent("run"); rErr == nil {
		a.doctorRunDir = algebraic.Some(runDir)
	}
	if a.journalStore, err = store.NewWALJournalStore(store.JournalStoreSpec{
		ScopedFS: a.scopedFS,
		RootDir:  a.stateDir,
	}); err != nil {
		return i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompWALJournalStore)))
	}
	if a.importers, err = buildFormatImporters(mode, localID, a.homeDir, a.scopedFS, a.readFS); err != nil {
		return err
	}
	if a.auditSink, a.reconciler, err = buildAuditAdapters(
		a.scopedFS, a.policyCfg.AuditRootDir, a.policyCfg.AuditFileOpt, a.entropy,
	); err != nil {
		return err
	}
	stack.Add("audit", func(context.Context) error { return a.auditSink.Close() })
	stack.Add("store", func(context.Context) error { return nil })

	a.vault, err = buildVaultAdapters(doc.Vault, doc.Inventory.KnownStores, vaultWireDeps{
		scopedFS: a.scopedFS,
		stateDir: a.stateDir,
		homeDir:  a.homeDir,
		clock:    a.clock,
		env:      a.env,
		entropy:  a.entropy,
		proc:     a.proc,
		mode:     mode,
	})
	if err != nil {
		return err
	}
	stack.Add("vault", func(context.Context) error { return a.vault.router.Close() })
	return nil
}

func initModeSpecificAdapters(
	mode runtimeMode,
	stdin io.Reader,
	stdout io.Writer,
	loc *i18n.Localizer,
	a *hostAdapters,
) error {
	if mode != runtimeModeCLI {
		// 非 CLI 模式（含 MCP 严格沙箱边界）：物理不注入 OperatorReadFS、Interaction 与本地 TTY 终端，仅暴露 ScopedRootFS。
		return nil
	}
	a.readFS = osfs.NewOperatorReadFS()
	var err error
	if a.term, err = buildTerminalAdapter(stdin, stdout); err != nil {
		return i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompTerminalAdapter)))
	}
	if a.interaction, err = buildInteractionAdapter(stdin, stdout, loc); err != nil {
		return i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompInteractionAdapter)))
	}
	a.interaction.SetAskpassConfig(interact.AskpassConfig{
		Env:    a.env,
		ReadFS: a.readFS,
	})
	return nil
}

// initUnifiedDNSAdapter 按「CLI --dns-server > XOPS_DNS_SERVERS > config.yaml dns: > 默认系统 DNS」优先级装配统一网络 DNS 解析层：
// 若显式传入 CLI --dns-server 或非空白 XOPS_DNS_SERVERS 但存在空段或非法服务器规格，则经 domdns.ParseServerSpecList 严格失败关闭而不回落 config.yaml；
// CLI 模式注入 a.readFS 支撑 Unix /etc/resolv.conf SSHFP 回退；MCP 模式强制 OperatorFS == nil 维持物理隔离。
func initUnifiedDNSAdapter(opts cli.EngineInitOptions, mode runtimeMode, a *hostAdapters, closeDNS *func() error) error {
	effCfg := a.policyCfg.DNSConfig
	if !effCfg.IsValid() {
		effCfg = domdns.DefaultConfig()
	}
	overrideSpecs, hasOverride, err := collectOverrideDNSServers(opts.DNSServers, a.env)
	if err != nil {
		return err
	}
	if hasOverride {
		if effCfg, err = effCfg.WithOverrideServerSpecs(overrideSpecs); err != nil {
			return i18n.WrapS(engine.ErrInvalidConfig, err, i18n.KeyCmdConfigDecodeFailed, i18n.Str("field", "dns"))
		}
		a.hasDNSOverride = true
	}
	var opFS ports.OperatorReadFS
	if mode == runtimeModeCLI {
		opFS = a.readFS
	}
	dnsRes, err := sysdns.NewResolver(sysdns.Spec{
		Config:            effCfg,
		HasExplicitConfig: true,
		OperatorFS:        opFS,
		Entropy:           a.entropy,
	})
	if err != nil {
		return i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompSSHFPLookupAdapter)))
	}
	a.dnsResolver = dnsRes
	*closeDNS = dnsRes.Close
	return nil
}

// collectOverrideDNSServers 按 CLI > XOPS_DNS_SERVERS 优先级解析运行期覆盖 DNS 服务器规格：
//   - XOPS_DNS_SERVERS 整体为空或纯空白时视为未设置并回落 config.yaml；
//   - 任何显式 CLI 切片或非纯空白环境变量一律委托 domdns.ParseServerSpecList 严格校验，
//     拒绝空段（如 "1.1.1.1,,8.8.8.8" / ","）及非法规格并返回同时匹配 engine.ErrInvalidConfig 与 domdns.ErrInvalidConfig 的错误。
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

// buildFormatImporters 构造 OpenSSH 与 CSV 导入器（ADR-021 §5.5 / R-B4 / R-B9）：
// 仅在显式 CLI 模式下向 OpenSSHImporter 注入 ReadFS/ScopedFS/HomeDir 并向 CSVImporter 注入 ReadFS，
// 符号链接策略完全由每次导入请求的 FileImportOptions.SymlinkPolicy 驱动（零值默认 SymlinkReject，组合根零硬编码放行）；
// MCP 与未知模式严格维持纯流无盘形态（ReadFS == nil），离线文件导入物理不可达。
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
	if mode == runtimeModeCLI {
		openSSHSpec.ReadFS = readFS
		openSSHSpec.ScopedFS = scopedFS
		openSSHSpec.HomeDir = homeDir.String()
		csvSpec.ReadFS = readFS
	}
	openSSHImp, err := store.NewOpenSSHImporter(openSSHSpec)
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompOpenSSHImporter)))
	}
	csvImp, err := store.NewCSVImporter(csvSpec)
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompCSVImporter)))
	}
	return []ports.FormatImporter{openSSHImp, csvImp}, nil
}

// buildTerminalAdapter 按注入流类型构造本机终端适配器：
//   - 当 stdin 与 stdout 均为非 nil *os.File 时绑定对应 OS 文件句柄（sys.NewFileTerminal）；
//   - 当为自定义缓冲/管道流时构造非交互流终端（sys.NewStreamTerminal），避免误探测父进程 TTY。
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

// buildInteractionAdapter 按注入流类型构造交互确认与口令输入适配器，并绑定初始本地化渲染器：
//   - 当直接绑定进程 os.Stdin/os.Stdout 时使用 NewTTYInteraction（支持 Unix /dev/tty 回退）；
//   - 当为显式 *os.File 时使用 NewFileInteraction（不回退 /dev/tty）；
//   - 当为内存流或测试缓冲时使用非交互 NewStreamInteraction（避免测试误触发真实控制终端）。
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
