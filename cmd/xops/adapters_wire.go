package main

import (
	"context"
	"io"
	"os"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/host/audit"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/agent"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/host/sys/sshfp"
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
	// 登记 Sys/Relay 阶段：停机逆序中恒处于最后释放（晚于 Audit 与 Store）。
	stack.Add("sys", func(context.Context) error { return nil })

	var localID ports.LocalIdentityInfo
	var err error
	if a.homeDir, a.stateDir, localID, err = resolveHostDirs(a.env); err != nil {
		return hostAdapters{}, err
	}
	// 先校验模式相关入口前置约束（含显式 `-F <configfile>` 存在性校验），避免配置错误时提前触碰 audit 目录。
	if err = initModeSpecificAdapters(ctx, opts, mode, localID, stdin, stdout, loc, &a); err != nil {
		return hostAdapters{}, err
	}
	if err = initStoreAndPolicy(ctx, opts, mode, localID, &a, stack); err != nil {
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
	if a.importers, err = buildFormatImporters(localID); err != nil {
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
	ctx context.Context,
	opts cli.EngineInitOptions,
	mode runtimeMode,
	localID ports.LocalIdentityInfo,
	stdin io.Reader,
	stdout io.Writer,
	loc *i18n.Localizer,
	a *hostAdapters,
) error {
	if mode == runtimeModeMCP {
		// MCP 严格沙箱边界：物理不注入 OperatorReadFS、Interaction 与本地 TTY 终端，仅暴露 ScopedRootFS。
		if trimmed := strings.TrimSpace(opts.OpenSSHConfigFile); trimmed != "" && !strings.EqualFold(trimmed, "none") {
			openSSH, err := buildOpenSSHSource(ctx, trimmed, a.homeDir, localID, a.scopedFS, osfs.NewOperatorReadFS())
			if err != nil {
				return err
			}
			a.openSSH = openSSH
		}
		return nil
	}
	a.readFS = osfs.NewOperatorReadFS()
	a.canonicalResolver = sys.NewCanonicalResolver()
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
	if a.sshfpLookup, err = sshfp.NewSystemLookup(sshfp.Spec{
		OperatorFS: a.readFS,
		Entropy:    a.entropy,
	}); err != nil {
		return i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompSSHFPLookupAdapter)))
	}
	if a.openSSH, err = buildOpenSSHSource(ctx, opts.OpenSSHConfigFile, a.homeDir, localID, a.scopedFS, a.readFS); err != nil {
		return err
	}
	return nil
}

func buildFormatImporters(localID ports.LocalIdentityInfo) ([]ports.FormatImporter, error) {
	openSSHImp, err := store.NewOpenSSHImporter(store.OpenSSHImporterSpec{
		LocalIdentity: algebraic.Some(localID),
	})
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompOpenSSHImporter)))
	}
	csvImp, err := store.NewCSVImporter(store.CSVImporterSpec{})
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
