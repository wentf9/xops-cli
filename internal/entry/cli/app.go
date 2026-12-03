package cli

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const defaultShutdownTimeout = 5 * time.Second

// AppConfig 是构造完整 CLI 入站调度器 App 的全显式依赖注入规格。
// 必填字段与 Wave 1 完全一致；新增国际化词库、默认语言、子入口与宿主只读钩子均为可选字段，
// 子入口/钩子调用时若为 nil 一律失败关闭，Catalog 为 nil 时经内置 embed.FS 自动内存兜底英文。
type AppConfig struct {
	// BuildInfo 为由组合根注入的只读构建元信息。
	BuildInfo BuildInfo
	// EngineFactory 为按需初始化核心引擎的工厂回调（必填，仅在需要 Engine 的命令触发）。
	EngineFactory EngineFactory
	// Stdin 为命令标准输入流（为 nil 时使用空读取器）。
	Stdin io.Reader
	// Stdout 为命令标准输出流（必填）。
	Stdout io.Writer
	// Stderr 为命令标准错误流（必填）。
	Stderr io.Writer
	// ShutdownTimeout 可选配置命令退出期等待引擎与审计落盘收敛的最大时长（None 默认 5s）。
	ShutdownTimeout algebraic.Option[algebraic.Duration]
	// Catalog 为可选注入的国际化双语词库只读快照（nil 时经内置 embed.FS 内存加载，零触盘；非 nil 无效零值严格失败关闭返回 ErrInvalidConfig）。
	Catalog *i18n.Catalog
	// DefaultLocale 为宿主探测的默认界面语言（零值或非法时回退 LocaleEn）。
	DefaultLocale domi18n.Locale
	// LegacyConfigHintPath 为组合根在缺失 config.yaml 但探测到旧版 xops_config.yaml 时注入的纯数据提示路径（零触盘）。
	LegacyConfigHintPath string

	// RunTUI 为可选注入的 Bubble Tea v2 交互式终端工作台启动回调（供 `xops tui` 调用）。
	RunTUI TUIRunner
	// RunSFTPShell 为可选注入的交互式 SFTP Shell 启动回调（供 `xops sftp <target>` 调用）。
	RunSFTPShell SFTPShellRunner
	// RunMCP 为可选注入的 MCP 服务器启动回调（供 `xops mcp` 调用）。
	RunMCP MCPRunner
	// RunMuxDaemon 为可选注入的 ControlMaster 后台守护启动回调（供 `xops ssh -f` / `xops mux daemon` 调用）。
	RunMuxDaemon MuxDaemonRunner
	// SpawnDetachedMux 为可选注入的跨进程后台 muxdaemon 派生回调（ADR-019 D1；供 `xops ssh -f` 与 ControlPersist 自动拉起调用）。
	SpawnDetachedMux DetachedMuxSpawner
	// ReadAuditLog 为可选注入的本地审计日志只读查询钩子（供 `xops audit list/tail/inspect` 调用）。
	ReadAuditLog AuditLogReader
	// ReadOperatorFile 为可选注入的操作员本地文件受控只读钩子（供 playbook/config import/sftp write 调用）。
	ReadOperatorFile OperatorFileReader
	// ResolveWorkDir 为可选注入的当前工作目录解析钩子（供 scp 下载解析相对路径，零直调 os.Getwd）。
	ResolveWorkDir WorkDirResolver
	// ResolveHomeDir 为可选注入的用户主目录解析钩子（供 config import 展开字面量 ~/ 路径，零直调 os.UserHomeDir）。
	ResolveHomeDir HomeDirResolver
	// StdinIsTTY 为可选注入的标准输入 TTY 探测钩子（nil 严格失败关闭为 false，LayerEntry 零 os 导入）。
	StdinIsTTY func() bool
	// StderrIsTTY 为可选注入的标准错误 TTY 探测钩子（nil 严格失败关闭为 false，供 progressui 等使用）。
	StderrIsTTY func() bool
}

// App 是 XOps v2 的极薄 CLI 入站调度器（零业务逻辑、零全局状态、零 os.Exit）；
// 零值恒未初始化并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type App struct {
	buildInfo            BuildInfo
	engineFactory        EngineFactory
	stdin                io.Reader
	stdout               io.Writer
	stderr               io.Writer
	shutdownTimeout      time.Duration
	catalog              *i18n.Catalog
	defaultLocale        domi18n.Locale
	legacyConfigHintPath string
	hooks                clikit.SubEntryHooks
	valid                bool
}

// NewApp 校验必填流与引擎工厂并构造不可变 CLI App 实例。
func NewApp(cfg AppConfig) (*App, error) {
	if cfg.EngineFactory == nil {
		return nil, i18n.EF(ErrInvalidConfig, i18n.KeyCLINilEngineFactory)
	}
	if cfg.Stdout == nil || cfg.Stderr == nil {
		return nil, i18n.EF(ErrInvalidConfig, i18n.KeyCLINilStdStreams)
	}
	timeout, err := resolveShutdownTimeout(cfg.ShutdownTimeout)
	if err != nil {
		return nil, err
	}
	cat, err := resolveAppCatalog(cfg.Catalog)
	if err != nil {
		return nil, err
	}
	defLocale := cfg.DefaultLocale
	if !defLocale.IsValid() {
		defLocale = domi18n.LocaleEn
	}
	stdin := cfg.Stdin
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	return &App{
		buildInfo:            cfg.BuildInfo.Normalized(),
		engineFactory:        cfg.EngineFactory,
		stdin:                stdin,
		stdout:               cfg.Stdout,
		stderr:               cfg.Stderr,
		shutdownTimeout:      timeout,
		catalog:              cat,
		defaultLocale:        defLocale,
		legacyConfigHintPath: strings.TrimSpace(cfg.LegacyConfigHintPath),
		hooks: clikit.SubEntryHooks{
			RunTUI:           cfg.RunTUI,
			RunSFTPShell:     cfg.RunSFTPShell,
			RunMCP:           cfg.RunMCP,
			RunMuxDaemon:     cfg.RunMuxDaemon,
			SpawnDetachedMux: cfg.SpawnDetachedMux,
			ReadAuditLog:     cfg.ReadAuditLog,
			ReadOperatorFile: cfg.ReadOperatorFile,
			ResolveWorkDir:   cfg.ResolveWorkDir,
			ResolveHomeDir:   cfg.ResolveHomeDir,
			StdinIsTTY:       cfg.StdinIsTTY,
			StderrIsTTY:      cfg.StderrIsTTY,
		},
		valid: true,
	}, nil
}

func resolveShutdownTimeout(opt algebraic.Option[algebraic.Duration]) (time.Duration, error) {
	d, ok := opt.Get()
	if !ok {
		return defaultShutdownTimeout, nil
	}
	if !d.IsPositive() {
		return 0, i18n.EF(ErrInvalidConfig, i18n.KeyCLIShutdownTimeoutPositive)
	}
	return d.Std(), nil
}

func resolveAppCatalog(cat *i18n.Catalog) (*i18n.Catalog, error) {
	if cat != nil {
		if !cat.IsValid() {
			return nil, i18n.EF(ErrInvalidConfig, i18n.KeyCLIInvalidConfig)
		}
		return cat, nil
	}
	loaded, err := i18n.LoadCatalog()
	if err != nil {
		return nil, i18n.WrapS(ErrInvalidConfig, err, i18n.KeyCLIInvalidConfig)
	}
	return loaded, nil
}

// Run 统一执行命令/选项感知预扫描（--lang 与 --json）、全局前置选项解析与子命令分发，并返回确定性退出码（不调用 os.Exit）。
func (a *App) Run(ctx context.Context, args []string) int {
	if a == nil || !a.valid {
		return clikit.ExitGeneral
	}
	rt := a.newRuntime(clikit.CommonFlags{}, a.defaultLocale)
	if ctx == nil {
		rt.WriteErr(rt.Loc().RenderError(i18n.E(i18n.KeyCLINilContext)))
		return clikit.ExitGeneral
	}
	pre, langErr := clikit.ScanPreFlags(args)
	if langErr != nil {
		return rt.Fail(clikit.ExitUsage, pre.JSON, langErr)
	}
	effectiveLocale := a.defaultLocale
	if loc, ok := pre.Locale.Get(); ok && loc.IsValid() {
		effectiveLocale = loc
	}
	rt.Localizer = a.catalog.For(effectiveLocale)
	prefixParsed, global, err := parseCommonSpecArgs(clispec.RootPrefix(), args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, pre.JSON, err)
	}
	rest := prefixParsed.PassThrough
	if len(rest) == 0 {
		writeRootHelp(a.stdout, rt.Loc())
		return clikit.ExitOK
	}
	cmd, subArgs := rest[0], rest[1:]
	finalJSON := pre.JSON
	if prefixParsed.HasDash {
		var subErr error
		effectiveLocale, finalJSON, subErr = mergePostDashPreScan(cmd, subArgs, effectiveLocale, finalJSON)
		if subErr != nil {
			// R-M9/R-M15: 第二段 --lang 非法时回退至宿主默认语种，严禁泄露前缀语种。
			rt.Localizer = a.catalog.For(a.defaultLocale)
			return rt.Fail(clikit.ExitUsage, finalJSON, subErr)
		}
		rt.Localizer = a.catalog.For(effectiveLocale)
	}
	global.Locale = algebraic.Some(effectiveLocale)
	rt.Global = global
	rt.PreScannedJSON = algebraic.Some(finalJSON)
	return a.routeCommand(ctx, rt, prefixParsed.HasDash, cmd, subArgs)
}

func (a *App) routeCommand(ctx context.Context, rt *clikit.Runtime, hasDash bool, cmd string, subArgs []string) int {
	if !hasDash {
		switch cmd {
		case "-h", "--help":
			return a.runHelp(rt, subArgs)
		case "-V", "--version":
			return a.runVersion(rt, subArgs)
		}
	}
	return a.dispatchCommand(ctx, rt, cmd, subArgs)
}

func unknownFallbackSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "fallback",
		StopPolicy:  cliflag.StopAtDash,
		AllowCommon: true,
	}
}

// mergePostDashPreScan 在根级 `--` 剥离后对字面子命令及其独立选项空间执行第二段 PreScan，
// 并按末次覆盖语义合并至根级预扫描结果（ADR-022 R-M15）；严禁映射 `-h`/`--help`/`-V`/`--version` 快捷开关。
func mergePostDashPreScan(
	cmd string,
	subArgs []string,
	baseLocale domi18n.Locale,
	baseJSON bool,
) (domi18n.Locale, bool, error) {
	subSpec, ok := cliflag.FindSubcommand(clispec.Root(), cmd)
	if !ok {
		subSpec = unknownFallbackSpec()
	}
	subPre, subErr := cliflag.PreScanCommand(subSpec, subArgs)
	finalJSON := baseJSON
	if v, hasExplicit := subPre.JSONExplicit.Get(); hasExplicit {
		finalJSON = v
	}
	if subErr != nil {
		return baseLocale, finalJSON, subErr
	}
	effLocale := baseLocale
	if loc, hasLoc := subPre.Locale.Get(); hasLoc && loc.IsValid() {
		effLocale = loc
	}
	return effLocale, finalJSON, nil
}

func (a *App) newRuntime(global clikit.CommonFlags, locale domi18n.Locale) *clikit.Runtime {
	return &clikit.Runtime{
		Stdin:                a.stdin,
		Stdout:               a.stdout,
		Stderr:               a.stderr,
		EngineFactory:        a.engineFactory,
		ShutdownTimeout:      a.shutdownTimeout,
		Hooks:                a.hooks,
		Global:               global,
		Catalog:              a.catalog,
		Localizer:            a.catalog.For(locale),
		LegacyConfigHintPath: a.legacyConfigHintPath,
	}
}

func (a *App) dispatchCommand(ctx context.Context, rt *clikit.Runtime, cmd string, subArgs []string) int {
	sub, ok := cliflag.FindSubcommand(clispec.Root(), cmd)
	if !ok {
		return failUnknownCommand(rt, cmd, subArgs)
	}
	switch sub.Name {
	case "help":
		return a.runHelp(rt, subArgs)
	case "version":
		return a.runVersion(rt, subArgs)
	case "ssh":
		return cmdssh.RunSSH(ctx, rt, subArgs)
	case "exec":
		return cmdssh.RunExec(ctx, rt, subArgs)
	case "tunnel":
		return cmdssh.RunTunnel(ctx, rt, subArgs)
	case "mux":
		return cmdssh.RunMux(ctx, rt, subArgs)
	case "scp":
		return cmdtransfer.RunSCP(ctx, rt, subArgs)
	case "sftp":
		return cmdtransfer.RunSFTP(ctx, rt, subArgs)
	case "hosts":
		return cmdasset.RunHosts(ctx, rt, subArgs)
	case "creds":
		return cmdasset.RunVault(ctx, rt, subArgs)
	case "config":
		return cmdasset.RunConfig(ctx, rt, subArgs)
	case "playbook":
		return cmdops.RunPlaybook(ctx, rt, subArgs)
	case "doctor":
		return cmdops.RunDoctor(ctx, rt, subArgs)
	case "audit":
		return cmdops.RunAudit(ctx, rt, subArgs)
	case "mcp":
		return cmdops.RunMCP(ctx, rt, subArgs)
	case "tui":
		return cmdops.RunTUI(ctx, rt, subArgs)
	default:
		return failUnknownCommand(rt, cmd, subArgs)
	}
}

func failUnknownCommand(rt *clikit.Runtime, cmd string, subArgs []string) int {
	return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(unknownFallbackSpec(), subArgs), i18n.EF(ErrUsage, i18n.KeyCLIUnknownCommand, i18n.BoundStr("cmd", cmd)))
}

// parseCommonSpecArgs 委托 cliflag.Parse 解析仅接受通用标志的根级规格（RootPrefix / Help / Version，R-B5）：
// 命中独立 `-h`/`--help`（且未设 DisableHelpShort）时先经 clikit.ResolveHelpCommon 收口 `--lang`/`--json`（R-N7）。
func parseCommonSpecArgs(spec cliflag.CommandSpec, args []string) (cliflag.Parsed, clikit.CommonFlags, error) {
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return cliflag.Parsed{}, clikit.CommonFlags{}, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		return parsed, helpCommon, hErr
	}
	var cf clikit.CommonFlags
	for _, occ := range parsed.Occurrences {
		handled, applyErr := clikit.ApplyCommonOccurrence(occ, &cf)
		if applyErr != nil {
			return cliflag.Parsed{}, clikit.CommonFlags{}, applyErr
		}
		if !handled {
			return cliflag.Parsed{}, clikit.CommonFlags{}, i18n.EF(ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
	}
	return parsed, cf, nil
}

func (a *App) runHelp(rt *clikit.Runtime, args []string) int {
	spec := clispec.Help()
	parsed, cf, err := parseCommonSpecArgs(spec, args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(spec, args), err)
	}
	rt = rt.WithCommon(cf)
	jsonErrMode := rt.EffectiveJSONFromCommon(cf)
	topics := parsed.Positionals
	if len(topics) == 0 {
		writeRootHelp(a.stdout, rt.Loc())
		return clikit.ExitOK
	}
	if len(topics) > 1 {
		return rt.Fail(clikit.ExitUsage, jsonErrMode, i18n.EF(ErrUsage, i18n.KeyCLIHelpTooManyTopics, i18n.BoundStr("args", strings.Join(topics, " "))))
	}
	text, ok := lookupHelpTopic(rt.Loc(), topics[0])
	if !ok {
		return rt.Fail(clikit.ExitUsage, jsonErrMode, i18n.EF(ErrUsage, i18n.KeyCLIUnknownHelpTopic, i18n.BoundStr("topic", topics[0])))
	}
	_, _ = io.WriteString(a.stdout, text)
	return clikit.ExitOK
}

// runVersion 仅渲染显式注入的 BuildInfo（支持 --json / --lang / --help），绝不初始化 Engine 或触碰任何本地状态目录。
func (a *App) runVersion(rt *clikit.Runtime, args []string) int {
	spec := clispec.Version()
	parsed, cf, err := parseCommonSpecArgs(spec, args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(spec, args), err)
	}
	rt = rt.WithCommon(cf)
	if cf.ShowHelp {
		writeVersionHelp(a.stdout, rt.Loc())
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(cf)
	if len(parsed.Positionals) > 0 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(ErrUsage, i18n.KeyCLIVersionInvalidArg, i18n.BoundStr("arg", parsed.Positionals[0])))
	}
	return rt.WriteResult(jsonOut, NewVersionView(a.buildInfo), func(w io.Writer) {
		_, _ = io.WriteString(w, FormatVersionLocalized(rt.Loc(), a.buildInfo))
	})
}
