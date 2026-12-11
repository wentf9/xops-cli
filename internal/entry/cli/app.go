package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const defaultShutdownTimeout = 5 * time.Second

type AppConfig struct {
	BuildInfo            BuildInfo
	EngineFactory        EngineFactory
	Stdin                io.Reader
	Stdout               io.Writer
	Stderr               io.Writer
	ShutdownTimeout      algebraic.Option[algebraic.Duration]
	Catalog              *i18n.Catalog
	DefaultLocale        domi18n.Locale
	LegacyConfigHintPath string

	RunTUI            TUIRunner
	RunSFTPShell      SFTPShellRunner
	RunMCP            MCPRunner
	RunMuxDaemon      MuxDaemonRunner
	SpawnDetachedMux  DetachedMuxSpawner
	ReadAuditLog      AuditLogReader
	ReadOperatorFile  OperatorFileReader
	WriteOperatorFile OperatorFileWriter
	InitConfig        ConfigInitializer
	RunUpgrade        UpgradeRunner
	ResolveWorkDir    WorkDirResolver
	ResolveHomeDir    HomeDirResolver
	StdinIsTTY        func() bool
	StdoutIsTTY       func() bool
	StderrIsTTY       func() bool
	HostColor         termstyle.HostCaps
}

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
	hostColor            termstyle.HostCaps
	hooks                clikit.SubEntryHooks
	valid                bool
}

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
		hostColor:            cfg.HostColor,
		hooks: clikit.SubEntryHooks{
			RunTUI:            cfg.RunTUI,
			RunSFTPShell:      cfg.RunSFTPShell,
			RunMCP:            cfg.RunMCP,
			RunMuxDaemon:      cfg.RunMuxDaemon,
			SpawnDetachedMux:  cfg.SpawnDetachedMux,
			ReadAuditLog:      cfg.ReadAuditLog,
			ReadOperatorFile:  cfg.ReadOperatorFile,
			WriteOperatorFile: cfg.WriteOperatorFile,
			InitConfig:        cfg.InitConfig,
			RunUpgrade:        cfg.RunUpgrade,
			ResolveWorkDir:    cfg.ResolveWorkDir,
			ResolveHomeDir:    cfg.ResolveHomeDir,
			StdinIsTTY:        cfg.StdinIsTTY,
			StdoutIsTTY:       cfg.StdoutIsTTY,
			StderrIsTTY:       cfg.StderrIsTTY,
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

func (a *App) Run(ctx context.Context, args []string) int {
	if a == nil || !a.valid {
		return clikit.ExitGeneral
	}
	rt := a.newRuntime(clikit.CommonFlags{}, a.defaultLocale)
	if ctx == nil {
		rt.WriteErr(rt.Loc().RenderError(i18n.E(i18n.KeyCLINilContext)))
		return clikit.ExitGeneral
	}
	pre, preErr := clikit.ScanPreFlags(args)
	rt.PreScannedColor = pre.Color
	effectiveLocale := a.defaultLocale
	if loc, ok := pre.Locale.Get(); ok && loc.IsValid() {
		effectiveLocale = loc
	}
	rt.Localizer = a.catalog.For(effectiveLocale)
	if preErr != nil {
		return rt.Fail(clikit.ExitUsage, pre.JSON, preErr)
	}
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
	finalColor := pre.Color
	if prefixParsed.DashPos.IsSome() {
		var subErr error
		effectiveLocale, finalJSON, finalColor, subErr = mergePostDashPreScan(cmd, subArgs, effectiveLocale, finalJSON, finalColor)
		rt.PreScannedColor = finalColor
		if subErr != nil {
			rt.Localizer = a.localizerFor(effectiveLocale)
			return rt.Fail(clikit.ExitUsage, finalJSON, subErr)
		}
		rt.Localizer = a.localizerFor(effectiveLocale)
	}
	global.Locale = algebraic.Some(effectiveLocale)
	if m, ok := finalColor.Get(); ok && m.IsValid() {
		global.Color = algebraic.Some(m)
	}
	rt.Global = global
	rt.PreScannedJSON = algebraic.Some(finalJSON)
	rt.PreScannedColor = finalColor
	return a.routeCommand(ctx, rt, prefixParsed.DashPos.IsSome(), cmd, subArgs)
}

func (a *App) routeCommand(ctx context.Context, rt *clikit.Runtime, hasDash bool, cmd string, subArgs []string) int {
	if !hasDash {
		switch cmd {
		case "-h", "--help":
			return a.runHelp(ctx, rt.WithCommandPath("help"), subArgs)
		case "-V", "--version":
			return a.runVersion(rt.WithCommandPath("version"), subArgs)
		}
	}
	return a.dispatchCommand(ctx, rt, cmd, subArgs)
}

func unknownFallbackSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "fallback",
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsFull,
	}
}

func (a *App) localizerFor(loc domi18n.Locale) *i18n.Localizer {
	if !loc.IsValid() {
		return a.catalog.For(a.defaultLocale)
	}
	return a.catalog.For(loc)
}

func mergePostDashPreScan(
	cmd string,
	subArgs []string,
	baseLocale domi18n.Locale,
	baseJSON bool,
	baseColor algebraic.Option[termstyle.Mode],
) (domi18n.Locale, bool, algebraic.Option[termstyle.Mode], error) {
	subSpec, ok := cliflag.FindSubcommand(clispec.Root(), cmd)
	if !ok {
		subSpec = unknownFallbackSpec()
	}
	subPre, subErr := cliflag.PreScanCommand(subSpec, subArgs)
	finalJSON := baseJSON
	if v, hasExplicit := subPre.JSONExplicit.Get(); hasExplicit {
		finalJSON = v
	}
	finalColor := baseColor
	if m, hasColor := subPre.Color.Get(); hasColor && m.IsValid() {
		finalColor = algebraic.Some(m)
	}
	if subErr != nil && subPre.LocaleInvalid {
		return domi18n.LocaleInvalid, finalJSON, finalColor, subErr
	}
	effLocale := baseLocale
	if loc, hasLoc := subPre.Locale.Get(); hasLoc && loc.IsValid() {
		effLocale = loc
	}
	return effLocale, finalJSON, finalColor, subErr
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
		HostColor:            a.hostColor,
	}
}

func (a *App) dispatchCommand(ctx context.Context, rt *clikit.Runtime, cmd string, subArgs []string) int {
	sub, ok := cliflag.FindSubcommand(clispec.Root(), cmd)
	if !ok {
		return failUnknownCommand(rt, cmd, subArgs)
	}
	rt = rt.WithCommandPath(resolveHelpCommandPath(cmd, subArgs))
	switch sub.Name {
	case "help":
		return a.runHelp(ctx, rt, subArgs)
	case "version":
		return a.runVersion(rt, subArgs)
	case "upgrade":
		return cmdops.RunUpgrade(ctx, rt, subArgs)
	case "init":
		return cmdasset.RunInit(ctx, rt, subArgs)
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
	jsonOut := rt.EffectiveJSONForSpec(unknownFallbackSpec(), subArgs)
	code := rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(ErrUsage, i18n.KeyCLIUnknownCommand, i18n.BoundStr("cmd", cmd)))
	if !jsonOut {
		if hint := suggestRootCommandHint(rt.Loc(), cmd); hint != "" {
			_, _ = fmt.Fprintln(rt.Stderr, rt.StderrStyle(false).Hint(hint))
		}
	}
	return code
}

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

func (a *App) runHelp(ctx context.Context, rt *clikit.Runtime, args []string) int {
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
	if len(topics) == 1 {
		if text, ok := lookupHelpTopic(rt.Loc(), topics[0]); ok {
			_, _ = io.WriteString(a.stdout, text)
			return clikit.ExitOK
		}
		if text, ok := lookupGuideHelpTopic(rt.Loc(), topics[0]); ok {
			_, _ = io.WriteString(a.stdout, text)
			return clikit.ExitOK
		}
		return failUnknownHelpTopic(rt, jsonErrMode, topics)
	}
	if sub, ok := clispec.Lookup(topics...); ok && topics[0] != "help" && sub.Name != "" {
		helpArgs := make([]string, 0, len(topics))
		helpArgs = append(helpArgs, topics[1:]...)
		helpArgs = append(helpArgs, "--help")
		return a.dispatchCommand(ctx, rt, topics[0], helpArgs)
	}
	return failUnknownHelpTopic(rt, jsonErrMode, topics)
}

func failUnknownHelpTopic(rt *clikit.Runtime, jsonOut bool, topics []string) int {
	topicStr := strings.Join(topics, " ")
	code := rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(ErrUsage, i18n.KeyCLIUnknownHelpTopic, i18n.BoundStr("topic", topicStr)))
	if !jsonOut {
		if hint := suggestHelpTopicHint(rt.Loc(), topics); hint != "" {
			_, _ = fmt.Fprintln(rt.Stderr, rt.StderrStyle(false).Hint(hint))
		}
	}
	return code
}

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
