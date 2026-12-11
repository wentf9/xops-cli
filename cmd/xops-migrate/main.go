// Command xops-migrate 是 XOps v2 独立配置与 Playbook 迁移入口，只读解析旧资产并经 ScopedRootFS 原子落盘。
//
// Frozen / Maintenance-Only: v0.12.0-v0.16.0 -> v0.17.0+ bridge (blocking upgrade fixes only); planned removal after two releases (v0.19.0).
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/buildinfo"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	exitOK      = 0
	exitGeneral = 1
	exitUsage   = 2
)

var errCLIUsage = cliflag.ErrUsage

type cliDeps struct {
	Stdin                    io.Reader
	Stdout                   io.Writer
	Stderr                   io.Writer
	IsTTY                    *bool
	HostColor                *termstyle.HostCaps
	Env                      ports.EnvPort
	ScopedFS                 ports.ScopedRootFS
	Entropy                  ports.Entropy
	Clock                    ports.Clock
	Process                  ports.ProcessPort
	Interaction              ports.InteractionPort
	Prompter                 wizard.Prompter
	BuildInfo                *buildInfo
	WorkDir                  pathalg.LocalDir
	LegacyKeychainReader     legacyvault.LegacyKeychainReader
	MacOSProber              legacyvault.MacOSLegacySlotProber
	TargetVaultOpener        apply.TargetVaultOpener
	LegacyPassphraseProvider apply.PassphraseProvider
	TargetPassphraseProvider apply.PassphraseProvider
}

type cliRuntime struct {
	deps          cliDeps
	stdin         io.Reader
	stdout        io.Writer
	stderr        io.Writer
	env           ports.EnvPort
	catalog       *i18n.Catalog
	defaultLocale domi18n.Locale
	loc           *i18n.Localizer
	jsonOut       bool
	preJSON       algebraic.Option[bool]
	hostColor     termstyle.HostCaps
	colorMode     algebraic.Option[termstyle.Mode]
	buildInfo     buildInfo
}

type cliErrorJSON struct {
	OK        bool   `json:"ok"`
	ErrorCode string `json:"error_code"`
	Message   string `json:"message"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), sys.ShutdownSignals()...)
	defer stop()
	os.Exit(runCLI(ctx, os.Args[1:], cliDeps{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}))
}

func runCLI(ctx context.Context, args []string, deps cliDeps) int {
	if ctx == nil {
		ctx = context.Background()
	}
	stdin, stdout, stderr := normalizeStreams(deps)
	catalog, err := i18n.LoadCatalog()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "xops-migrate: %v\n", err)
		return exitGeneral
	}
	env := resolveEnvPort(deps.Env)
	defaultLocale := sys.DetectLocale(env)
	bInfo := resolveInjectedBuildInfo(deps.BuildInfo)
	hostColor, restoreColor := resolveHostColor(deps.HostColor, env, stdout, stderr)
	defer restoreColor()

	pre, preErr := scanPreFlags(args)
	effLocale := defaultLocale
	if locOpt, ok := pre.locale.Get(); ok && locOpt.IsValid() {
		effLocale = locOpt
	}
	rt := &cliRuntime{
		deps:          deps,
		stdin:         stdin,
		stdout:        stdout,
		stderr:        stderr,
		env:           env,
		catalog:       catalog,
		defaultLocale: defaultLocale,
		loc:           catalog.For(effLocale),
		jsonOut:       pre.jsonOut,
		preJSON:       pre.jsonExplicit,
		hostColor:     hostColor,
		colorMode:     pre.colorMode,
		buildInfo:     bInfo,
	}
	if preErr != nil {
		return rt.fail(exitUsage, pre.jsonOut, preErr)
	}
	return rt.dispatch(ctx, args)
}

func (rt *cliRuntime) dispatch(ctx context.Context, args []string) int {
	gFlags, cmd, rest, err := parseGlobalArgs(args)
	if err != nil {
		return rt.failSubParseError(preScanGlobal, args, gFlags.common, err)
	}
	if !rt.preJSON.IsSome() && gFlags.common.jsonExplicit {
		rt.jsonOut = gFlags.common.jsonOut
	}
	if rt.colorMode.IsNone() {
		if m, ok := gFlags.common.colorMode.Get(); ok && m.IsValid() {
			rt.colorMode = algebraic.Some(m)
		}
	}
	if gFlags.showHelp {
		return rt.runHelp(rest)
	}
	if gFlags.showVersion {
		return rt.runVersion(rest)
	}
	if cmd == "" {
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpRoot))
		return exitOK
	}
	if gFlags.hasDash {
		if err := rt.mergePostDashPreScan(cmd, rest); err != nil {
			return rt.fail(exitUsage, rt.jsonOut, err)
		}
	}
	return rt.dispatchSubcommand(ctx, cmd, rest)
}

func (rt *cliRuntime) mergePostDashPreScan(cmd string, rest []string) error {
	subPre, subErr := scanSubPreFlags(resolvePreScanMode(cmd), rest)
	if v, ok := subPre.jsonExplicit.Get(); ok {
		rt.jsonOut = v
		rt.preJSON = algebraic.Some(v)
	}
	if m, ok := subPre.colorMode.Get(); ok && m.IsValid() {
		rt.colorMode = algebraic.Some(m)
	}
	if subErr != nil {
		if subPre.localeInvalid {
			rt.loc = rt.defaultLocalizer()
		} else if locOpt, ok := subPre.locale.Get(); ok && locOpt.IsValid() {
			rt.loc = rt.localeWithOverride(algebraic.Some(locOpt))
		}
		return subErr
	}
	if optLoc, ok := subPre.locale.Get(); ok && optLoc.IsValid() {
		rt.loc = rt.localeWithOverride(algebraic.Some(optLoc))
	}
	return nil
}

func (rt *cliRuntime) dispatchSubcommand(ctx context.Context, cmd string, rest []string) int {
	switch cmd {
	case "plan":
		return rt.runPlan(ctx, rest)
	case "apply":
		return rt.runApply(ctx, rest)
	case "playbook":
		return rt.runPlaybook(ctx, rest)
	case "version":
		return rt.runVersion(rest)
	case "help":
		return rt.runHelp(rest)
	default:
		return rt.fail(exitUsage, rt.jsonOut, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownCommand, i18n.BoundStr("cmd", cmd)))
	}
}

func (rt *cliRuntime) runVersion(args []string) int {
	flags, err := parseVersionFlags(args)
	if err != nil {
		return rt.failSubParseError(preScanSimple, args, flags.common, err)
	}
	if flags.showHelp {
		return rt.writeSubcommandHelp(preScanSimple, args, i18n.KeyMigrateCLIHelpVersion)
	}
	rt = rt.withCommon(flags.common)
	jsonOut := rt.effectiveJSON(flags.common)
	if jsonOut {
		if err := buildinfo.WriteCanonicalJSON(rt.stdout, newVersionView(rt.buildInfo)); err != nil {
			return rt.fail(exitGeneral, false, err)
		}
		return exitOK
	}
	text := formatVersionLocalized(rt.loc, rt.buildInfo)
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	_, _ = io.WriteString(rt.stdout, text)
	return exitOK
}

func (rt *cliRuntime) runHelp(args []string) int {
	flags, err := parseHelpFlags(args)
	if err != nil {
		return rt.failSubParseError(preScanSimple, args, flags.common, err)
	}
	rt = rt.withCommon(flags.common)
	if len(flags.topics) == 0 {
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpRoot))
		return exitOK
	}
	jsonErr := rt.effectiveJSON(flags.common)
	if len(flags.topics) > 1 {
		return rt.fail(
			exitUsage,
			jsonErr,
			i18n.EF(errCLIUsage, i18n.KeyCLIHelpTooManyTopics, i18n.BoundStr("args", strings.Join(flags.topics, " "))),
		)
	}
	target := strings.TrimSpace(flags.topics[0])
	text, ok := lookupMigrateHelpText(rt.loc, target)
	if !ok {
		return rt.fail(
			exitUsage,
			jsonErr,
			i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownCommand, i18n.BoundStr("cmd", target)),
		)
	}
	_, _ = io.WriteString(rt.stdout, text)
	return exitOK
}

func lookupMigrateHelpText(loc *i18n.Localizer, target string) (string, bool) {
	switch target {
	case "plan":
		return loc.T(i18n.KeyMigrateCLIHelpPlan), true
	case "apply":
		return loc.T(i18n.KeyMigrateCLIHelpApply), true
	case "playbook":
		return loc.T(i18n.KeyMigrateCLIHelpPlaybook), true
	case "version":
		return loc.T(i18n.KeyMigrateCLIHelpVersion), true
	case "help":
		return loc.T(i18n.KeyMigrateCLIHelpRoot), true
	default:
		return "", false
	}
}

func (rt *cliRuntime) writeSubcommandHelp(mode preScanMode, args []string, helpKey domi18n.MessageID) int {
	pre, err := scanSubPreFlags(mode, args)
	if err != nil {
		return rt.failSubParseError(mode, args, commonFlagVals{}, err)
	}
	_, _ = io.WriteString(rt.stdout, rt.localeWithOverride(pre.locale).T(helpKey))
	return exitOK
}

func (rt *cliRuntime) withCommon(c commonFlagVals) *cliRuntime {
	loc, hasLoc := c.locale.Get()
	applyLoc := hasLoc && loc.IsValid()
	mode, hasColor := c.colorMode.Get()
	applyColor := hasColor && mode.IsValid()
	if !applyLoc && !applyColor {
		return rt
	}
	next := *rt
	if applyLoc {
		next.loc = rt.localeWithOverride(algebraic.Some(loc))
	}
	if applyColor {
		next.colorMode = algebraic.Some(mode)
	}
	return &next
}

func (rt *cliRuntime) failSubParseError(mode preScanMode, args []string, local commonFlagVals, err error) int {
	subPre := scanSubPreFlagsBestEffort(mode, args)
	jsonOut := rt.errorJSONWithSubPre(subPre, local)
	loc := rt.localeWithOverride(subPre.locale)
	errRT := rt
	if m, ok := subPre.colorMode.Get(); ok && m.IsValid() {
		errRT = rt.withCommon(commonFlagVals{colorMode: algebraic.Some(m)})
	} else if rt.colorMode.IsNone() && local.colorMode.IsSome() {
		errRT = rt.withCommon(commonFlagVals{colorMode: local.colorMode})
	}
	return errRT.failWithLoc(exitUsage, jsonOut, loc, err)
}

func (rt *cliRuntime) effectiveColorMode() termstyle.Mode {
	if rt == nil {
		return termstyle.ModeUnset
	}
	if m, ok := rt.colorMode.Get(); ok && m.IsValid() {
		return m
	}
	return termstyle.ModeUnset
}

func (rt *cliRuntime) colorPolicy(jsonOut bool) termstyle.Policy {
	if rt == nil {
		return termstyle.Policy{JSONOut: true}
	}
	return termstyle.Policy{Mode: rt.effectiveColorMode(), JSONOut: jsonOut, Host: rt.hostColor}
}

func (rt *cliRuntime) stdoutStyle(jsonOut bool) termstyle.Styler {
	return rt.colorPolicy(jsonOut).StdoutStyler()
}

func (rt *cliRuntime) stderrStyle(jsonOut bool) termstyle.Styler {
	return rt.colorPolicy(jsonOut).StderrStyler()
}

func (rt *cliRuntime) defaultLocalizer() *i18n.Localizer {
	if rt.defaultLocale.IsValid() && rt.catalog != nil && rt.catalog.IsValid() {
		return rt.catalog.For(rt.defaultLocale)
	}
	return ensureLocalizer(rt.loc)
}

func (rt *cliRuntime) localeWithOverride(opt algebraic.Option[domi18n.Locale]) *i18n.Localizer {
	if loc, ok := opt.Get(); ok && loc.IsValid() && rt.catalog != nil && rt.catalog.IsValid() {
		return rt.catalog.For(loc)
	}
	return ensureLocalizer(rt.loc)
}

func (rt *cliRuntime) errorJSONWithSubPre(subPre preScanResult, local commonFlagVals) bool {
	if v, ok := rt.preJSON.Get(); ok {
		return v
	}
	if v, ok := subPre.jsonExplicit.Get(); ok {
		return v
	}
	return rt.effectiveJSON(local)
}

func (rt *cliRuntime) effectiveJSON(local commonFlagVals) bool {
	if local.jsonExplicit {
		return local.jsonOut
	}
	return rt.jsonOut || local.jsonOut
}

func (rt *cliRuntime) fail(code int, jsonOut bool, err error) int {
	return rt.failWithLoc(code, jsonOut, rt.loc, err)
}

func (rt *cliRuntime) failWithLoc(code int, jsonOut bool, loc *i18n.Localizer, err error) int {
	effLoc := ensureLocalizer(loc)
	if jsonOut {
		payload := cliErrorJSON{
			OK:        false,
			ErrorCode: classifyCLIErrorCode(err),
			Message:   err.Error(),
		}
		if wErr := buildinfo.WriteCanonicalJSON(rt.stdout, payload); wErr != nil {
			_, _ = fmt.Fprintf(rt.stderr, "xops-migrate: %s\n", effLoc.RenderError(err))
		}
		return code
	}
	prefix := rt.stderrStyle(false).ErrorStrong("xops-migrate:")
	_, _ = fmt.Fprintf(rt.stderr, "%s %s\n", prefix, effLoc.RenderError(err))
	return code
}

func classifyCLIErrorCode(err error) string {
	switch {
	case errors.Is(err, legacyschema.ErrLegacySchemaV1Unsupported):
		return "legacy_schema_v1_unsupported"
	case errors.Is(err, legacyschema.ErrUnsupportedSchemaVersion):
		return "unsupported_schema_version"
	case errors.Is(err, legacyschema.ErrInvalidLegacyConfig):
		return "invalid_legacy_config"
	case errors.Is(err, legacyschema.ErrInvalidLegacyPlaybook):
		return "invalid_legacy_playbook"
	case errors.Is(err, wizard.ErrNonInteractiveBlocked):
		return "migration_blocked"
	case errors.Is(err, wizard.ErrCanceled), errors.Is(err, ports.ErrInteractionCanceled):
		return "migration_canceled"
	case errors.Is(err, apply.ErrTargetExists):
		return "target_exists"
	case errors.Is(err, apply.ErrPhase1Failed):
		return "phase1_failed"
	case errors.Is(err, apply.ErrPhase2Failed):
		return "phase2_failed"
	case errors.Is(err, apply.ErrDryLoadFailed):
		return "dry_load_failed"
	case errors.Is(err, errCLIUsage):
		return "usage_error"
	default:
		if code, ok := ports.ClassifyErrorCode(err); ok {
			return code
		}
		return "migration_error"
	}
}

func normalizeStreams(deps cliDeps) (io.Reader, io.Writer, io.Writer) {
	in := deps.Stdin
	if in == nil {
		in = strings.NewReader("")
	}
	out := deps.Stdout
	if out == nil {
		out = io.Discard
	}
	errOut := deps.Stderr
	if errOut == nil {
		errOut = io.Discard
	}
	return in, out, errOut
}

func resolveHostColor(explicit *termstyle.HostCaps, env ports.EnvPort, stdout, stderr io.Writer) (termstyle.HostCaps, func()) {
	if explicit != nil {
		return *explicit, noopRestoreColor
	}
	return sys.PrepareConsoleColor(env, stdout, stderr)
}

func noopRestoreColor() {}

func resolveInjectedBuildInfo(explicit *buildInfo) buildInfo {
	if explicit != nil {
		return explicit.Normalized()
	}
	return currentBuildInfo()
}

func ensureLocalizer(loc *i18n.Localizer) *i18n.Localizer {
	if loc != nil && loc.IsValid() {
		return loc
	}
	if def, err := i18n.DefaultLocalizer(); err == nil && def.IsValid() {
		return def
	}
	return nil
}
