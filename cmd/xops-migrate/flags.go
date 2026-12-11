package main

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type commonFlagVals struct {
	locale       algebraic.Option[domi18n.Locale]
	colorMode    algebraic.Option[termstyle.Mode]
	jsonOut      bool
	jsonExplicit bool
}

type globalFlags struct {
	common      commonFlagVals
	showHelp    bool
	showVersion bool
	hasDash     bool
}

type versionFlags struct {
	common   commonFlagVals
	showHelp bool
}

type helpFlags struct {
	common commonFlagVals
	topics []string
}

type configCmdFlags struct {
	common             commonFlagVals
	sourcePath         string
	configPath         string
	sourceDir          string
	targetDir          string
	allowLossy         bool
	rehomeLegacyStores string
	keepHelpersAsV2    bool
	includeExpired     bool
	nonInteractive     bool
	overwrite          bool
	copyKnownHosts     bool
	yes                bool
	showHelp           bool
}

type playbookCmdFlags struct {
	common         commonFlagVals
	inputPath      string
	hasInputFlag   bool
	outputPath     string
	configPath     string
	expandVars     bool
	overwrite      bool
	nonInteractive bool
	showHelp       bool
}

func parseGlobalArgs(args []string) (globalFlags, string, []string, error) {
	var gf globalFlags
	parsed, err := cliflag.Parse(migrateRootPrefixSpec(), args)
	if err != nil {
		return gf, "", nil, err
	}
	if err := applyCommonOccurrences(parsed.Occurrences, &gf.common); err != nil {
		return gf, "", nil, err
	}
	if parsed.DashPos.IsSome() {
		gf.hasDash = true
		if len(parsed.PassThrough) > 0 {
			return gf, parsed.PassThrough[0], parsed.PassThrough[1:], nil
		}
		return gf, "", nil, nil
	}
	if len(parsed.PassThrough) == 0 {
		return gf, "", nil, nil
	}
	return routeGlobalPassThrough(gf, parsed.PassThrough)
}

func routeGlobalPassThrough(gf globalFlags, pass []string) (globalFlags, string, []string, error) {
	tok, rest := pass[0], pass[1:]
	switch tok {
	case "-h", "--help":
		gf.showHelp = true
		return gf, "", rest, nil
	case "-V", "--version":
		gf.showVersion = true
		return gf, "", rest, nil
	}
	if !strings.HasPrefix(tok, "-") || tok == "-" {
		return gf, tok, rest, nil
	}
	if _, err := cliflag.Parse(migrateRootStrictSpec(), []string{tok}); err != nil {
		return gf, "", nil, err
	}
	return gf, "", nil, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
}

func parseVersionFlags(args []string) (versionFlags, error) {
	var out versionFlags
	parsed, err := cliflag.Parse(migrateVersionSpec(), args)
	if err != nil {
		return out, err
	}
	if parsed.ShowHelp {
		out.showHelp = true
		return out, nil
	}
	if err := applyCommonOccurrences(parsed.Occurrences, &out.common); err != nil {
		return out, err
	}
	return out, rejectTrailingPositionals(parsed.Positionals)
}

func parseHelpFlags(args []string) (helpFlags, error) {
	var out helpFlags
	parsed, err := cliflag.Parse(migrateHelpSpec(), args)
	if err != nil {
		return out, err
	}
	if err := applyCommonOccurrences(parsed.Occurrences, &out.common); err != nil {
		return out, err
	}
	out.topics = parsed.Positionals
	return out, nil
}

func parseConfigCmdFlags(args []string, allowApplyOnly bool) (configCmdFlags, error) {
	spec := migratePlanSpec()
	if allowApplyOnly {
		spec = migrateApplySpec()
	}
	var out configCmdFlags
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return out, err
	}
	if parsed.ShowHelp {
		out.showHelp = true
		return out, nil
	}
	for _, occ := range parsed.Occurrences {
		if err := applyConfigOccurrence(occ, &out); err != nil {
			return out, err
		}
	}
	if err := rejectTrailingPositionals(parsed.Positionals); err != nil {
		return out, err
	}
	return out, validateConfigCmdFlags(out)
}

func applyConfigOccurrence(occ cliflag.Occurrence, out *configCmdFlags) error {
	if handled, err := applyCommonOccurrence(occ, &out.common); handled || err != nil {
		return err
	}
	if dst := configStringFlagPtr(out, occ.ID); dst != nil {
		if err := requireNonBlankOccValue(occ); err != nil {
			return err
		}
		*dst = occ.Value
		return nil
	}
	if dst := configBoolFlagPtr(out, occ.ID); dst != nil {
		*dst = occ.BoolVal
		return nil
	}
	return i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", migrateOccLabel(occ)))
}

func configStringFlagPtr(out *configCmdFlags, id string) *string {
	switch id {
	case "source":
		return &out.sourcePath
	case "config":
		return &out.configPath
	case "source-dir":
		return &out.sourceDir
	case "target-dir":
		return &out.targetDir
	case "rehome-legacy-stores":
		return &out.rehomeLegacyStores
	default:
		return nil
	}
}

func configBoolFlagPtr(out *configCmdFlags, id string) *bool {
	switch id {
	case "allow-lossy":
		return &out.allowLossy
	case "keep-helpers-as-v2":
		return &out.keepHelpersAsV2
	case "include-expired":
		return &out.includeExpired
	case "non-interactive":
		return &out.nonInteractive
	case "overwrite":
		return &out.overwrite
	case "copy-known-hosts":
		return &out.copyKnownHosts
	case "yes":
		return &out.yes
	default:
		return nil
	}
}

func validateConfigCmdFlags(f configCmdFlags) error {
	if strings.TrimSpace(f.sourcePath) != "" && strings.TrimSpace(f.configPath) != "" &&
		strings.TrimSpace(f.sourcePath) != strings.TrimSpace(f.configPath) {
		return i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMutuallyExclusive, i18n.Str("flag_a", "--source"), i18n.Str("flag_b", "--config"))
	}
	return nil
}

func applyCommonOccurrences(occs []cliflag.Occurrence, dst *commonFlagVals) error {
	for _, occ := range occs {
		if _, err := applyCommonOccurrence(occ, dst); err != nil {
			return err
		}
	}
	return nil
}

func applyCommonOccurrence(occ cliflag.Occurrence, dst *commonFlagVals) (bool, error) {
	switch occ.ID {
	case "help":
		return true, nil
	case "lang":
		loc, err := domi18n.ParseLocale(occ.Value)
		if err != nil {
			return true, i18n.WrapS(errCLIUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--lang"), i18n.BoundStr("value", occ.Value))
		}
		dst.locale = algebraic.Some(loc)
		return true, nil
	case "color":
		mode, err := termstyle.ParseMode(occ.Value)
		if err != nil {
			return true, i18n.WrapS(errCLIUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--color"), i18n.BoundStr("value", occ.Value))
		}
		dst.colorMode = algebraic.Some(mode)
		return true, nil
	case "json":
		dst.jsonOut = occ.BoolVal
		dst.jsonExplicit = true
		return true, nil
	default:
		return false, nil
	}
}

func requireNonBlankOccValue(occ cliflag.Occurrence) error {
	if strings.TrimSpace(occ.Value) == "" {
		return i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMissingFlagValue, i18n.BoundStr("flag", migrateOccLabel(occ)))
	}
	return nil
}

func migrateOccLabel(occ cliflag.Occurrence) string {
	if occ.IsShort && occ.Short != 0 {
		return "-" + string(occ.Short)
	}
	if name, _, _, ok := cliflag.ParseLongFlagName(occ.RawFlag); ok {
		return "--" + name
	}
	if occ.RawFlag != "" {
		return occ.RawFlag
	}
	return "--" + occ.ID
}

func rejectTrailingPositionals(rest []string) error {
	if len(rest) == 0 {
		return nil
	}
	return i18n.EF(errCLIUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", rest[0]))
}

func parseBoolFlag(flagName, inlineVal string, hasEq bool) (bool, error) {
	if !hasEq {
		return true, nil
	}
	if val, ok := cliflag.ParseBoolLiteral(inlineVal); ok {
		return val, nil
	}
	return false, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIInvalidFlagValue, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", inlineVal))
}
