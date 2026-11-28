package main

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type preScanResult struct {
	locale  algebraic.Option[domi18n.Locale]
	jsonOut bool
}

type globalFlags struct {
	showHelp    bool
	showVersion bool
	jsonOut     bool
}

type versionFlags struct {
	showHelp     bool
	jsonOut      bool
	jsonExplicit bool
}

type configCmdFlags struct {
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
	jsonOut            bool
	jsonExplicit       bool
	showHelp           bool
}

type playbookCmdFlags struct {
	inputPath      string
	outputPath     string
	configPath     string
	expandVars     bool
	overwrite      bool
	nonInteractive bool
	jsonOut        bool
	jsonExplicit   bool
	showHelp       bool
}

// scanPreFlags 在命令分派前按词法扫描 `--lang` 与 `--json`（末次覆盖语义），
// 跳过已知带值选项的参数值并在 `--` 处停止，确保所有报错与帮助文本立即使用正确语种与输出格式。
func scanPreFlags(args []string) (preScanResult, error) {
	var res preScanResult
	var firstErr error
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			continue
		}
		if strings.HasPrefix(tok, "--") {
			i += consumePreLongFlag(args, i, &res, &firstErr)
			continue
		}
		if tok == "-i" || tok == "-o" {
			i += skipNextArg(args, i)
		}
	}
	if firstErr != nil {
		res.locale = algebraic.None[domi18n.Locale]()
		return res, firstErr
	}
	return res, nil
}

func consumePreLongFlag(args []string, idx int, res *preScanResult, firstErr *error) int {
	name, inlineVal, hasEq := splitLongFlag(args[idx])
	switch name {
	case "lang":
		return consumeLangPreFlag(args, idx, inlineVal, hasEq, res, firstErr)
	case "json":
		if val, ok := parseOptionalBoolQuiet(inlineVal, hasEq); ok {
			res.jsonOut = val
		}
		return 0
	default:
		if !hasEq && isValueTakingLongFlag(name) {
			return skipNextArg(args, idx)
		}
		return 0
	}
}

func consumeLangPreFlag(
	args []string,
	idx int,
	inlineVal string,
	hasEq bool,
	res *preScanResult,
	firstErr *error,
) int {
	raw := inlineVal
	skip := 0
	if !hasEq {
		if idx+1 >= len(args) {
			recordFirstError(firstErr, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMissingFlagValue, i18n.Str("flag", "--lang")))
			return 0
		}
		raw = args[idx+1]
		skip = 1
	}
	loc, err := domi18n.ParseLocale(raw)
	if err != nil {
		recordFirstError(firstErr, i18n.WrapS(errCLIUsage, err, i18n.KeyMigrateCLIInvalidFlagValue, i18n.Str("flag", "--lang"), i18n.BoundStr("value", raw)))
		return skip
	}
	res.locale = algebraic.Some(loc)
	return skip
}

func parseGlobalArgs(args []string) (globalFlags, string, []string, error) {
	var gf globalFlags
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			if i+1 < len(args) {
				return gf, args[i+1], args[i+2:], nil
			}
			return gf, "", nil, nil
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			return gf, tok, args[i+1:], nil
		}
		skip, stop, err := consumeGlobalFlag(args, i, &gf)
		if err != nil {
			return gf, "", nil, err
		}
		if stop {
			return gf, "", nil, nil
		}
		i += skip
	}
	return gf, "", nil, nil
}

func consumeGlobalFlag(args []string, idx int, gf *globalFlags) (skip int, stop bool, err error) {
	tok := args[idx]
	switch tok {
	case "-h", "--help":
		gf.showHelp = true
		return 0, true, nil
	case "-V", "--version":
		gf.showVersion = true
		return 0, true, nil
	}
	if !strings.HasPrefix(tok, "--") {
		return 0, false, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
	}
	name, inlineVal, hasEq := splitLongFlag(tok)
	switch name {
	case "lang":
		_, skip, err = consumeRequiredFlagValue(args, idx, "--lang", inlineVal, hasEq)
		return skip, false, err
	case "json":
		v, bErr := parseBoolFlag("--json", inlineVal, hasEq)
		if bErr != nil {
			return 0, false, bErr
		}
		gf.jsonOut = v
		return 0, false, nil
	default:
		return 0, false, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
	}
}

func parseVersionFlags(args []string) (versionFlags, error) {
	var out versionFlags
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "-h" || tok == "--help" {
			out.showHelp = true
			return out, nil
		}
		if !strings.HasPrefix(tok, "--") {
			return out, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
		}
		name, inlineVal, hasEq := splitLongFlag(tok)
		switch name {
		case "lang":
			_, skip, err := consumeRequiredFlagValue(args, i, "--lang", inlineVal, hasEq)
			if err != nil {
				return out, err
			}
			i += skip
		case "json":
			v, err := parseBoolFlag("--json", inlineVal, hasEq)
			if err != nil {
				return out, err
			}
			out.jsonOut = v
			out.jsonExplicit = true
		default:
			return out, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
		}
	}
	return out, nil
}

func parseConfigCmdFlags(args []string, allowApplyOnly bool) (configCmdFlags, error) {
	var out configCmdFlags
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "-h" || tok == "--help" {
			out.showHelp = true
			return out, nil
		}
		if allowApplyOnly && tok == "-y" {
			out.yes = true
			continue
		}
		if !strings.HasPrefix(tok, "--") {
			return out, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
		}
		skip, err := consumeConfigLongFlag(args, i, allowApplyOnly, &out)
		if err != nil {
			return out, err
		}
		i += skip
	}
	return out, validateConfigCmdFlags(out)
}

func consumeConfigLongFlag(args []string, idx int, allowApplyOnly bool, out *configCmdFlags) (int, error) {
	tok := args[idx]
	name, inlineVal, hasEq := splitLongFlag(tok)
	if dst := configStringFlagPtr(out, name); dst != nil {
		val, skip, err := consumeRequiredFlagValue(args, idx, "--"+name, inlineVal, hasEq)
		if err != nil {
			return 0, err
		}
		*dst = val
		return skip, nil
	}
	if name == "lang" {
		_, skip, err := consumeRequiredFlagValue(args, idx, "--lang", inlineVal, hasEq)
		return skip, err
	}
	if name == "json" {
		v, err := parseBoolFlag("--json", inlineVal, hasEq)
		if err != nil {
			return 0, err
		}
		out.jsonOut = v
		out.jsonExplicit = true
		return 0, nil
	}
	if dst := configBoolFlagPtr(out, name, allowApplyOnly); dst != nil {
		v, err := parseBoolFlag("--"+name, inlineVal, hasEq)
		if err != nil {
			return 0, err
		}
		*dst = v
		return 0, nil
	}
	return 0, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
}

func configStringFlagPtr(out *configCmdFlags, name string) *string {
	switch name {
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

func configBoolFlagPtr(out *configCmdFlags, name string, allowApplyOnly bool) *bool {
	switch name {
	case "allow-lossy":
		return &out.allowLossy
	case "keep-helpers-as-v2":
		return &out.keepHelpersAsV2
	case "include-expired":
		return &out.includeExpired
	case "non-interactive":
		return &out.nonInteractive
	case "overwrite":
		if allowApplyOnly {
			return &out.overwrite
		}
	case "copy-known-hosts":
		if allowApplyOnly {
			return &out.copyKnownHosts
		}
	case "yes":
		if allowApplyOnly {
			return &out.yes
		}
	}
	return nil
}

func validateConfigCmdFlags(f configCmdFlags) error {
	if strings.TrimSpace(f.sourcePath) != "" && strings.TrimSpace(f.configPath) != "" &&
		strings.TrimSpace(f.sourcePath) != strings.TrimSpace(f.configPath) {
		return i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMutuallyExclusive, i18n.Str("flag_a", "--source"), i18n.Str("flag_b", "--config"))
	}
	if strings.TrimSpace(f.rehomeLegacyStores) != "" && f.keepHelpersAsV2 {
		return i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMutuallyExclusive, i18n.Str("flag_a", "--rehome-legacy-stores"), i18n.Str("flag_b", "--keep-helpers-as-v2"))
	}
	return nil
}

func splitLongFlag(tok string) (name, inlineVal string, hasEq bool) {
	raw := strings.TrimPrefix(tok, "--")
	if idx := strings.IndexByte(raw, '='); idx >= 0 {
		return raw[:idx], raw[idx+1:], true
	}
	return raw, "", false
}

func consumeRequiredFlagValue(args []string, idx int, flagName, inlineVal string, hasEq bool) (string, int, error) {
	if hasEq {
		if strings.TrimSpace(inlineVal) == "" {
			return "", 0, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMissingFlagValue, i18n.BoundStr("flag", flagName))
		}
		return inlineVal, 0, nil
	}
	if idx+1 >= len(args) {
		return "", 0, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMissingFlagValue, i18n.BoundStr("flag", flagName))
	}
	return args[idx+1], 1, nil
}

func parseBoolFlag(flagName, inlineVal string, hasEq bool) (bool, error) {
	if !hasEq {
		return true, nil
	}
	if val, ok := parseOptionalBoolQuiet(inlineVal, true); ok {
		return val, nil
	}
	return false, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIInvalidFlagValue, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", inlineVal))
}

func parseOptionalBoolQuiet(inlineVal string, hasEq bool) (bool, bool) {
	if !hasEq {
		return true, true
	}
	switch strings.ToLower(strings.TrimSpace(inlineVal)) {
	case "true", "1", "t", "yes":
		return true, true
	case "false", "0", "f", "no":
		return false, true
	default:
		return false, false
	}
}

func isValueTakingLongFlag(name string) bool {
	switch name {
	case "source", "config", "source-dir", "target-dir", "rehome-legacy-stores", "input", "output", "lang":
		return true
	default:
		return false
	}
}

func skipNextArg(args []string, idx int) int {
	if idx+1 < len(args) {
		return 1
	}
	return 0
}

func recordFirstError(dst *error, err error) {
	if dst != nil && *dst == nil {
		*dst = err
	}
}
