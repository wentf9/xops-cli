package main

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type commonFlagVals struct {
	locale       algebraic.Option[domi18n.Locale]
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

// parseGlobalArgs 解析根级全局前置标志并返回首个子命令词与剩余参数切片；
// 遇 `--` 时标记 hasDash=true（禁用 `--` 后 `-h`/`-V` 快捷开关并触发两段组合式预扫描，ADR-022 R-M15）；
// 命中 `-h`/`--help` 或 `-V`/`--version` 时保留 args[i+1:] 交由 runHelp/runVersion 校验（ADR-022 R-M8）。
func parseGlobalArgs(args []string) (globalFlags, string, []string, error) {
	var gf globalFlags
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			gf.hasDash = true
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
			return gf, "", args[i+1:], nil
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
		if _, sErr := scanShortClusterBool(tok, 'V'); sErr != nil {
			return 0, false, sErr
		}
		return 0, false, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
	}
	s, lErr := consumeOnlyCommonLongFlag(args, idx, tok, &gf.common)
	return s, false, lErr
}

// parseVersionFlags 解析 `version`/`-V`/`--version` 后续标志：支持 `--` 终止符、独立 `-h` 禁混写与 `--lang`/`--json` 校验；
// 位置参数延迟至循环结束且非帮助态时校验，确保 `version extra -h` 短路帮助且 `version -- -h` 拒绝多余参数（ADR-022 R-N8）。
func parseVersionFlags(args []string) (versionFlags, error) {
	var out versionFlags
	var positionals []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			positionals = append(positionals, tok)
			continue
		}
		if tok == "-h" || tok == "--help" {
			out.showHelp = true
			return out, nil
		}
		skip, err := consumeSimpleFlag(args, i, tok, &out.common)
		if err != nil {
			return out, err
		}
		i += skip
	}
	return out, rejectTrailingPositionals(positionals)
}

// parseHelpFlags 解析 `help`/`-h`/`--help` 参数：完整支持 `--lang`（末次覆盖与非法报错）、`--json`、`--` 与主题收集，
// 独立 `-h`/`--help` 被吸收保留主题（如 `help plan -h`），禁止 `-h` 混写与 `--help=...`。
func parseHelpFlags(args []string) (helpFlags, error) {
	var out helpFlags
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			out.topics = append(out.topics, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			out.topics = append(out.topics, tok)
			continue
		}
		if tok == "-h" || tok == "--help" {
			continue
		}
		skip, err := consumeSimpleFlag(args, i, tok, &out.common)
		if err != nil {
			return out, err
		}
		i += skip
	}
	return out, nil
}

func consumeSimpleFlag(args []string, idx int, tok string, dst *commonFlagVals) (int, error) {
	if !strings.HasPrefix(tok, "--") {
		_, err := scanShortClusterBool(tok, 0)
		return 0, err
	}
	return consumeOnlyCommonLongFlag(args, idx, tok, dst)
}

// parseConfigCmdFlags 解析 `plan` 与 `apply` 标志：补齐 `--` 选项终止符、独立 `-h` 禁混写与统一布尔文法；
// 位置参数延迟至非帮助态统一校验，确保 `plan extra -h` 短路帮助且 `plan -- --source` 拒绝多余参数（ADR-022 R-N8）。
func parseConfigCmdFlags(args []string, allowApplyOnly bool) (configCmdFlags, error) {
	var out configCmdFlags
	var positionals []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			positionals = append(positionals, tok)
			continue
		}
		if tok == "-h" || tok == "--help" {
			out.showHelp = true
			return out, nil
		}
		skip, err := consumeConfigFlag(args, i, tok, allowApplyOnly, &out)
		if err != nil {
			return out, err
		}
		i += skip
	}
	if err := rejectTrailingPositionals(positionals); err != nil {
		return out, err
	}
	return out, validateConfigCmdFlags(out)
}

func consumeConfigFlag(args []string, idx int, tok string, allowApplyOnly bool, out *configCmdFlags) (int, error) {
	if !strings.HasPrefix(tok, "--") {
		var allowed byte
		if allowApplyOnly {
			allowed = 'y'
		}
		matched, err := scanShortClusterBool(tok, allowed)
		if err != nil {
			return 0, err
		}
		if matched {
			out.yes = true
		}
		return 0, nil
	}
	return consumeConfigLongFlag(args, idx, tok, allowApplyOnly, out)
}

func consumeConfigLongFlag(args []string, idx int, tok string, allowApplyOnly bool, out *configCmdFlags) (int, error) {
	name, inlineVal, hasEq := splitLongFlag(tok)
	if handled, skip, err := tryConsumeCommonLongFlag(args, idx, name, inlineVal, hasEq, &out.common); handled {
		return skip, err
	}
	if dst := configStringFlagPtr(out, name); dst != nil {
		val, skip, err := consumeRequiredFlagValue(args, idx, "--"+name, inlineVal, hasEq)
		if err == nil {
			*dst = val
		}
		return skip, err
	}
	if dst := configBoolFlagPtr(out, name, allowApplyOnly); dst != nil {
		v, err := parseBoolFlag("--"+name, inlineVal, hasEq)
		if err == nil {
			*dst = v
		}
		return 0, err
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
	return nil
}

func consumeOnlyCommonLongFlag(args []string, idx int, tok string, dst *commonFlagVals) (int, error) {
	name, inlineVal, hasEq := splitLongFlag(tok)
	if handled, skip, err := tryConsumeCommonLongFlag(args, idx, name, inlineVal, hasEq, dst); handled {
		return skip, err
	}
	return 0, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
}

func tryConsumeCommonLongFlag(args []string, idx int, name, inlineVal string, hasEq bool, dst *commonFlagVals) (bool, int, error) {
	switch name {
	case "help":
		return true, 0, i18n.EF(errCLIUsage, i18n.KeyCLIHelpNoValue)
	case "lang":
		loc, skip, err := consumeLangFlagValue(args, idx, inlineVal, hasEq)
		if err == nil {
			dst.locale = algebraic.Some(loc)
		}
		return true, skip, err
	case "json":
		v, err := parseBoolFlag("--json", inlineVal, hasEq)
		if err == nil {
			dst.jsonOut = v
			dst.jsonExplicit = true
		}
		return true, 0, err
	default:
		return false, 0, nil
	}
}

// scanShortClusterBool 逐字节扫描仅含单个合法布尔短标（allowed 为 0 表示无）的短选项簇：
// 遇 'h' 返回 KeyCLIShortHelpNoCluster，遇未知短标返回 KeyMigrateCLIUnknownFlag。
func scanShortClusterBool(tok string, allowed byte) (bool, error) {
	matched := false
	for j := 1; j < len(tok); j++ {
		ch := tok[j]
		if ch == 'h' {
			return false, i18n.EF(errCLIUsage, i18n.KeyCLIShortHelpNoCluster, i18n.BoundStr("flag", tok))
		}
		if allowed != 0 && ch == allowed {
			matched = true
			continue
		}
		return false, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
	}
	return matched, nil
}

func rejectTrailingPositionals(rest []string) error {
	if len(rest) == 0 {
		return nil
	}
	return i18n.EF(errCLIUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", rest[0]))
}

func splitLongFlag(tok string) (name, inlineVal string, hasEq bool) {
	raw := strings.TrimPrefix(tok, "--")
	if idx := strings.IndexByte(raw, '='); idx >= 0 {
		return raw[:idx], raw[idx+1:], true
	}
	return raw, "", false
}

func consumeLangFlagValue(args []string, idx int, inlineVal string, hasEq bool) (domi18n.Locale, int, error) {
	raw, skip := inlineVal, 0
	if !hasEq {
		if idx+1 >= len(args) {
			return domi18n.LocaleInvalid, 0, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMissingFlagValue, i18n.Str("flag", "--lang"))
		}
		raw, skip = args[idx+1], 1
	}
	loc, err := domi18n.ParseLocale(raw)
	if err != nil {
		return domi18n.LocaleInvalid, skip, i18n.WrapS(errCLIUsage, err, i18n.KeyMigrateCLIInvalidFlagValue, i18n.Str("flag", "--lang"), i18n.BoundStr("value", raw))
	}
	return loc, skip, nil
}

// consumeShortAttachedOrNext 按 OpenSSH/cliflag 惯例消费带值短选项：
// 有紧贴余串时校验非纯空白后原样返回（不剥离 '='，使 -i/path、-ih、-o- 正常），否则消费下一参数 token；
// 空串或纯空白值统一失败关闭返回 KeyMigrateCLIMissingFlagValue（ADR-022 R-M16）。
func consumeShortAttachedOrNext(args []string, idx int, flagName, attached string) (string, int, error) {
	if attached != "" {
		if strings.TrimSpace(attached) == "" {
			return "", 0, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMissingFlagValue, i18n.BoundStr("flag", flagName))
		}
		return attached, 0, nil
	}
	return consumeRequiredFlagValue(args, idx, flagName, "", false)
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
	if strings.TrimSpace(args[idx+1]) == "" {
		return "", 1, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMissingFlagValue, i18n.BoundStr("flag", flagName))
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

// parseOptionalBoolQuiet 以与 cliflag 100% 对齐的 ADR-022 统一布尔文法解析可选布尔字面量：
// 大小写不敏感、忽略首尾空白，仅接受 true/1/yes 与 false/0/no（拒绝 t/f 等歧义简写）。
func parseOptionalBoolQuiet(inlineVal string, hasEq bool) (bool, bool) {
	if !hasEq {
		return true, true
	}
	switch strings.ToLower(strings.TrimSpace(inlineVal)) {
	case "true", "1", "yes":
		return true, true
	case "false", "0", "no":
		return false, true
	default:
		return false, false
	}
}
