package main

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// preScanMode 标识命令预扫描当前所处的子命令语法上下文（零值 preScanInvalid 失败关闭）。
type preScanMode uint8

const (
	preScanInvalid preScanMode = iota
	preScanGlobal
	preScanConfig
	preScanApply
	preScanPlaybook
	preScanSimple
)

// preScanResult 保存命令分派前词法预扫描识别出的语言覆盖与三态 `--json` 输出开关。
type preScanResult struct {
	locale       algebraic.Option[domi18n.Locale]
	jsonOut      bool
	jsonExplicit algebraic.Option[bool]
}

// scanPreFlags 在命令分派前按命令语法感知扫描 `--lang` 与 `--json`（末次覆盖语义）：
//   - 永不在 `-h`/`--help`/`-V`/`--version` 处短路，确保后置 `--lang`/`--json` 生效；
//   - 对齐 playbook `-i<path>`/`-o<path>` 紧贴值与短选项簇 4 步表，遇 `-h` 或未知短标立即止簇防误吞；
//   - 在 `--` 处停止扫描，任一合法边界内 `--lang` 缺值或非法时清空 Locale 并保留准确 JSON 开关。
func scanPreFlags(args []string) (preScanResult, error) {
	var firstErr error
	return scanPreFlagsFromMode(preScanGlobal, args, &firstErr), firstErr
}

// scanSubPreFlags 在已知子命令上下文 mode 内预扫描并校验 `--lang` 与 `--json`（供帮助出口统一收口）。
func scanSubPreFlags(mode preScanMode, args []string) (preScanResult, error) {
	var firstErr error
	return scanPreFlagsFromMode(mode, args, &firstErr), firstErr
}

// scanSubPreFlagsBestEffort 在已知子命令上下文 mode 内执行纯值无 error 尽力预扫描（满足 xopsvet/failclosed），
// 与 scanSubPreFlags 共享同一收口语义，专供解析早退报错路径确定最终 JSON 输出模式。
func scanSubPreFlagsBestEffort(mode preScanMode, args []string) preScanResult {
	return scanPreFlagsFromMode(mode, args, nil)
}

func scanPreFlagsFromMode(startMode preScanMode, args []string, firstErr *error) preScanResult {
	var res preScanResult
	if startMode == preScanInvalid {
		if firstErr != nil && *firstErr == nil {
			*firstErr = domi18n.E(
				domi18n.KeyCommonFieldInvalid,
				domi18n.Str("field", "prescan_mode"),
				domi18n.BoundStr("value", "invalid"),
			)
		}
		return res
	}
	langInvalid := false
	mode := startMode
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			break
		}
		i += stepPreScanToken(args, i, &mode, &res, &langInvalid, firstErr)
	}
	if langInvalid {
		res.locale = algebraic.None[domi18n.Locale]()
	}
	return res
}

func stepPreScanToken(args []string, idx int, mode *preScanMode, res *preScanResult, langInvalid *bool, firstErr *error) int {
	tok := args[idx]
	if !strings.HasPrefix(tok, "-") || tok == "-" {
		if *mode == preScanGlobal {
			*mode = resolvePreScanMode(tok)
		}
		return 0
	}
	if *mode == preScanGlobal && isRootSpecialSwitch(tok) {
		*mode = preScanSimple
		return 0
	}
	if strings.HasPrefix(tok, "--") {
		return consumePreLongFlag(args, idx, *mode, res, langInvalid, firstErr)
	}
	return consumePreShortCluster(args, idx, tok[1:], *mode)
}

func isRootSpecialSwitch(tok string) bool {
	return tok == "-h" || tok == "--help" || tok == "-V" || tok == "--version"
}

func resolvePreScanMode(cmd string) preScanMode {
	switch cmd {
	case "plan":
		return preScanConfig
	case "apply":
		return preScanApply
	case "playbook":
		return preScanPlaybook
	default:
		return preScanSimple
	}
}

func consumePreLongFlag(args []string, idx int, mode preScanMode, res *preScanResult, langInvalid *bool, firstErr *error) int {
	name, inlineVal, hasEq := splitLongFlag(args[idx])
	switch name {
	case "", "help":
		return 0
	case "lang":
		loc, skip, err := consumeLangFlagValue(args, idx, inlineVal, hasEq)
		if err != nil {
			*langInvalid = true
			if firstErr != nil && *firstErr == nil {
				*firstErr = err
			}
			return skip
		}
		res.locale = algebraic.Some(loc)
		return skip
	case "json":
		if val, ok := parseOptionalBoolQuiet(inlineVal, hasEq); ok {
			res.jsonOut = val
			res.jsonExplicit = algebraic.Some(val)
		}
		return 0
	default:
		if !hasEq && isValueTakingLongFlag(mode, name) {
			return skipNextArg(args, idx)
		}
		return 0
	}
}

// consumePreShortCluster 按 ADR-022 R-M2 短选项簇 4 步表预扫描短选项簇：
// 1. 已知带值短标（playbook `-i`/`-o`）：有紧贴余串返回 0，簇尾跳下参；
// 2. `'h'` 立即中止本簇返回 0（绝不短路或吞掉后置 `--lang`/`--json`）；
// 3. 已知布尔短标（apply `-y`）继续；4. 未知短标立即止簇返回 0。
func consumePreShortCluster(args []string, idx int, cluster string, mode preScanMode) int {
	for j := range len(cluster) {
		ch := cluster[j]
		if mode == preScanPlaybook && (ch == 'i' || ch == 'o') {
			if j+1 < len(cluster) {
				return 0
			}
			return skipNextArg(args, idx)
		}
		if ch == 'h' {
			return 0
		}
		if mode == preScanApply && ch == 'y' {
			continue
		}
		return 0
	}
	return 0
}

func isValueTakingLongFlag(mode preScanMode, name string) bool {
	switch mode {
	case preScanConfig, preScanApply:
		return name == "source" || name == "config" || name == "source-dir" ||
			name == "target-dir" || name == "rehome-legacy-stores"
	case preScanPlaybook:
		return name == "input" || name == "output" || name == "config" || name == "source"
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
