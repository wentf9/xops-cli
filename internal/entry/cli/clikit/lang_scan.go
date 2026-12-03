package clikit

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// PreScanResult 保存统一词法预扫描识别出的语言覆盖与 CLI `--json` 输出开关。
type PreScanResult = cliflag.PreScanResult

// ScanPreFlags 委托 cliflag.PreScan 按单一事实源 clispec.Root() 预扫描完整命令行中的 `--lang` 与 `--json`（末次覆盖语义）：
//   - 沿命令树自动下钻 2/3 级子命令与 OptionalSubcommand（含 ssh 目标后本地选项与 exec 批量选择器感知边界）；
//   - 遇 `--` 或远端命令起点立即停止，严禁误拦远端命令参数；
//   - 任一有效边界内出现缺值或非法 `--lang` 时清空 Locale 并保留准确 JSON 开关（R-M9/R-M10）。
func ScanPreFlags(args []string) (PreScanResult, error) {
	return cliflag.PreScan(clispec.Root(), args)
}

// ScanLangFlag 以命令与选项语法感知方式预扫描命令行中的 `--lang <v>` / `--lang=<v>`（末次覆盖语义），
// 作为 ScanPreFlags 的薄包装供仅关心语言覆盖的调用方使用。
func ScanLangFlag(args []string) (algebraic.Option[domi18n.Locale], error) {
	res, err := ScanPreFlags(args)
	if err != nil {
		return algebraic.None[domi18n.Locale](), err
	}
	return res.Locale, nil
}

// HasJSONFlagForSpec 在精确命令/子命令规格 spec 上下文内，通过 cliflag.PreScanCommandBestEffort
// 判断 args 是否声明了 CLI `--json`（兼容 `--json=true/false` 末次生效，R-B3/R-B4）。
// 仅适用于无 *Runtime 上下文或测试用的纯无状态单切片探测；含 *Runtime 的命令解析早退应统一使用
// (*Runtime).EffectiveJSONForSpec，以完整保留 Global.JSON=true 下 `--json=false` 的三态覆写语义（R-N6）。
func HasJSONFlagForSpec(spec cliflag.CommandSpec, args []string) bool {
	return cliflag.PreScanCommandBestEffort(spec, args).JSON
}

// HasJSONFlagForCommand 在已知子命令上下文 cmd 下判断 args 是否声明了 CLI `--json`：
// 支持顶层命令、别名及以 `:` 分隔的多级路径（如 `"hosts:probe"`、`"hosts:profiles:add"`），
// 未知命令词自动回退至通用 `StopAtDash + AllowCommon` 扫描以兼容既有调用方（R-B3/R-B4）。
func HasJSONFlagForCommand(cmd string, args []string) bool {
	return cliflag.PreScanCommandBestEffort(resolveCommandSpecForPreScan(cmd), args).JSON
}

func resolveCommandSpecForPreScan(cmd string) cliflag.CommandSpec {
	switch cmd {
	case "-h", "--help":
		return clispec.Help()
	case "-V", "--version":
		return clispec.Version()
	}
	if spec, ok := clispec.LookupColonPath(cmd); ok {
		return spec
	}
	return cliflag.CommandSpec{
		Name:        "fallback",
		StopPolicy:  cliflag.StopAtDash,
		AllowCommon: true,
	}
}

func resolvePrefixLocalizer(cat *i18n.Catalog, loc domi18n.Locale) *i18n.Localizer {
	if cat != nil {
		if cat.IsValid() {
			return cat.For(loc)
		}
		return nil
	}
	if loaded, err := i18n.LoadCatalog(); err == nil && loaded.IsValid() {
		return loaded.For(loc)
	}
	return nil
}

func (r *Runtime) applySubcommandPrefix(cmd string, args []string, prefix CommonFlags) *Runtime {
	var subPre PreScanResult
	if r != nil && (!r.Global.Locale.IsSome() || r.PreScannedJSON.IsNone()) {
		subPre = cliflag.PreScanCommandBestEffort(resolveCommandSpecForPreScan(cmd), args)
		if !r.Global.Locale.IsSome() {
			prefix.Locale = subPre.Locale
		}
	}
	next := r.WithPrefix(prefix)
	if next != nil && next.PreScannedJSON.IsNone() {
		if subPre.JSONExplicit.IsSome() {
			next.PreScannedJSON = subPre.JSONExplicit
		} else {
			next.PreScannedJSON = algebraic.Some(next.EffectiveJSON(false))
		}
	}
	return next
}

// EffectiveJSONForSpec 在精确命令/子命令规格 spec 上下文内计算解析报错早退路径的最终 `--json` 开关（ADR-022 R-N6）：
// 优先采用外层已锁定的 PreScannedJSON；否则经无错 PreScanCommandBestEffort 读取三态 JSONExplicit 覆写 Global.JSON，
// 未显式声明时安全回退至 r.EffectiveJSON(false)（对 nil *Runtime 亦安全）。
func (r *Runtime) EffectiveJSONForSpec(spec cliflag.CommandSpec, args []string) bool {
	if r != nil {
		if v, ok := r.PreScannedJSON.Get(); ok {
			return v
		}
	}
	subPre := cliflag.PreScanCommandBestEffort(spec, args)
	if v, ok := subPre.JSONExplicit.Get(); ok {
		return v
	}
	return r.EffectiveJSON(false)
}

func (r *Runtime) effectiveJSONForCommand(cmd string, args []string) bool {
	return r.EffectiveJSONForSpec(resolveCommandSpecForPreScan(cmd), args)
}

// ResolveHelpCommon 在命令解析命中帮助短路（parsed.ShowHelp 或 OptionalSubcommand `"help"`）或
// PrepareSubcommand 帮助出口时，经有错轨道 cliflag.PreScanCommand(spec, args) 统一补扫并校验整条命令边界内的
// `--lang` 与 `--json`（ADR-022 R-N7），使直调路径与 App.Run 在后置 `--lang` 末次覆盖及非法语种失败关闭上 100% 一致。
func ResolveHelpCommon(spec cliflag.CommandSpec, args []string, base CommonFlags) (CommonFlags, error) {
	pre, err := cliflag.PreScanCommand(spec, args)
	if err != nil {
		return CommonFlags{}, err
	}
	out := base
	out.ShowHelp = true
	if pre.Locale.IsSome() {
		out.Locale = pre.Locale
	}
	if pre.JSONExplicit.IsSome() {
		out.JSON = pre.JSON
		out.JSONExplicit = pre.JSONExplicit
	}
	return out, nil
}
