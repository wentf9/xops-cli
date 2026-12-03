// Package clispec 声明 XOps v2 全量 16 个顶层命令及全部 2/3 级子命令的静态 cliflag.CommandSpec 单一事实源（ADR-022）。
//
// 核心架构契约：
//   - 原生归属 LayerEntry，仅依赖 Go 标准库与 internal/entry/cli/cliflag（零 os/filepath、零外部依赖）；
//   - 全包 0 init()、0 可变包级 var、0 //nolint:；所有命令规格均以无状态纯函数返回独立值；
//   - 所有允许前缀 `--lang`/`--json` 的多级父节点均显式声明 AllowCommon: true（R-M10），
//     OptionalSubcommand 子节点严禁声明嵌套子命令或重复公共标志（R-M11），全部节点由 ValidateSpec 静态验闭。
package clispec

import (
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
)

// Root 返回包含全部 16 个顶层命令（含全部 2/3 级子命令树）的完整根命令规格，供 PreScan 与命令树校验使用。
func Root() cliflag.CommandSpec {
	spec := RootPrefix()
	spec.Subcommands = []cliflag.CommandSpec{
		Help(),
		Version(),
		SSH(),
		Exec(),
		Tunnel(),
		Mux(),
		SCP(),
		SFTP(),
		Hosts(),
		Vault(),
		Config(),
		Playbook(),
		Doctor(),
		Audit(),
		MCP(),
		TUI(),
	}
	return spec
}

// RootPrefix 返回根级前置标志解析规格（`ParseGlobalPrefix` 专用，R-B5）：
// DisableHelpShort 与 StopOnUnknownFlag 保证不吞噬 `-h`/`--help`/`-V`/`--version` 及未知根前缀。
func RootPrefix() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:              "xops",
		StopPolicy:        cliflag.StopAtFirstPositional,
		AllowCommon:       true,
		DisableHelpShort:  true,
		StopOnUnknownFlag: true,
	}
}

// Help 返回 `xops help`（含 `-h`/`--help` 根路由）命令规格：仅注入 --json/--lang/--help 且不短路 `-h`（保 `help ssh -h`）。
func Help() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:                "help",
		StopPolicy:          cliflag.StopAtDash,
		AllowHelpOnlyCommon: true,
		DisableHelpShort:    true,
	}
}

// Version 返回 `xops version`（含 `-V`/`--version` 根路由）命令规格：零引擎初始化，仅允许 --json/--lang/--help/-h。
func Version() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:                "version",
		StopPolicy:          cliflag.StopAtDash,
		AllowHelpOnlyCommon: true,
	}
}

// Lookup 沿 Root() 命令树按路径段（支持规范名与别名，如 "hosts", "profiles", "add"）查找精确命令节点规格；
// 下钻经过 OptionalSubcommand 父节点（sftp/tunnel/mcp）时自动物化父级公共/显式标志与解析开关，
// 确保返回规格可直接用于 ValidateSpec / Parse / HasJSONFlagForSpec。
func Lookup(path ...string) (cliflag.CommandSpec, bool) {
	if len(path) == 0 {
		return cliflag.CommandSpec{}, false
	}
	cur := Root()
	for _, seg := range path {
		next, ok := stepLookupSubcommand(cur, seg)
		if !ok {
			return cliflag.CommandSpec{}, false
		}
		cur = next
	}
	return cur, true
}

// LookupColonPath 按冒号分隔路径（如 "hosts:probe"、"hosts:profiles:add"、"sftp:ls"）在 Root() 中查找命令节点规格，
// 拒绝空路径或含空段的路径，并在下钻 OptionalSubcommand 子节点时物化父级契约，供 HasJSONFlagForCommand 兼容既有调用方（R-B4）。
func LookupColonPath(path string) (cliflag.CommandSpec, bool) {
	if path == "" {
		return cliflag.CommandSpec{}, false
	}
	cur := Root()
	for seg := range strings.SplitSeq(path, ":") {
		if seg == "" {
			return cliflag.CommandSpec{}, false
		}
		next, ok := stepLookupSubcommand(cur, seg)
		if !ok {
			return cliflag.CommandSpec{}, false
		}
		cur = next
	}
	return cur, true
}

func stepLookupSubcommand(cur cliflag.CommandSpec, seg string) (cliflag.CommandSpec, bool) {
	next, ok := cliflag.FindSubcommand(cur, seg)
	if !ok {
		return cliflag.CommandSpec{}, false
	}
	if !cur.OptionalSubcommand {
		return next, true
	}
	return materializeOptionalChild(cur, next), true
}

// materializeOptionalChild 按与 cliflag 运行期 tryEnterOptionalSubcommand + mergeFlagIndex
// 100% 对等的语义，将 OptionalSubcommand 父节点的通用/显式标志与解析开关物化为独立可执行的叶规格。
func materializeOptionalChild(parent, child cliflag.CommandSpec) cliflag.CommandSpec {
	out := child
	out.AllowCommon = parent.AllowCommon || child.AllowCommon
	out.AllowHelpOnlyCommon = parent.AllowHelpOnlyCommon || child.AllowHelpOnlyCommon
	out.DisableHelpShort = parent.DisableHelpShort || child.DisableHelpShort
	out.StopOnUnknownFlag = parent.StopOnUnknownFlag || child.StopOnUnknownFlag
	out.OptionalSubcommand = false
	out.Flags = cliflag.ConcatFlags(parent.Flags, child.Flags)
	return out
}

func boolFlag(name string, aliases ...string) cliflag.FlagDef {
	return cliflag.FlagDef{ID: name, Long: name, Aliases: aliases, Kind: cliflag.FlagBool}
}

func valFlag(name string, aliases ...string) cliflag.FlagDef {
	return cliflag.FlagDef{ID: name, Long: name, Aliases: aliases, Kind: cliflag.FlagValue}
}

func leafCmd(name string, aliases []string, flags ...cliflag.FlagDef) cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        name,
		Aliases:     aliases,
		StopPolicy:  cliflag.StopAtDash,
		AllowCommon: true,
		Flags:       flags,
	}
}

func parentCmd(name string, aliases []string, subs ...cliflag.CommandSpec) cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        name,
		Aliases:     aliases,
		StopPolicy:  cliflag.StopAtDash,
		AllowCommon: true,
		Subcommands: subs,
	}
}
