// Package clispec 声明 XOps v2 全部顶层与多级子命令的静态 cliflag.CommandSpec 单一事实源。
package clispec

import (
	"strings"

	"github.com/wentf9/xops-cli/internal/cliflag"
)

func Root() cliflag.CommandSpec {
	spec := RootPrefix()
	spec.Subcommands = []cliflag.CommandSpec{
		Help(),
		Version(),
		Upgrade(),
		Init(),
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

func RootPrefix() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:              "xops",
		StopPolicy:        cliflag.StopAtFirstPositional,
		CommonFlags:       cliflag.CommonFlagsFull,
		DisableHelpShort:  true,
		StopOnUnknownFlag: true,
	}
}

func Help() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:             "help",
		StopPolicy:       cliflag.StopAtDash,
		CommonFlags:      cliflag.CommonFlagsHelpOnly,
		DisableHelpShort: true,
	}
}

func Version() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "version",
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsHelpOnly,
	}
}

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
	return cliflag.MaterializeOptionalSubcommand(cur, next), true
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
		CommonFlags: cliflag.CommonFlagsFull,
		Flags:       flags,
	}
}

func parentCmd(name string, aliases []string, subs ...cliflag.CommandSpec) cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        name,
		Aliases:     aliases,
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsFull,
		Subcommands: subs,
	}
}
