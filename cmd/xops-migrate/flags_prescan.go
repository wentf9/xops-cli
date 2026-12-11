package main

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type preScanMode uint8

const (
	preScanInvalid preScanMode = iota
	preScanGlobal
	preScanConfig
	preScanApply
	preScanPlaybook
	preScanSimple
)

type preScanResult struct {
	locale        algebraic.Option[domi18n.Locale]
	localeInvalid bool
	colorMode     algebraic.Option[termstyle.Mode]
	jsonOut       bool
	jsonExplicit  algebraic.Option[bool]
}

func migrateRootSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "xops-migrate",
		StopPolicy:  cliflag.StopAtFirstPositional,
		CommonFlags: cliflag.CommonFlagsHelpOnly,
		Subcommands: []cliflag.CommandSpec{
			migratePlanSpec(),
			migrateApplySpec(),
			migratePlaybookSpec(),
			migrateVersionSpec(),
			migrateHelpSpec(),
		},
	}
}

func migrateRootPrefixSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:              "xops-migrate",
		StopPolicy:        cliflag.StopAtFirstPositional,
		CommonFlags:       cliflag.CommonFlagsHelpOnly,
		DisableHelpShort:  true,
		StopOnUnknownFlag: true,
	}
}

func migrateRootStrictSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "xops-migrate",
		StopPolicy:  cliflag.StopAtFirstPositional,
		CommonFlags: cliflag.CommonFlagsHelpOnly,
		Flags: []cliflag.FlagDef{
			{ID: "version", Long: "version", Shorts: []byte{'V'}, Kind: cliflag.FlagBool, NoValueEq: true},
		},
	}
}

func migrateVersionSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "version",
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsHelpOnly,
	}
}

func migrateHelpSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:             "help",
		StopPolicy:       cliflag.StopAtDash,
		CommonFlags:      cliflag.CommonFlagsHelpOnly,
		DisableHelpShort: true,
	}
}

func migratePlanSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "plan",
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsHelpOnly,
		Flags:       migrateConfigFlagDefs(false),
	}
}

func migrateApplySpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "apply",
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsHelpOnly,
		Flags:       migrateConfigFlagDefs(true),
	}
}

func migratePlaybookSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "playbook",
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsHelpOnly,
		Flags: []cliflag.FlagDef{
			{ID: "input", Long: "input", Shorts: []byte{'i'}, Kind: cliflag.FlagValue},
			{ID: "output", Long: "output", Shorts: []byte{'o'}, Kind: cliflag.FlagValue},
			{ID: "config", Long: "config", Aliases: []string{"source"}, Kind: cliflag.FlagValue},
			{ID: "expand-vars", Long: "expand-vars", Aliases: []string{"allow-lossy"}, Kind: cliflag.FlagBool},
			{ID: "overwrite", Long: "overwrite", Kind: cliflag.FlagBool},
			{ID: "non-interactive", Long: "non-interactive", Kind: cliflag.FlagBool},
		},
	}
}

func migrateConfigFlagDefs(allowApplyOnly bool) []cliflag.FlagDef {
	defs := []cliflag.FlagDef{
		{ID: "source", Long: "source", Kind: cliflag.FlagValue},
		{ID: "config", Long: "config", Kind: cliflag.FlagValue},
		{ID: "source-dir", Long: "source-dir", Kind: cliflag.FlagValue},
		{ID: "target-dir", Long: "target-dir", Kind: cliflag.FlagValue},
		{ID: "rehome-legacy-stores", Long: "rehome-legacy-stores", Kind: cliflag.FlagValue},
		{ID: "allow-lossy", Long: "allow-lossy", Kind: cliflag.FlagBool},
		{ID: "keep-helpers-as-v2", Long: "keep-helpers-as-v2", Kind: cliflag.FlagBool},
		{ID: "include-expired", Long: "include-expired", Kind: cliflag.FlagBool},
		{ID: "non-interactive", Long: "non-interactive", Kind: cliflag.FlagBool},
	}
	if allowApplyOnly {
		defs = append(defs,
			cliflag.FlagDef{ID: "overwrite", Long: "overwrite", Kind: cliflag.FlagBool},
			cliflag.FlagDef{ID: "copy-known-hosts", Long: "copy-known-hosts", Kind: cliflag.FlagBool},
			cliflag.FlagDef{ID: "yes", Long: "yes", Shorts: []byte{'y'}, Kind: cliflag.FlagBool},
		)
	}
	return defs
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

func specForPreScanMode(mode preScanMode) (cliflag.CommandSpec, bool) {
	switch mode {
	case preScanGlobal:
		return migrateRootSpec(), true
	case preScanConfig:
		return migratePlanSpec(), true
	case preScanApply:
		return migrateApplySpec(), true
	case preScanPlaybook:
		return migratePlaybookSpec(), true
	case preScanSimple:
		return migrateVersionSpec(), true
	default:
		return cliflag.CommandSpec{}, false
	}
}

func toMigratePreScanResult(r cliflag.PreScanResult) preScanResult {
	return preScanResult{
		locale:        r.Locale,
		localeInvalid: r.LocaleInvalid,
		colorMode:     r.Color,
		jsonOut:       r.JSON,
		jsonExplicit:  r.JSONExplicit,
	}
}

func scanPreFlags(args []string) (preScanResult, error) {
	res, err := cliflag.PreScan(migrateRootSpec(), args)
	return toMigratePreScanResult(res), err
}

func scanSubPreFlags(mode preScanMode, args []string) (preScanResult, error) {
	spec, ok := specForPreScanMode(mode)
	if !ok {
		return preScanResult{}, domi18n.E(
			domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "prescan_mode"),
			domi18n.BoundStr("value", "invalid"),
		)
	}
	if mode == preScanGlobal {
		return scanPreFlags(args)
	}
	res, err := cliflag.PreScanCommand(spec, args)
	return toMigratePreScanResult(res), err
}

func scanSubPreFlagsBestEffort(mode preScanMode, args []string) preScanResult {
	spec, ok := specForPreScanMode(mode)
	if !ok {
		return preScanResult{}
	}
	if mode == preScanGlobal {
		return toMigratePreScanResult(cliflag.PreScanBestEffort(spec, args))
	}
	return toMigratePreScanResult(cliflag.PreScanCommandBestEffort(spec, args))
}
