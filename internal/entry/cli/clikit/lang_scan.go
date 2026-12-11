package clikit

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type PreScanResult = cliflag.PreScanResult

func ScanPreFlags(args []string) (PreScanResult, error) {
	return cliflag.PreScan(clispec.Root(), args)
}

func ScanLangFlag(args []string) (algebraic.Option[domi18n.Locale], error) {
	res, err := ScanPreFlags(args)
	if err != nil {
		return algebraic.None[domi18n.Locale](), err
	}
	return res.Locale, nil
}

func HasJSONFlagForSpec(spec cliflag.CommandSpec, args []string) bool {
	return cliflag.PreScanCommandBestEffort(spec, args).JSON
}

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
		CommonFlags: cliflag.CommonFlagsFull,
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
	preColorUnset := r != nil && r.PreScannedColor.IsNone()
	if r != nil && (!r.Global.Locale.IsSome() || r.PreScannedJSON.IsNone() || preColorUnset) {
		subPre = cliflag.PreScanCommandBestEffort(resolveCommandSpecForPreScan(cmd), args)
		if !r.Global.Locale.IsSome() {
			prefix.Locale = subPre.Locale
		}
	}
	next := r.WithPrefix(prefix)
	lockSubcommandPreScan(next, subPre, preColorUnset)
	return next
}

func lockSubcommandPreScan(next *Runtime, subPre PreScanResult, preColorUnset bool) {
	if next == nil {
		return
	}
	if next.PreScannedJSON.IsNone() {
		if subPre.JSONExplicit.IsSome() {
			next.PreScannedJSON = subPre.JSONExplicit
		} else {
			next.PreScannedJSON = algebraic.Some(next.EffectiveJSON(false))
		}
	}
	if preColorUnset {
		if subPre.Color.IsSome() {
			next.PreScannedColor = subPre.Color
		} else if next.Global.Color.IsSome() {
			next.PreScannedColor = next.Global.Color
		}
	}
}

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

func (r *Runtime) EffectiveColorForSpec(spec cliflag.CommandSpec, args []string) termstyle.Mode {
	if r != nil {
		if m, ok := r.PreScannedColor.Get(); ok {
			return m
		}
	}
	subPre := cliflag.PreScanCommandBestEffort(spec, args)
	if m, ok := subPre.Color.Get(); ok {
		return m
	}
	return r.EffectiveColorMode()
}

func (r *Runtime) withEffectiveColorForCommand(cmd string, args []string) *Runtime {
	if r == nil || r.PreScannedColor.IsSome() {
		return r
	}
	if m := r.EffectiveColorForSpec(resolveCommandSpecForPreScan(cmd), args); m.IsValid() {
		cp := *r
		cp.PreScannedColor = algebraic.Some(m)
		return &cp
	}
	return r
}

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
	if pre.Color.IsSome() {
		out.Color = pre.Color
	}
	return out, nil
}
