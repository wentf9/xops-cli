package clikit

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type CommonFlags struct {
	JSON         bool
	JSONExplicit algebraic.Option[bool]
	Policy       engine.PolicyProfile
	Locale       algebraic.Option[domi18n.Locale]
	Color        algebraic.Option[termstyle.Mode]
	DNSServers   []string
	ShowHelp     bool
}

func HasJSONFlag(args []string) bool {
	return cliflag.PreScanBestEffort(clispec.Root(), args).JSON
}

func ApplyCommonOccurrence(occ cliflag.Occurrence, dst *CommonFlags) (bool, error) {
	if dst == nil {
		return false, nil
	}
	switch occ.ID {
	case "help":
		dst.ShowHelp = true
		return true, nil
	case "json":
		dst.JSON = occ.BoolVal
		dst.JSONExplicit = algebraic.Some(occ.BoolVal)
		return true, nil
	case "policy":
		return true, applyPolicyValue(dst, occ.Value)
	case "lang":
		return true, applyLangValue(dst, occ.Value)
	case "color":
		return true, applyColorValue(dst, occ.Value)
	case "dns-server":
		return true, applyDNSServerValue(dst, occ.Value)
	default:
		return false, nil
	}
}

func MergeCommonFlags(base, overlay CommonFlags) CommonFlags {
	out := base
	if v, ok := overlay.JSONExplicit.Get(); ok {
		out.JSON = v
		out.JSONExplicit = overlay.JSONExplicit
	} else if overlay.JSON {
		out.JSON = true
		out.JSONExplicit = algebraic.Some(true)
	}
	if overlay.Policy.IsValid() {
		out.Policy = overlay.Policy
	}
	if overlay.Locale.IsSome() {
		out.Locale = overlay.Locale
	}
	if m, ok := overlay.Color.Get(); ok && m.IsValid() {
		out.Color = algebraic.Some(m)
	}
	if len(overlay.DNSServers) > 0 {
		out.DNSServers = append([]string(nil), overlay.DNSServers...)
	}
	if overlay.ShowHelp {
		out.ShowHelp = true
	}
	return out
}

func subcommandPrefixSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:              "subcommand-prefix",
		StopPolicy:        cliflag.StopAtFirstPositional,
		CommonFlags:       cliflag.CommonFlagsFull,
		StopOnUnknownFlag: true,
	}
}

func consumeSubcommandPrefix(args []string) (CommonFlags, []string, error) {
	var cf CommonFlags
	parsed, err := cliflag.Parse(subcommandPrefixSpec(), args)
	if err != nil {
		return cf, nil, err
	}
	for _, occ := range parsed.Occurrences {
		if _, err := ApplyCommonOccurrence(occ, &cf); err != nil {
			return cf, nil, err
		}
	}
	if parsed.ShowHelp {
		cf.ShowHelp = true
		return cf, nil, nil
	}
	if parsed.DashPos.IsSome() {
		rem := make([]string, 0, len(parsed.PassThrough)+1)
		rem = append(rem, "--")
		rem = append(rem, parsed.PassThrough...)
		return cf, rem, nil
	}
	return cf, parsed.PassThrough, nil
}

func ParseGlobalPrefix(args []string) (CommonFlags, []string, error) {
	var cf CommonFlags
	parsed, err := cliflag.Parse(clispec.RootPrefix(), args)
	if err != nil {
		applyPreScannedJSON(&cf, args)
		return cf, nil, err
	}
	for _, occ := range parsed.Occurrences {
		if _, err := ApplyCommonOccurrence(occ, &cf); err != nil {
			applyPreScannedJSON(&cf, args)
			return cf, nil, err
		}
	}
	return cf, parsed.PassThrough, nil
}

func applyPreScannedJSON(cf *CommonFlags, args []string) {
	pre := cliflag.PreScanBestEffort(clispec.Root(), args)
	if pre.JSONExplicit.IsSome() {
		cf.JSON = pre.JSON
		cf.JSONExplicit = pre.JSONExplicit
	}
	if m, ok := pre.Color.Get(); ok && m.IsValid() {
		cf.Color = algebraic.Some(m)
	}
}

func applyDNSServerValue(cf *CommonFlags, raw string) error {
	specs, err := domdns.ParseServerSpecsCSV(raw)
	if err != nil {
		return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--dns-server"), i18n.BoundStr("value", raw))
	}
	for _, parsed := range specs {
		cf.DNSServers = append(cf.DNSServers, parsed.String())
	}
	return nil
}

func applyPolicyValue(cf *CommonFlags, raw string) error {
	p, err := engine.ParsePolicyProfile(raw)
	if err != nil {
		return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--policy"), i18n.BoundStr("value", raw))
	}
	cf.Policy = p
	return nil
}

func applyLangValue(cf *CommonFlags, raw string) error {
	loc, err := domi18n.ParseLocale(raw)
	if err != nil {
		return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--lang"), i18n.BoundStr("value", raw))
	}
	cf.Locale = algebraic.Some(loc)
	return nil
}

func applyColorValue(cf *CommonFlags, raw string) error {
	mode, err := termstyle.ParseMode(raw)
	if err != nil {
		return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--color"), i18n.BoundStr("value", raw))
	}
	cf.Color = algebraic.Some(mode)
	return nil
}
