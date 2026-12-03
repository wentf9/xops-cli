package clikit

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit/internal/optkit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// CommonFlags 聚合所有命令统一支持的跨命令选项（--json / --policy / --lang / --dns-server / -h）。
type CommonFlags struct {
	JSON bool
	// JSONExplicit 记录当前词法域内是否显式指定了 `--json` / `--json=true|false`（None 表示未显式声明，便于跨层末次覆盖）。
	JSONExplicit algebraic.Option[bool]
	Policy       engine.PolicyProfile
	Locale       algebraic.Option[domi18n.Locale]
	DNSServers   []string
	ShowHelp     bool
}

// FlagCursor 提供零全局状态的轻量命令行参数游标，支持长选项（--k v / --k=v）、短选项与 `--` 终止符。
type FlagCursor = optkit.FlagCursor

// NewFlagCursor 创建指向 args 起始位置的参数游标。
func NewFlagCursor(args []string) *FlagCursor { return optkit.NewFlagCursor(args) }

// HasJSONFlag 通过 cliflag.PreScanBestEffort 与 clispec.Root() 统一判断完整命令行 args 是否声明了 CLI `--json`。
func HasJSONFlag(args []string) bool {
	return cliflag.PreScanBestEffort(clispec.Root(), args).JSON
}

// ApplyCommonOccurrence 按单个 cliflag.Occurrence 单趟回放跨命令通用标志
// （help / json / policy / lang / dns-server）；未命中时返回 handled=false, err=nil。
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
	case "dns-server":
		return true, applyDNSServerValue(dst, occ.Value)
	default:
		return false, nil
	}
}

// MergeCommonFlags 将子命令前置通用标志 overlay 合并至基础标志 base（非零覆写；显式 --json=true/false 按末次覆盖生效）。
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
	// 子命令显式指定 --dns-server 时整组覆盖全局 --dns-server 列表；未指定则继承全局列表。
	if len(overlay.DNSServers) > 0 {
		out.DNSServers = append([]string(nil), overlay.DNSServers...)
	}
	if overlay.ShowHelp {
		out.ShowHelp = true
	}
	return out
}

// ConsumeSubcommandPrefix 在多级命令族的二级子命令动作词之前消费前置跨命令通用标志
// （--lang / --json / --policy / --dns-server / -h / --help）；遇 `--` 立即停机并保留 `--` 供调用方隔离。
func ConsumeSubcommandPrefix(args []string) (CommonFlags, []string, error) {
	var cf CommonFlags
	cur := NewFlagCursor(args)
	for cur.HasNext() {
		tok := cur.Peek()
		if tok == "--" || !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		if tok == "-h" {
			cur.Next()
			cf.ShowHelp = true
			return cf, nil, nil
		}
		consumed, err := consumeGlobalPrefixToken(cur, &cf)
		if err != nil {
			return cf, nil, err
		}
		if cf.ShowHelp {
			return cf, nil, nil
		}
		if !consumed {
			break
		}
	}
	return cf, cur.Rest(), nil
}

// ParseGlobalPrefix 委托 cliflag.Parse(clispec.RootPrefix(), args) 解析出现在子命令之前的全局前置标志
// （--json / --policy / --lang / --dns-server）；遇 `-h`/`--help`/`-V`/`--version`/未知标志/首个命令词或 `--` 停机并交由调用方路由。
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
}

func consumeGlobalPrefixToken(cur *FlagCursor, cf *CommonFlags) (bool, error) {
	if strings.HasPrefix(cur.Peek(), "--") {
		return TryConsumeCommonLongFlag(cur, cf)
	}
	return false, nil
}

// TryConsumeCommonLongFlag 尝试解析统一长选项（--json / --policy / --lang / --dns-server / --help）。
func TryConsumeCommonLongFlag(cur *FlagCursor, cf *CommonFlags) (bool, error) {
	tok := cur.Peek()
	if !strings.HasPrefix(tok, "--") || tok == "--" {
		return false, nil
	}
	name, inlineVal, hasEq := SplitLongFlag(tok)
	switch name {
	case "help":
		cur.Next()
		if hasEq {
			return false, i18n.EF(ErrUsage, i18n.KeyCLIHelpNoValue)
		}
		cf.ShowHelp = true
		return true, nil
	case "json":
		cur.Next()
		v, err := ParseOptionalBool(name, inlineVal, hasEq)
		if err != nil {
			return false, err
		}
		cf.JSON = v
		cf.JSONExplicit = algebraic.Some(v)
		return true, nil
	case "policy":
		return consumePolicyLongFlag(cur, cf, name, inlineVal, hasEq)
	case "lang":
		return consumeLangLongFlag(cur, cf, name, inlineVal, hasEq)
	case "dns-server":
		return consumeDNSServerLongFlag(cur, cf, name, inlineVal, hasEq)
	default:
		return false, nil
	}
}

func consumeDNSServerLongFlag(cur *FlagCursor, cf *CommonFlags, name, inlineVal string, hasEq bool) (bool, error) {
	cur.Next()
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return false, err
	}
	if err := applyDNSServerValue(cf, raw); err != nil {
		return false, err
	}
	return true, nil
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

func consumePolicyLongFlag(cur *FlagCursor, cf *CommonFlags, name, inlineVal string, hasEq bool) (bool, error) {
	cur.Next()
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return false, err
	}
	if err := applyPolicyValue(cf, raw); err != nil {
		return false, err
	}
	return true, nil
}

func applyPolicyValue(cf *CommonFlags, raw string) error {
	p, err := engine.ParsePolicyProfile(raw)
	if err != nil {
		return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--policy"), i18n.BoundStr("value", raw))
	}
	cf.Policy = p
	return nil
}

func consumeLangLongFlag(cur *FlagCursor, cf *CommonFlags, name, inlineVal string, hasEq bool) (bool, error) {
	cur.Next()
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return false, err
	}
	if err := applyLangValue(cf, raw); err != nil {
		return false, err
	}
	return true, nil
}

func applyLangValue(cf *CommonFlags, raw string) error {
	loc, err := domi18n.ParseLocale(raw)
	if err != nil {
		return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--lang"), i18n.BoundStr("value", raw))
	}
	cf.Locale = algebraic.Some(loc)
	return nil
}
