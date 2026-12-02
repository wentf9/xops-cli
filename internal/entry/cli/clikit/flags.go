package clikit

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit/internal/optkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// CommonFlags 聚合所有命令统一支持的跨命令选项（--json / --policy / --lang / -F / -h）。
type CommonFlags struct {
	JSON bool
	// JSONExplicit 记录当前词法域内是否显式指定了 `--json` / `--json=true|false`（None 表示未显式声明，便于跨层末次覆盖）。
	JSONExplicit algebraic.Option[bool]
	Policy       engine.PolicyProfile
	Locale       algebraic.Option[domi18n.Locale]
	ConfigFile   string
	DNSServers   []string
	ShowHelp     bool
}

// FlagCursor 提供零全局状态的轻量命令行参数游标，支持长选项（--k v / --k=v）、短选项与 `--` 终止符。
type FlagCursor = optkit.FlagCursor

// NewFlagCursor 创建指向 args 起始位置的参数游标。
func NewFlagCursor(args []string) *FlagCursor { return optkit.NewFlagCursor(args) }

// HasJSONFlag 通过与 ScanPreFlags 共享的命令与带值选项感知词法状态机判断完整命令行 args 是否声明了 CLI `--json`。
func HasJSONFlag(args []string) bool {
	return scanPreFlagsInto(args, nil).JSON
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
	if strings.TrimSpace(overlay.ConfigFile) != "" {
		out.ConfigFile = overlay.ConfigFile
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
// （--lang / --json / --policy / --ssh-config / -F / -h / --help）。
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

// ParseGlobalPrefix 解析出现在子命令之前的全局前置标志（--json / --policy / --lang / --ssh-config / -F / -h / --help / -V / --version）。
func ParseGlobalPrefix(args []string) (CommonFlags, []string, error) {
	var cf CommonFlags
	cur := NewFlagCursor(args)
	for cur.HasNext() {
		tok := cur.Peek()
		if tok == "--" {
			cur.Next()
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		if tok == "-V" || tok == "--version" || tok == "-h" || tok == "--help" {
			break
		}
		consumed, err := consumeGlobalPrefixToken(cur, &cf)
		if err != nil {
			applyPreScannedJSON(&cf, args)
			return cf, nil, err
		}
		if !consumed {
			break
		}
	}
	return cf, cur.Rest(), nil
}

func applyPreScannedJSON(cf *CommonFlags, args []string) {
	pre := scanPreFlagsInto(args, nil)
	if pre.JSONExplicit.IsSome() {
		cf.JSON = pre.JSON
		cf.JSONExplicit = pre.JSONExplicit
	}
}

func consumeGlobalPrefixToken(cur *FlagCursor, cf *CommonFlags) (bool, error) {
	tok := cur.Peek()
	if strings.HasPrefix(tok, "--") {
		return TryConsumeCommonLongFlag(cur, cf)
	}
	if tok == "-F" || strings.HasPrefix(tok, "-F") {
		cur.Next()
		val, err := cur.ConsumeShortArg('F', tok[2:])
		if err != nil {
			return false, err
		}
		if err := SetConfigFile(&cf.ConfigFile, val); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// TryConsumeCommonLongFlag 尝试解析统一长选项（--json / --policy / --lang / --ssh-config / --help）。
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
	case "ssh-config":
		cur.Next()
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return false, err
		}
		return true, SetConfigFile(&cf.ConfigFile, raw)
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
	specs, err := ParseNonEmptyCSV("--dns-server", raw)
	if err != nil {
		return false, err
	}
	for _, spec := range specs {
		parsed, pErr := domdns.ParseServerSpec(spec)
		if pErr != nil {
			return false, i18n.WrapS(ErrUsage, pErr, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--dns-server"), i18n.BoundStr("value", spec))
		}
		cf.DNSServers = append(cf.DNSServers, parsed.String())
	}
	return true, nil
}

func consumePolicyLongFlag(cur *FlagCursor, cf *CommonFlags, name, inlineVal string, hasEq bool) (bool, error) {
	cur.Next()
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return false, err
	}
	p, err := engine.ParsePolicyProfile(raw)
	if err != nil {
		return false, i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--policy"), i18n.BoundStr("value", raw))
	}
	cf.Policy = p
	return true, nil
}

func consumeLangLongFlag(cur *FlagCursor, cf *CommonFlags, name, inlineVal string, hasEq bool) (bool, error) {
	cur.Next()
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return false, err
	}
	loc, err := domi18n.ParseLocale(raw)
	if err != nil {
		return false, i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--lang"), i18n.BoundStr("value", raw))
	}
	cf.Locale = algebraic.Some(loc)
	return true, nil
}
