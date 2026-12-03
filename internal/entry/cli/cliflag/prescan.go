package cliflag

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// PreScan 按命令树 root 语法感知预扫描完整命令行中的 `--lang` 与 `--json`（末次覆盖语义）：
//   - 入口及进入任一子命令强制校验 StopPolicy.IsValid()，非法规格失败关闭返回零值与错误（R-M10）；
//   - 永不在 -h/--help/-V/--version 短路退出（根级路由入 help/version，子命令仅止当前簇/token 继续扫描）；
//   - 长选项 `--lang`/`--json` 严格受当前命令 index.longs 注册表门控且屏蔽 `"help"` 吞参（R-M10）；
//   - 严格执行短选项簇 4 步表（遇未知短标立即中止本簇返回 0，R-M2），未知命令词回退通用扫描至 `--`；
//   - 任一有效边界内 `--lang` 缺值或非法时，双轨 PreScan 与 PreScanBestEffort 一律清空 Locale 并保留准确 JSON（R-M9）。
func PreScan(root CommandSpec, args []string) (PreScanResult, error) {
	var firstErr error
	ctx := preScanCtx{firstErr: &firstErr}
	ctx.scanPrefix(root, args, true)
	return ctx.finish(), firstErr
}

// PreScanCommand 在已知命令/子命令规格 spec 上下文内执行预扫描，校验 StopPolicy 与 `--lang` 合法性。
func PreScanCommand(spec CommandSpec, args []string) (PreScanResult, error) {
	var firstErr error
	ctx := preScanCtx{firstErr: &firstErr}
	ctx.scanCommand(spec, args)
	return ctx.finish(), firstErr
}

// PreScanBestEffort 为无 error 返回的尽力预扫描（严格满足 xopsvet/failclosed，R-B3），
// 与 PreScan 共享完全一致的失败关闭收口语义（恒满足 res == best，R-M9/R-M10）。
func PreScanBestEffort(root CommandSpec, args []string) PreScanResult {
	var ctx preScanCtx
	ctx.scanPrefix(root, args, true)
	return ctx.finish()
}

// PreScanCommandBestEffort 在已知命令/子命令规格 spec 上下文内执行无 error 尽力预扫描（R-B3），
// 与 PreScanCommand 无条件值等价（恒满足 res == best，R-M9/R-M10）。
func PreScanCommandBestEffort(spec CommandSpec, args []string) PreScanResult {
	var ctx preScanCtx
	ctx.scanCommand(spec, args)
	return ctx.finish()
}

type preScanCtx struct {
	res         PreScanResult
	firstErr    *error
	langInvalid bool
	specInvalid bool
}

func (c *preScanCtx) finish() PreScanResult {
	if c.specInvalid {
		return PreScanResult{}
	}
	if c.langInvalid {
		c.res.Locale = algebraic.None[domi18n.Locale]()
	}
	return c.res
}

func (c *preScanCtx) failInvalidSpec(p StopPolicy) {
	c.specInvalid = true
	c.recordErr(invalidStopPolicyErr(p))
}

func (c *preScanCtx) scanPrefix(spec CommandSpec, args []string, isRoot bool) {
	if !spec.StopPolicy.IsValid() {
		c.failInvalidSpec(spec.StopPolicy)
		return
	}
	idx := buildFlagIndex(spec)
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			return
		}
		if isRoot {
			if special, ok := rootSpecialSubcommand(tok); ok {
				c.dispatchSub(spec, special, args[i+1:])
				return
			}
		}
		if isPositionalToken(tok) {
			c.dispatchSub(spec, tok, args[i+1:])
			return
		}
		i += c.advanceFlag(args, i, idx, nil, nil)
	}
}

func rootSpecialSubcommand(tok string) (string, bool) {
	if tok == "-h" || tok == "--help" {
		return "help", true
	}
	if tok == "-V" || tok == "--version" {
		return "version", true
	}
	return "", false
}

func (c *preScanCtx) dispatchSub(parent CommandSpec, word string, rest []string) {
	if sub, ok := FindSubcommand(parent, word); ok {
		c.scanCommand(sub, rest)
		return
	}
	c.scanLeaf(CommandSpec{Name: "fallback", StopPolicy: StopAtDash, AllowCommon: true}, rest)
}

func (c *preScanCtx) scanCommand(spec CommandSpec, args []string) {
	if len(spec.Subcommands) > 0 && !spec.OptionalSubcommand {
		c.scanPrefix(spec, args, false)
		return
	}
	c.scanLeaf(spec, args)
}

type preScanner struct {
	spec        CommandSpec
	idx         *flagIndex
	stopPolicy  StopPolicy
	enteredSub  bool
	seenTarget  bool
	hasAll      bool
	hasOtherInc bool
}

func (c *preScanCtx) scanLeaf(spec CommandSpec, args []string) {
	if !spec.StopPolicy.IsValid() {
		c.failInvalidSpec(spec.StopPolicy)
		return
	}
	p := preScanner{spec: spec, idx: buildFlagIndex(spec), stopPolicy: spec.StopPolicy}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			return
		}
		if isPositionalToken(tok) {
			if p.stepPositional(c, tok) {
				return
			}
			continue
		}
		i += c.advanceFlag(args, i, p.idx, p.onLongFlag, p.onShortFlag)
	}
}

func (p *preScanner) tryEnterSub(c *preScanCtx, tok string) (handled, stop bool) {
	if !p.spec.OptionalSubcommand || p.enteredSub || p.seenTarget {
		return false, false
	}
	sub, ok := FindSubcommand(p.spec, tok)
	if !ok {
		return false, false
	}
	if !sub.StopPolicy.IsValid() {
		c.failInvalidSpec(sub.StopPolicy)
		return true, true
	}
	p.enteredSub = true
	p.idx = mergeFlagIndex(p.idx, sub)
	p.stopPolicy = sub.StopPolicy
	return true, false
}

func (p *preScanner) stepPositional(c *preScanCtx, tok string) bool {
	if handled, stop := p.tryEnterSub(c, tok); handled {
		return stop
	}
	switch p.stopPolicy {
	case StopAtDash:
		p.seenTarget = true
		return false
	case StopAfterTargetBeforeCommand:
		if !p.seenTarget {
			p.seenTarget = true
			return false
		}
		return true
	case StopExecAware:
		if !p.hasAll && !p.hasOtherInc && !p.seenTarget {
			p.seenTarget = true
			return false
		}
		return true
	default:
		return true
	}
}

func (p *preScanner) onLongFlag(def FlagDef, inlineVal string, hasEq bool) {
	if def.Role != FlagRoleInclusionSelector {
		return
	}
	if def.Kind != FlagBool {
		p.hasOtherInc = true
		return
	}
	if !hasEq {
		p.hasAll = true
	} else if v, ok := ParseBoolLiteral(inlineVal); ok {
		p.hasAll = v
	}
}

func (p *preScanner) onShortFlag(def FlagDef) {
	if def.Role != FlagRoleInclusionSelector {
		return
	}
	if def.Kind == FlagBool {
		p.hasAll = true
		return
	}
	p.hasOtherInc = true
}

func (c *preScanCtx) advanceFlag(args []string, idx int, index *flagIndex, onLong func(FlagDef, string, bool), onShort func(FlagDef)) int {
	if strings.HasPrefix(args[idx], "--") {
		return c.consumeLong(args, idx, index, onLong)
	}
	return skipShortClusterPre(args, idx, args[idx][1:], index, onShort)
}

func (c *preScanCtx) consumeLong(args []string, idx int, index *flagIndex, onFlag func(FlagDef, string, bool)) int {
	name, inlineVal, hasEq, isLong := ParseLongFlagName(args[idx])
	if !isLong || name == "help" {
		return 0
	}
	def, ok := index.longs[name]
	if !ok {
		return 0
	}
	if name == "lang" && def.Kind == FlagValue {
		return c.parseLang(args, idx, inlineVal, hasEq)
	}
	if name == "json" && def.Kind == FlagBool {
		c.applyJSONIfAllowed(def, inlineVal, hasEq)
		return 0
	}
	if onFlag != nil {
		onFlag(def, inlineVal, hasEq)
	}
	if !hasEq && def.Kind == FlagValue && idx+1 < len(args) {
		return 1
	}
	return 0
}

func (c *preScanCtx) applyJSONIfAllowed(def FlagDef, inlineVal string, hasEq bool) {
	if !hasEq {
		c.res.JSON = true
		c.res.JSONExplicit = algebraic.Some(true)
		return
	}
	if def.NoValueEq {
		return
	}
	if v, ok := ParseBoolLiteral(inlineVal); ok {
		c.res.JSON = v
		c.res.JSONExplicit = algebraic.Some(v)
	}
}

func (c *preScanCtx) parseLang(args []string, idx int, inlineVal string, hasEq bool) int {
	skip, raw := 0, inlineVal
	if !hasEq {
		if idx+1 >= len(args) {
			c.langInvalid = true
			c.recordErr(i18n.EF(ErrUsage, i18n.KeyCLIMissingLongValue, i18n.Str("flag", "lang")))
			return 0
		}
		raw, skip = args[idx+1], 1
	}
	loc, err := domi18n.ParseLocale(raw)
	if err != nil {
		c.langInvalid = true
		c.recordErr(i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--lang"), i18n.BoundStr("value", raw)))
		return skip
	}
	c.res.Locale = algebraic.Some(loc)
	return skip
}

func (c *preScanCtx) recordErr(err error) {
	if c.firstErr != nil && *c.firstErr == nil {
		*c.firstErr = err
	}
}
