package clikit

import (
	"context"
	"io"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit/internal/optkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type pathalgRemotePath = pathalg.RemotePath

// EngineInitOptions 描述 CLI 按需初始化核心引擎时透传给组合根的只读覆盖参数。
type EngineInitOptions struct {
	// DNSServers 为 `--dns-server` 指定的运行期自定义 DNS 服务器覆盖列表（优先于 XOPS_DNS_SERVERS 与 config.yaml dns:）。
	DNSServers []string
	// PolicyProfile 为 `--policy` 指定的安全策略配置档（零值 PolicyProfileInvalid 表示沿用宿主默认配置档）。
	PolicyProfile engine.PolicyProfile
	// Locale 为当前 CLI 生效的界面语言（供组合根同步宿主交互适配器 Localizer；零值表示沿用默认）。
	Locale domi18n.Locale
	// DiagnosticSink 为可选的 -v/-vv/-vvv 轻量脱敏诊断输出通道（nil 表示零开销禁用；ADR-019 C3）。
	DiagnosticSink engine.DiagnosticSink
	// Quiet 为 true 时表示命令行最终生效了 `-q` 静默标志。
	Quiet bool
}

// EngineHandle 封装按需创建的运行期引擎及其确定性逆序关闭回调。
type EngineHandle struct {
	// Runner 为核心引擎执行入口（非 nil；*engine.Engine 原生满足全部具名能力接口）。
	Runner SessionRunner
	// Close 为组合根提供的完整逆序停机回调；为 nil 时回退调用 Runner.Close。
	Close func(ctx context.Context) error
	// LegacyConfigHintPath 为组合根在缺失 config.yaml 但探测到旧版 xops_config.yaml 时注入的纯数据提示路径（零触盘）。
	LegacyConfigHintPath string
}

// EngineFactory 按需为需要运行期核心的命令构造 EngineHandle（`version`/`help`/`playbook validate` 严禁触发）。
type EngineFactory func(ctx context.Context, opts EngineInitOptions) (EngineHandle, error)

// Runtime 聚合单次命令分发期间只读的 I/O 流、全局标志、引擎按需工厂、国际化词库与注入钩子。
type Runtime struct {
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
	EngineFactory   EngineFactory
	ShutdownTimeout time.Duration
	Hooks           SubEntryHooks
	Global          CommonFlags
	Catalog         *i18n.Catalog
	Localizer       *i18n.Localizer
	// LegacyConfigHintPath 为组合根注入的只读旧版配置文件路径提示（缺失 config.yaml 且存在 xops_config.yaml 时非空）。
	LegacyConfigHintPath string
	// SuppressLegacyHint 为 true 时抑制 WithEngine 向 stderr 输出旧版配置提示（例如 doctor 以结构化 finding 展示）。
	SuppressLegacyHint bool
	// PreScannedJSON 保存由 App.Run（或 PrepareSubcommand 直接回退路径）通过命令感知词法预扫描算出的
	// 全命令行末次生效 `--json` 开关。
	PreScannedJSON algebraic.Option[bool]
	// diagFlush 为作用域 DiagnosticWriter 绑定的同步排空屏障，确保最终错误与退出诊断严格排在尾部诊断之后。
	diagFlush func()
}

// EnsureLocalizer 返回可用的不可变 Localizer；当 loc 为 nil 或无效时从内置词库回退英文。
func EnsureLocalizer(loc *i18n.Localizer) *i18n.Localizer {
	return optkit.EnsureLocalizer(loc)
}

// Loc 返回当前运行期绑定的不可变 Localizer，按 Localizer -> Catalog+Locale -> 内置英文词库安全回退。
func (r *Runtime) Loc() *i18n.Localizer {
	if r != nil && r.Localizer != nil && r.Localizer.IsValid() {
		return r.Localizer
	}
	if r != nil && r.Catalog != nil && r.Catalog.IsValid() {
		if loc, ok := r.Global.Locale.Get(); ok && loc.IsValid() {
			return r.Catalog.For(loc)
		}
		return r.Catalog.For(domi18n.LocaleEn)
	}
	return EnsureLocalizer(nil)
}

// WithPrefix 返回浅拷贝的 Runtime，将多级命令前置通用标志合并至副本的 Global 字段（不修改原 Runtime）。
func (r *Runtime) WithPrefix(prefix CommonFlags) *Runtime {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Global = MergeCommonFlags(r.Global, prefix)
	if baseLoc, ok := r.Global.Locale.Get(); ok && baseLoc.IsValid() {
		cp.Global.Locale = algebraic.Some(baseLoc)
		return &cp
	}
	if loc, ok := prefix.Locale.Get(); ok && loc.IsValid() {
		if resolved := resolvePrefixLocalizer(cp.Catalog, loc); resolved != nil {
			cp.Localizer = resolved
		}
	}
	return &cp
}

// WithCommon 返回浅拷贝的 Runtime，将叶命令最终解析的 CommonFlags 合并至副本（不修改原 Runtime，R-M3）：
//   - 与 WithPrefix 保留外层权威语种不同，WithCommon 允许叶命令的显式 local.Locale 更新副本 Localizer；
//   - 当副本尚未锁定 PreScannedJSON 且 local 显式声明了 `--json=true|false` 时，同步锁定 PreScannedJSON。
func (r *Runtime) WithCommon(local CommonFlags) *Runtime {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Global = MergeCommonFlags(r.Global, local)
	if loc, ok := local.Locale.Get(); ok && loc.IsValid() {
		if resolved := resolvePrefixLocalizer(cp.Catalog, loc); resolved != nil {
			cp.Localizer = resolved
		}
	}
	if cp.PreScannedJSON.IsNone() && local.JSONExplicit.IsSome() {
		cp.PreScannedJSON = local.JSONExplicit
	}
	return &cp
}

// SubcommandDispatch 保存多级命令前置通用标志消费与二级动作词提取的分发结果。
type SubcommandDispatch struct {
	RT       *Runtime
	Sub      string
	Rest     []string
	ExitCode int
	Handled  bool
}

// PrepareSubcommand 在多级子命令入口统一消费前置通用标志并合并至副本 Runtime；
// 命中帮助出口（-h/--help/空参/help）时经 ResolveHelpCommon 统一补扫并校验整条命令边界内的 `--lang` 与 `--json`（R-N7）；
// 遇 `--` 时保留 `--` 于 Rest 首位并锁定 JSON 边界，防止直调路径误把 `--` 后的 `--json` 当作 CLI 选项（R-M3）。
func (r *Runtime) PrepareSubcommand(
	cmd string,
	args []string,
	helpText func(*i18n.Localizer) string,
) SubcommandDispatch {
	prefix, rem, err := ConsumeSubcommandPrefix(args)
	if err != nil {
		return SubcommandDispatch{
			ExitCode: r.Fail(ExitUsage, r.effectiveJSONForCommand(cmd, args), err),
			Handled:  true,
		}
	}
	if prefix.ShowHelp || len(rem) == 0 || rem[0] == "help" {
		return r.finishSubcommandHelp(cmd, args, prefix, helpText)
	}
	next := r.applySubcommandPrefix(cmd, args, prefix)
	if rem[0] == "--" {
		return SubcommandDispatch{RT: next, Sub: rem[0], Rest: rem}
	}
	return SubcommandDispatch{RT: next, Sub: rem[0], Rest: rem[1:]}
}

func (r *Runtime) finishSubcommandHelp(
	cmd string,
	args []string,
	prefix CommonFlags,
	helpText func(*i18n.Localizer) string,
) SubcommandDispatch {
	helpCommon, hErr := ResolveHelpCommon(resolveCommandSpecForPreScan(cmd), args, prefix)
	if hErr != nil {
		return SubcommandDispatch{
			ExitCode: r.Fail(ExitUsage, r.effectiveJSONForCommand(cmd, args), hErr),
			Handled:  true,
		}
	}
	next := r.WithCommon(helpCommon)
	if helpText != nil && next != nil {
		_, _ = io.WriteString(next.Stdout, helpText(next.Loc()))
	}
	return SubcommandDispatch{ExitCode: ExitOK, Handled: true}
}

// EffectiveLocale 返回当前运行期生效的显示语言标识（优先 Localizer，其次 Global.Locale，回退 LocaleEn）。
func (r *Runtime) EffectiveLocale() domi18n.Locale {
	if r != nil && r.Localizer != nil && r.Localizer.IsValid() {
		return r.Localizer.Locale()
	}
	if r != nil {
		if loc, ok := r.Global.Locale.Get(); ok && loc.IsValid() {
			return loc
		}
	}
	return domi18n.LocaleEn
}

// EffectiveInitOptions 合并全局与命令级 `--policy` 覆盖项、全局 `--dns-server` 及生效语言，生成最终 EngineInitOptions。
func (r *Runtime) EffectiveInitOptions(localPolicy engine.PolicyProfile) EngineInitOptions {
	return r.EffectiveInitOptionsFromCommon(CommonFlags{Policy: localPolicy})
}

// EffectiveInitOptionsFromCommon 合并全局与子命令级 CommonFlags（含 `--policy`、`--dns-server` 与 `--lang`）
// 生成最终 EngineInitOptions；优先采用合并后的有效 merged.Locale，未指定时回退 r.EffectiveLocale()（R-M3）。
func (r *Runtime) EffectiveInitOptionsFromCommon(local CommonFlags) EngineInitOptions {
	var base CommonFlags
	if r != nil {
		base = r.Global
	}
	merged := MergeCommonFlags(base, local)
	loc := r.EffectiveLocale()
	if ml, ok := merged.Locale.Get(); ok && ml.IsValid() {
		loc = ml
	}
	return EngineInitOptions{
		DNSServers:    append([]string(nil), merged.DNSServers...),
		PolicyProfile: merged.Policy,
		Locale:        loc,
	}
}

// EffectiveJSON 计算当前命令的最终 `--json` 输出开关。
func (r *Runtime) EffectiveJSON(localJSON bool) bool {
	if r == nil {
		return localJSON
	}
	if v, ok := r.PreScannedJSON.Get(); ok {
		return v
	}
	return r.Global.JSON || localJSON
}

// EffectiveJSONFromCommon 计算当前命令结合叶级 CommonFlags 后的最终 `--json` 输出开关（R-M3）：
// 优先采用全局预扫描锁定的 PreScannedJSON；否则允许叶级显式 `--json=false` 覆写 Global.JSON。
func (r *Runtime) EffectiveJSONFromCommon(local CommonFlags) bool {
	if r != nil {
		if v, ok := r.PreScannedJSON.Get(); ok {
			return v
		}
	}
	if v, ok := local.JSONExplicit.Get(); ok {
		return v
	}
	if r == nil {
		return local.JSON
	}
	return r.Global.JSON || local.JSON
}

// IsStdinTTY 报告当前标准输入是否为交互终端；未注入 StdinIsTTY 钩子时严格失败关闭返回 false。
func (r *Runtime) IsStdinTTY() bool {
	return r != nil && r.Hooks.StdinIsTTY != nil && r.Hooks.StdinIsTTY()
}

// IsStderrTTY 报告当前标准错误是否为交互终端；未注入 StderrIsTTY 钩子时严格失败关闭返回 false。
func (r *Runtime) IsStderrTTY() bool {
	return r != nil && r.Hooks.StderrIsTTY != nil && r.Hooks.StderrIsTTY()
}
