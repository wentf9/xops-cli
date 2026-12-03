package cliflag

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// FlagKind 定义命令行标志的参数形态（零值 FlagKindInvalid 严格失败关闭）。
//
//xops:failclosed
type FlagKind uint8

const (
	// FlagKindInvalid 为未初始化零值，代表非法标志形态（失败关闭）。
	FlagKindInvalid FlagKind = iota
	// FlagBool 表示布尔标志：--flag / --flag=true|false（NoValueEq=true 时禁 =value）；短标不吞下参。
	FlagBool
	// FlagCount 表示可重复计数标志（如 -v / --verbose）：每次出现递增 1；--verbose=false 归零。
	FlagCount
	// FlagValue 表示必填值标志：--flag val / --flag=val / -xval / -x val。
	FlagValue
)

// IsValid 报告标志形态是否为已注册的有效枚举值。
func (k FlagKind) IsValid() bool {
	return k == FlagBool || k == FlagCount || k == FlagValue
}

// String 返回标志形态的规范英文名称，供诊断与校验消息使用。
func (k FlagKind) String() string {
	switch k {
	case FlagBool:
		return "bool"
	case FlagCount:
		return "count"
	case FlagValue:
		return "value"
	default:
		return "invalid"
	}
}

// FlagRole 标记具有状态机定界意义的特殊标志语义角色（零值 FlagRoleNone 表示普通标志）。
//
//xops:failclosed
type FlagRole uint8

const (
	// FlagRoleNone 表示普通标志，不参与 exec 目标与脚本边界状态转移。
	FlagRoleNone FlagRole = iota
	// FlagRoleInclusionSelector 表示 exec 包含型批量选择器（--all=true / --nodes / --tags / --target / --targets）。
	FlagRoleInclusionSelector
	// FlagRoleExclusionSelector 表示 exec 排除型批量选择器（--exclude-nodes / --exclude-tags，防止 R-B6 误提升）。
	FlagRoleExclusionSelector
	// FlagRoleScriptMode 表示 exec 脚本执行模式开关（--shell）。
	FlagRoleScriptMode
)

// IsValid 报告标志语义角色是否为有效枚举值。
func (r FlagRole) IsValid() bool {
	return r <= FlagRoleScriptMode
}

// String 返回标志语义角色的规范英文名称。
func (r FlagRole) String() string {
	switch r {
	case FlagRoleNone:
		return "none"
	case FlagRoleInclusionSelector:
		return "inclusion_selector"
	case FlagRoleExclusionSelector:
		return "exclusion_selector"
	case FlagRoleScriptMode:
		return "script_mode"
	default:
		return "invalid"
	}
}

// StopPolicy 定义位置参数与选项交错扫描的终止策略（零值 StopPolicyInvalid 严格失败关闭）。
//
//xops:failclosed
type StopPolicy uint8

const (
	// StopPolicyInvalid 为未初始化零值，代表非法终止策略（失败关闭）。
	StopPolicyInvalid StopPolicy = iota
	// StopAtDash 允许选项与位置参数自由交错，遇 `--` 停止选项解析（其余全归入 Positionals 与 AfterDash）。
	StopAtDash
	// StopAtFirstPositional 遇 `--`、首个非 `-` 位置参数、或（配置 StopOnUnknownFlag 时）触发边界的标志立即停止；
	// 触发停机的首 token 及之后全部参数原样写入 Parsed.PassThrough（R-B5）。
	StopAtFirstPositional
	// StopAfterTargetBeforeCommand 适用于 `ssh`：允许目标主机前与目标主机后继续解析已知本地标志，
	// 直到遇到第二个非标志位置参数（远端命令起点）或 `--` 才停止，剩余 token 原样归入 PassThrough。
	StopAfterTargetBeforeCommand
	// StopExecAware 适用于 `exec`：扫描期通过独立的 hasAll / hasOtherInc / hasShell 状态协同判定
	// 目标槽位、远端命令起点与 `--` 脚本参数边界（无扫描期粘滞冲突）；
	// FlagRoleExclusionSelector 随 Occurrences 保留供下游 finalizeExecArgs 校验防误提升（R-B6）。
	StopExecAware
)

// IsValid 报告终止策略是否为已定义的有效枚举值。
func (p StopPolicy) IsValid() bool {
	return p >= StopAtDash && p <= StopExecAware
}

// String 返回终止策略的规范英文名称。
func (p StopPolicy) String() string {
	switch p {
	case StopAtDash:
		return "stop_at_dash"
	case StopAtFirstPositional:
		return "stop_at_first_positional"
	case StopAfterTargetBeforeCommand:
		return "stop_after_target_before_command"
	case StopExecAware:
		return "stop_exec_aware"
	default:
		return "invalid"
	}
}

// FlagDef 描述单个命令行标志的完整静态契约（导出纯数据描述符，不标 //xops:opaque）。
type FlagDef struct {
	ID        string   // 稳定逻辑标识（如 "port", "user", "verbose", "shell"）
	Long      string   // 主长选项名（不含 "--"），可为空（仅短选项如 -N/-G/-O）
	Aliases   []string // 附加长选项别名（如 "identity-file", "proxy-jump", "socket"）
	Shorts    []byte   // 单字节 ASCII 短选项列表（如 {'p'} 或 {'P', 'p'}；严禁注册 'h'）
	Kind      FlagKind
	Role      FlagRole
	NoValueEq bool // 为 true 时禁止 `--name=...` 形式（如 --help / --ipv4 / --ipv6，R-M4）
}

// CommandSpec 描述单个命令或子命令节点的静态解析元数据。
type CommandSpec struct {
	Name                string        // 规范命令名（如 "ssh", "exec", "hosts", "probe"）
	Aliases             []string      // 命令别名（如 "host", "inventory"；"profile"；"ls"；"rm"）
	StopPolicy          StopPolicy    // 本节点选项定界策略
	AllowCommon         bool          // 自动注入 --json/--policy/--lang/--dns-server/--help
	AllowHelpOnlyCommon bool          // 仅注入 --json/--lang/--help（供 help/version）
	DisableHelpShort    bool          // 为 true 时不拦截 -h/--help 短路（供 RootPrefix 与 help 主题解析，R-B5）
	StopOnUnknownFlag   bool          // 为 true 时遇未知标志不报错而停止并将剩余切片写入 PassThrough（专供 ParseGlobalPrefix 兼容，R-B5）
	OptionalSubcommand  bool          // 首个 `--` 前位置词若命中 Subcommands 则单次跃迁并继承父 Flags（R-M1）
	Flags               []FlagDef     // 本节点标志集合
	Subcommands         []CommandSpec // 递归下级子命令树（支持 2 级与 3 级如 hosts -> profiles -> add）
}

// Occurrence 按原始从左到右出现顺序记录每次已匹配标志，支撑单趟保序回放（R-M4/R-N1）。
type Occurrence struct {
	ID      string
	RawFlag string
	IsShort bool
	Short   byte
	Value   string
	BoolVal bool
	HasEq   bool
}

// Parsed 保存一次 cliflag.Parse 的完整不可变解析结果。
type Parsed struct {
	Subcommand  string       // OptionalSubcommand 命中时的规范子命令名（含 "help"；空串表示默认模式）
	ShowHelp    bool         // 遇合法独立 `-h` 或 `--help`（且 !DisableHelpShort）时短路置 true
	Occurrences []Occurrence // 按原始出现顺序记录的全部标志事件
	Positionals []string     // `--` 之前收集的非标志位置参数（ssh/exec 下仅含目标槽位）
	AfterDash   []string     // 显式 `--` 之后的全部原始参数
	PassThrough []string     // StopAtFirstPositional / StopAfterTargetBeforeCommand / StopExecAware 捕获的剩余切片
	HasDash     bool         // 命令行是否显式出现 `--`
	DashPos     int          // `--` 在位置序列中的索引（HasDash=false 时为 -1）
}

// PreScanResult 保存统一词法预扫描识别出的语言覆盖与 CLI `--json` 输出开关。
type PreScanResult struct {
	Locale       algebraic.Option[domi18n.Locale]
	JSON         bool
	JSONExplicit algebraic.Option[bool]
}

// EffectiveFlags 返回命令节点 spec 生效的完整标志集合副本（自动按需注入 Common / HelpOnlyCommon 标志组）。
func EffectiveFlags(spec CommandSpec) []FlagDef {
	var extra []FlagDef
	if spec.AllowCommon {
		extra = append(extra, CommonFlagDefs()...)
	}
	if spec.AllowHelpOnlyCommon {
		extra = append(extra, HelpOnlyCommonFlagDefs()...)
	}
	out := make([]FlagDef, 0, len(extra)+len(spec.Flags))
	out = append(out, extra...)
	out = append(out, spec.Flags...)
	return out
}

// FindSubcommand 在 spec.Subcommands 中按规范名或别名查找直接下级子命令。
func FindSubcommand(spec CommandSpec, token string) (CommandSpec, bool) {
	if token == "" {
		return CommandSpec{}, false
	}
	for _, sub := range spec.Subcommands {
		if sub.Name == token || slices.Contains(sub.Aliases, token) {
			return sub, true
		}
	}
	return CommandSpec{}, false
}

// ValidateSpec 递归校验命令树静态契约：
// 0 非法零值、0 重复标志/短标、0 注册保留短标 `'h'`、保留长名 `"help"` 仅允规范声明、
// 0 同级子命令冲突，以及 OptionalSubcommand 父子 0 冲突与单跳封顶（禁嵌套子命令，R-M11）。
func ValidateSpec(spec CommandSpec) error {
	return validateCommandNode(spec, nil)
}

func validateCommandNode(spec CommandSpec, inherited *flagIndex) error {
	if err := validateCommandHeader(spec); err != nil {
		return err
	}
	idx := cloneFlagIndex(inherited)
	for _, def := range EffectiveFlags(spec) {
		if err := validateAndInsertFlag(idx, def); err != nil {
			return err
		}
	}
	return validateSubcommands(spec, idx)
}

func validateCommandHeader(spec CommandSpec) error {
	if !validateCommandWord(spec.Name) {
		return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "command_name"), domi18n.BoundStr("value", spec.Name))
	}
	if !spec.StopPolicy.IsValid() {
		return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "stop_policy"), domi18n.BoundStr("value", spec.StopPolicy.String()))
	}
	if spec.AllowCommon && spec.AllowHelpOnlyCommon {
		return domi18n.E(domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "AllowCommon"), domi18n.Str("second", "AllowHelpOnlyCommon"))
	}
	seen := map[string]bool{spec.Name: true}
	for _, alias := range spec.Aliases {
		if !validateCommandWord(alias) {
			return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "command_alias"), domi18n.BoundStr("value", alias))
		}
		if seen[alias] {
			return domi18n.E(domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "command_alias"), domi18n.BoundStr("value", alias))
		}
		seen[alias] = true
	}
	return nil
}

func validateSubcommands(spec CommandSpec, idx *flagIndex) error {
	seenNames := make(map[string]bool, len(spec.Subcommands))
	var childInherited *flagIndex
	if spec.OptionalSubcommand {
		childInherited = idx
	}
	for _, sub := range spec.Subcommands {
		if spec.OptionalSubcommand && (len(sub.Subcommands) > 0 || sub.OptionalSubcommand) {
			return domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "optional_subcommand_nested"))
		}
		if err := registerSubcommandNames(seenNames, sub); err != nil {
			return err
		}
		if err := validateCommandNode(sub, childInherited); err != nil {
			return err
		}
	}
	return nil
}

func registerSubcommandNames(seen map[string]bool, sub CommandSpec) error {
	if seen[sub.Name] {
		return domi18n.E(domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "subcommand"), domi18n.BoundStr("value", sub.Name))
	}
	seen[sub.Name] = true
	for _, alias := range sub.Aliases {
		if seen[alias] {
			return domi18n.E(domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "subcommand"), domi18n.BoundStr("value", alias))
		}
		seen[alias] = true
	}
	return nil
}
