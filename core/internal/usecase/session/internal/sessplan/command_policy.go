package sessplan

import (
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	// MaxAutoPrivilegeProbeBytes 限制 method=auto 远端提权探测输出字节上限，防止恶意输出耗尽内存。
	MaxAutoPrivilegeProbeBytes = 4096

	posixAutoPrivProbeCmd = "if command -v sudo >/dev/null 2>&1; then printf 'XOPS_PRIV=sudo\\n'; elif command -v doas >/dev/null 2>&1; then printf 'XOPS_PRIV=doas\\n'; elif command -v su >/dev/null 2>&1; then printf 'XOPS_PRIV=su\\n'; else printf 'XOPS_PRIV=none\\n'; fi"
	fishAutoPrivProbeCmd  = "if type -q sudo; printf 'XOPS_PRIV=sudo\\n'; else if type -q doas; printf 'XOPS_PRIV=doas\\n'; else if type -q su; printf 'XOPS_PRIV=su\\n'; else; printf 'XOPS_PRIV=none\\n'; end"
	cshAutoPrivProbeCmd   = `sh -c 'if command -v sudo >/dev/null 2>&1; then printf "XOPS_PRIV=sudo\n"; elif command -v doas >/dev/null 2>&1; then printf "XOPS_PRIV=doas\n"; elif command -v su >/dev/null 2>&1; then printf "XOPS_PRIV=su\n"; else printf "XOPS_PRIV=none\n"; fi'`
)

// ExecutionInheritanceSpec 描述 6 级执行启动配置继承链的各层可选输入；
// 严格按 CLI > PlaybookStep > PlaybookSettings > Node > Global > server 优先级折叠求解。
type ExecutionInheritanceSpec struct {
	CLI              algebraic.Option[execution.LaunchProfile]
	PlaybookStep     algebraic.Option[execution.LaunchProfile]
	PlaybookSettings algebraic.Option[execution.LaunchProfile]
	Node             algebraic.Option[execution.LaunchProfile]
	Global           algebraic.Option[execution.LaunchProfile]
}

// ExtractCommandTexts 提取供 gate.GateRequestSpec.CommandTexts 内存期黑名单 Glob 匹配使用的命令文本切片：
// 覆盖原始命令/脚本文本、多行脚本逐行正文、Argv 规范拼接串及各独立参数项，去重保序；
// 返回值仅供评估期内存借用，严禁写入 OperationBinding、审计、事件流或展示摘要。
func ExtractCommandTexts(cmd execution.CommandPlan) []string {
	if !cmd.IsValid() {
		return nil
	}
	var out []string
	appendUnique := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if raw := cmd.Command(); raw != "" {
		appendUnique(raw)
		if strings.ContainsAny(raw, "\r\n") {
			for line := range strings.SplitSeq(raw, "\n") {
				appendUnique(strings.TrimSpace(line))
			}
		}
	}
	if argv := cmd.Argv(); len(argv) > 0 {
		appendUnique(strings.Join(argv, " "))
		for _, arg := range argv {
			appendUnique(arg)
		}
	}
	return out
}

// ResolveLaunchProfile 按 6 级继承链（CLI > PlaybookStep > PlaybookSettings > Node > Global > server）
// 校验并求解生效 execution.LaunchProfile；任一非空层携带无效零值配置时严格失败关闭。
func ResolveLaunchProfile(spec ExecutionInheritanceSpec) (execution.LaunchProfile, error) {
	layers := [5]algebraic.Option[execution.LaunchProfile]{
		spec.CLI, spec.PlaybookStep, spec.PlaybookSettings, spec.Node, spec.Global,
	}
	var chosen algebraic.Option[execution.LaunchProfile]
	for _, opt := range layers {
		p, ok := opt.Get()
		if !ok {
			continue
		}
		if !p.IsValid() {
			return ZeroVal[execution.LaunchProfile](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LaunchProfile"))
		}
		if chosen.IsNone() {
			chosen = algebraic.Some(p)
		}
	}
	return chosen.OrElse(execution.DefaultServerLaunchProfile()), nil
}

// ApplyInheritedLaunchProfile 在目标配置与当前命令计划不同时以新 LaunchProfile 重构并复核 CommandPlan
// （完整触发领域层 fish/csh/tcsh 兼容性与 csh/tcsh 脚本禁 Argv 护栏）。
func ApplyInheritedLaunchProfile(cmd execution.CommandPlan, target execution.LaunchProfile) (execution.CommandPlan, error) {
	if !cmd.IsValid() {
		return ZeroVal[execution.CommandPlan](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CommandPlan"))
	}
	if !target.IsValid() {
		return ZeroVal[execution.CommandPlan](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LaunchProfile"))
	}
	if cmd.Profile().Equal(target) {
		return cmd, nil
	}
	return execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:           cmd.Kind(),
		Profile:        target,
		Command:        cmd.Command(),
		Argv:           cmd.Argv(),
		WorkDir:        cmd.WorkDir(),
		Env:            cmd.Env(),
		Timeout:        cmd.Timeout(),
		MaxOutputBytes: algebraic.Some(cmd.MaxOutputBytes()),
		PTY:            cmd.PTY(),
	})
}

// ResolveEffectiveCommand 按“显式 override > 命令已携带非默认配置 > Node > Global > server”顺序求解最终 CommandPlan。
func ResolveEffectiveCommand(
	cmd execution.CommandPlan,
	override, node, global algebraic.Option[execution.LaunchProfile],
) (execution.CommandPlan, error) {
	if !cmd.IsValid() {
		return ZeroVal[execution.CommandPlan](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CommandPlan"))
	}
	// 先全量校验三层可选输入，确保非法配置永不因高优先级遮蔽而静默放行。
	resolved, err := ResolveLaunchProfile(ExecutionInheritanceSpec{CLI: override, Node: node, Global: global})
	if err != nil {
		return ZeroVal[execution.CommandPlan](), err
	}
	if override.IsSome() {
		return ApplyInheritedLaunchProfile(cmd, resolved)
	}
	if !cmd.Profile().Equal(execution.DefaultServerLaunchProfile()) {
		return cmd, nil
	}
	return ApplyInheritedLaunchProfile(cmd, resolved)
}

// MergeSessionEnv 将 SetEnv 显式赋值合并至 SendEnv 过滤结果之上（SetEnv 优先级更高），返回新副本。
func MergeSessionEnv(sendEnv, setEnv map[string]string) map[string]string {
	if len(sendEnv) == 0 && len(setEnv) == 0 {
		return nil
	}
	out := make(map[string]string, len(sendEnv)+len(setEnv))
	maps.Copy(out, sendEnv)
	maps.Copy(out, setEnv)
	return out
}

// BuildPrivilegeAutoProbePlan 构造面向 method=auto 的方言感知只读提权工具探测计划（优先级 sudo > doas > su）；
// 对 PowerShell/Cmd 或未知非法方言严格失败关闭。
func BuildPrivilegeAutoProbePlan(dialect execution.LaunchDialect) (execution.CommandPlan, error) {
	var rawCmd string
	var dialectOpt algebraic.Option[execution.LaunchDialect]
	switch dialect {
	case execution.DialectUnknown, execution.DialectRaw:
		rawCmd = posixAutoPrivProbeCmd
	case execution.DialectPOSIX:
		rawCmd, dialectOpt = posixAutoPrivProbeCmd, algebraic.Some(execution.DialectPOSIX)
	case execution.DialectFish:
		rawCmd, dialectOpt = fishAutoPrivProbeCmd, algebraic.Some(execution.DialectFish)
	case execution.DialectCsh:
		rawCmd, dialectOpt = cshAutoPrivProbeCmd, algebraic.Some(execution.DialectCsh)
	case execution.DialectPowerShell, execution.DialectCmd:
		return ZeroVal[execution.CommandPlan](), domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto_dialect"))
	default:
		return ZeroVal[execution.CommandPlan](), domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto_dialect"))
	}
	prof, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: dialectOpt, Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	if err != nil {
		return ZeroVal[execution.CommandPlan](), err
	}
	return execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: prof, Command: rawCmd,
		MaxOutputBytes: algebraic.Some(uint64(MaxAutoPrivilegeProbeBytes)),
	})
}

// ParsePrivilegeAutoProbeOutput 解析 method=auto 远端探针输出为具体三态 ports.PrivilegeMethod（sudo/doas/su）；
// 命中 XOPS_PRIV=none 或缺失合法标记时严格失败关闭，绝不盲猜回退。
func ParsePrivilegeAutoProbeOutput(raw string) (ports.PrivilegeMethod, error) {
	for line := range strings.SplitSeq(raw, "\n") {
		switch strings.TrimSpace(line) {
		case "XOPS_PRIV=sudo":
			return ports.PrivilegeMethodSudo, nil
		case "XOPS_PRIV=doas":
			return ports.PrivilegeMethodDoas, nil
		case "XOPS_PRIV=su":
			return ports.PrivilegeMethodSu, nil
		case "XOPS_PRIV=none":
			return ports.PrivilegeMethodInvalid, domi18n.WrapS(ErrInvalidProbeResult, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto"))
		}
	}
	return ports.PrivilegeMethodInvalid, domi18n.WrapS(ErrInvalidProbeResult, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto"))
}

// BoundedBuffer 提供带硬字节上限的只追加内存缓冲区，用于吸收受限只读探针输出并防 OOM。
type BoundedBuffer struct {
	limit int
	buf   strings.Builder
}

// NewBoundedBuffer 构造字节上限为 limit 的只追加缓冲区。
func NewBoundedBuffer(limit int) *BoundedBuffer { return &BoundedBuffer{limit: limit} }

// Write 实现 io.Writer，超限部分静默截断同时报告完整写入长度避免中断远端进程。
func (b *BoundedBuffer) Write(p []byte) (int, error) {
	if rem := b.limit - b.buf.Len(); rem > 0 {
		b.buf.Write(p[:min(len(p), rem)])
	}
	return len(p), nil
}

// String 返回已缓冲的文本内容。
func (b *BoundedBuffer) String() string { return b.buf.String() }
