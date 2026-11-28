package sessplan

import (
	"maps"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	// MaxAutoPrivilegeProbeBytes 限制 method=auto 远端提权探测输出字节上限，防止恶意输出耗尽内存。
	MaxAutoPrivilegeProbeBytes = 4096

	// UnifiedAutoPrivProbeCmd 是跨 POSIX/fish/csh/tcsh 登录壳统一执行的只读提权工具探针
	// （优先级 sudo > doas > su；内层经 /bin/sh -c 隔离词法并以 XOPS_PRIV= 前缀防 MOTD 污染）。
	UnifiedAutoPrivProbeCmd = `/bin/sh -c 'for c in sudo doas su; do command -v "$c" >/dev/null 2>&1 && { printf "XOPS_PRIV=%s\n" "$c"; exit 0; }; done; printf "XOPS_PRIV=none\n"'`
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

// ValidatePrivilegeOuterDialect 校验远端提权外层登录壳方言，对非 Unix 提权受支持方言
// （PowerShell / Cmd / Raw）立即失败关闭返回 ports.ErrUnsupported。
func ValidatePrivilegeOuterDialect(dialect execution.LaunchDialect) error {
	if dialect == execution.DialectPowerShell || dialect == execution.DialectCmd || dialect == execution.DialectRaw {
		return domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_dialect"))
	}
	return nil
}

// ReprojectPrivilegeOuterDialect 在命令原外层方言为 DialectUnknown 且已探测到合法外层方言时执行重投影。
func ReprojectPrivilegeOuterDialect(cmd execution.CommandPlan, probed execution.LaunchDialect) (execution.CommandPlan, error) {
	if cmd.Profile().Dialect() != execution.DialectUnknown || probed == execution.DialectUnknown {
		return cmd, nil
	}
	reproj, err := cmd.WithOuterDialect(probed)
	if err != nil {
		return ZeroVal[execution.CommandPlan](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return reproj, nil
}

// BuildPrivilegeAutoProbePlan 构造面向 method=auto 的跨壳统一只读提权工具探测计划（优先级 sudo > doas > su）；
// 对 PowerShell/Cmd/Raw 或未知非法方言严格失败关闭。
func BuildPrivilegeAutoProbePlan(dialect execution.LaunchDialect) (execution.CommandPlan, error) {
	var dialectOpt algebraic.Option[execution.LaunchDialect]
	switch dialect {
	case execution.DialectUnknown:
	case execution.DialectPOSIX, execution.DialectFish, execution.DialectCsh:
		dialectOpt = algebraic.Some(dialect)
	case execution.DialectPowerShell, execution.DialectCmd, execution.DialectRaw:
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
		Kind: execution.PlanKindCommand, Profile: prof, Command: UnifiedAutoPrivProbeCmd,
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
