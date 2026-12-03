package sessplan

import (
	"maps"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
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

// ResolveEffectiveCommand 按“显式 override > 命令已携带非默认配置 > Node > Global > server”顺序求解最终 CommandPlan；
// 当 override 为空且命令为 PlanKindScript 时，若 Node > Global 指定了与当前不同的有效外层启动方言，
// 自动经 cmd.WithOuterDialect(d) 重投影外层方言（完整保留脚本解释器与 Argv，并按目标外层方言转义；不兼容组合失败关闭）。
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
	if cmd.Kind() == execution.PlanKindScript {
		if d := resolved.Dialect(); d.IsValid() && d != execution.DialectUnknown && d != cmd.Profile().Dialect() {
			return cmd.WithOuterDialect(d)
		}
		return cmd, nil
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
