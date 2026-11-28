package autoplan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/ports"
)

// PrivilegeAutoProbeCommand 是在远端会话中按固定确定性优先序（sudo > doas > su）探测可用提权工具的只读命令；
// 外层使用无换行、无嵌套单引号的 /bin/sh -c 包装，兼容 POSIX / fish / csh / tcsh 默认登录壳。
const PrivilegeAutoProbeCommand = `/bin/sh -c 'for c in sudo doas su; do command -v "$c" >/dev/null 2>&1 && { printf "%s\n" "$c"; exit 0; }; done; exit 1'`

// MaxPrivilegeProbeOutputBytes 限制提权自动探测捕获的远端标准输出上限（仅需单行工具名）。
const MaxPrivilegeProbeOutputBytes uint64 = 256

// ResolveEffectivePrivilege 按严格优先序（CLI > Playbook step > Playbook settings > Node > None）求解生效提权策略；
// 任意高优先级显式声明 PrivilegePolicyNone 将覆盖低优先级提权设置并关闭提权。
func ResolveEffectivePrivilege(
	cliPriv, stepPriv, settingsPriv, nodePriv algebraic.Option[inventory.PrivilegePolicy],
) algebraic.Option[inventory.PrivilegePolicy] {
	for _, cand := range [...]algebraic.Option[inventory.PrivilegePolicy]{cliPriv, stepPriv, settingsPriv, nodePriv} {
		if p, ok := cand.Get(); ok && p.IsValid() {
			return algebraic.Some(p)
		}
	}
	return algebraic.None[inventory.PrivilegePolicy]()
}

// HasActivePrivilege 报告可选提权策略是否有效且启用了提权（即方法非 PrivilegePolicyNone）。
func HasActivePrivilege(opt algebraic.Option[inventory.PrivilegePolicy]) bool {
	p, ok := opt.Get()
	return ok && p.IsValid() && p.Method() != inventory.PrivilegePolicyNone
}

// MapConcretePrivilegeMethod 将具体三态持久化策略方法映射为 ports.PrivilegeMethod；
// auto/none/invalid 一律失败关闭返回 (PrivilegeMethodInvalid, false)。
func MapConcretePrivilegeMethod(kind inventory.PrivilegePolicyKind) (ports.PrivilegeMethod, bool) {
	switch kind {
	case inventory.PrivilegePolicySudo:
		return ports.PrivilegeMethodSudo, true
	case inventory.PrivilegePolicySu:
		return ports.PrivilegeMethodSu, true
	case inventory.PrivilegePolicyDoas:
		return ports.PrivilegeMethodDoas, true
	default:
		return ports.PrivilegeMethodInvalid, false
	}
}

// ParseAutoProbePrivilegeMethod 解析自动提权探针标准输出为具体三态 ports.PrivilegeMethod；未识别一律失败关闭。
func ParseAutoProbePrivilegeMethod(stdout string) (ports.PrivilegeMethod, bool) {
	switch strings.TrimSpace(stdout) {
	case "sudo":
		return ports.PrivilegeMethodSudo, true
	case "doas":
		return ports.PrivilegeMethodDoas, true
	case "su":
		return ports.PrivilegeMethodSu, true
	default:
		return ports.PrivilegeMethodInvalid, false
	}
}

// FormatPrivilegePolicy 将持久化提权策略格式化为确定性绑定参数串（对自定义正则仅记录 SHA-256 前缀避免原文泄漏）。
func FormatPrivilegePolicy(p inventory.PrivilegePolicy) string {
	if !p.IsValid() {
		return "invalid"
	}
	s := p.Method().String() + "/non_interactive=" + strconv.FormatBool(p.NonInteractive())
	if pat, ok := p.PromptPattern().Get(); ok {
		sum := sha256.Sum256([]byte(pat))
		s += "/prompt=" + hex.EncodeToString(sum[:8])
	}
	return s
}

// PlaybookUsesPrivilege 判定 Playbook 在匹配的目标节点集上是否存在任意需提权执行的 StepShell/StepScript
// （含 StepEnsure 内嵌子动作；StepCopy/StepTemplate 恒走纯 SFTP 绝不提权）。
func PlaybookUsesPrivilege(
	pb playbook.Playbook,
	targets []TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
) bool {
	for _, st := range pb.StepSlice() {
		if stepActionUsesPrivilege(st, targets, cliPriv, settingsPriv) {
			return true
		}
	}
	return false
}

func stepActionUsesPrivilege(
	st playbook.Step,
	targets []TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
) bool {
	for _, target := range targets {
		if !st.MatchesTags(target.Tags) {
			continue
		}
		if actionUsesPrivilegeOnNode(st.Action(), cliPriv, settingsPriv, target.Privilege) {
			return true
		}
	}
	return false
}

func actionUsesPrivilegeOnNode(
	act playbook.StepAction,
	cliPriv, settingsPriv, nodePriv algebraic.Option[inventory.PrivilegePolicy],
) bool {
	switch v := act.(type) {
	case *playbook.StepShell:
		return HasActivePrivilege(ResolveEffectivePrivilege(cliPriv, v.Privilege(), settingsPriv, nodePriv))
	case *playbook.StepScript:
		return HasActivePrivilege(ResolveEffectivePrivilege(cliPriv, v.Privilege(), settingsPriv, nodePriv))
	case *playbook.StepCopy, *playbook.StepTemplate:
		return false
	case *playbook.StepEnsure:
		return actionUsesPrivilegeOnNode(v.Check(), cliPriv, settingsPriv, nodePriv) ||
			actionUsesPrivilegeOnNode(v.Action(), cliPriv, settingsPriv, nodePriv)
	default:
		return false
	}
}

// ClassifyPrivilegeOutcome 对提权端口返回结果实施失败关闭分类：
// 已知启动前鉴权/参数拒绝映射为 OutcomeNotStarted，其余无有效结果的错误一律升级为 OutcomeUnknown（严禁重试）。
func ClassifyPrivilegeOutcome(ctx context.Context, out execution.ExecutionOutcome, runErr error) execution.ExecutionOutcome {
	if out != nil && out.IsValid() {
		return out
	}
	if runErr == nil {
		return ClassifyPostStartOutcome(ctx, nil, domi18n.E(domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "outcome")))
	}
	preErrs := []error{
		ports.ErrAuthFailed, ports.ErrVaultLocked, ports.ErrSecretNotFound,
		ports.ErrInteractionUnavailable, ports.ErrInteractionCanceled,
		ports.ErrInvalidArgument, ports.ErrUnsupported, ports.ErrPermissionDenied,
	}
	if slices.ContainsFunc(preErrs, func(t error) bool { return errors.Is(runErr, t) }) {
		return MakeNotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_prestart_failed", runErr)
	}
	return ClassifyPostStartOutcome(ctx, nil, runErr)
}
