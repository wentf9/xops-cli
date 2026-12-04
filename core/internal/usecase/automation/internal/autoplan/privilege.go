package autoplan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// PrivilegeAutoProbeCommand 是在远端会话中按固定确定性优先序（sudo > doas > su）探测可用提权工具的跨壳统一只读命令；
// 外层采用无换行、无嵌套单引号的 /bin/sh -c 包装（兼容 POSIX / fish / csh / tcsh），输出 XOPS_PRIV= 前缀防 MOTD 污染。
const PrivilegeAutoProbeCommand = `/bin/sh -c 'for c in sudo doas su; do command -v "$c" >/dev/null 2>&1 && { printf "XOPS_PRIV=%s\n" "$c"; exit 0; }; done; printf "XOPS_PRIV=none\n"'`

// MaxPrivilegeProbeOutputBytes 限制提权自动探测捕获的远端标准输出上限（兼容前置 MOTD 且防 OOM）。
const MaxPrivilegeProbeOutputBytes uint64 = 4096

const nodePrivilegeDigestDomainTag = "xops.automation.node_privilege.v1"

// IsUnsupportedPrivilegeDialect 报告给定外层方言是否为不支持 POSIX 提权的非 Unix/原始方言（PowerShell/Cmd/Raw）。
func IsUnsupportedPrivilegeDialect(d execution.LaunchDialect) bool {
	return d == execution.DialectPowerShell || d == execution.DialectCmd || d == execution.DialectRaw
}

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

// ParseAutoProbePrivilegeMethod 逐行解析统一自动提权探针标准输出（XOPS_PRIV=sudo/doas/su）为具体三态 ports.PrivilegeMethod；
// 命中 XOPS_PRIV=none 或缺失合法标记时严格失败关闭，防 MOTD 文本误匹配。
func ParseAutoProbePrivilegeMethod(stdout string) (ports.PrivilegeMethod, bool) {
	for line := range strings.SplitSeq(stdout, "\n") {
		switch strings.TrimSpace(line) {
		case "XOPS_PRIV=sudo":
			return ports.PrivilegeMethodSudo, true
		case "XOPS_PRIV=doas":
			return ports.PrivilegeMethodDoas, true
		case "XOPS_PRIV=su":
			return ports.PrivilegeMethodSu, true
		case "XOPS_PRIV=none":
			return ports.PrivilegeMethodInvalid, false
		}
	}
	return ports.PrivilegeMethodInvalid, false
}

// FormatPrivilegePolicy 将持久化提权策略格式化为确定性绑定参数串（对自定义正则仅记录完整 32 字节 SHA-256 十六进制摘要避免原文泄漏）。
func FormatPrivilegePolicy(p inventory.PrivilegePolicy) string {
	if !p.IsValid() {
		return "invalid"
	}
	s := p.Method().String() + "/non_interactive=" + strconv.FormatBool(p.NonInteractive())
	if pat, ok := p.PromptPattern().Get(); ok {
		sum := sha256.Sum256([]byte(pat))
		s += "/prompt=" + hex.EncodeToString(sum[:])
	}
	return s
}

// PlaybookPrivilegeBindingSpec 描述 Playbook 两步审批全维度提权绑定所需的只读元数据（0 明文）。
type PlaybookPrivilegeBindingSpec struct {
	Playbook          playbook.Playbook
	Targets           []TargetMeta
	CLIPrivilege      algebraic.Option[inventory.PrivilegePolicy]
	SettingsPrivilege algebraic.Option[inventory.PrivilegePolicy]
	TargetUser        algebraic.Option[option.Username]
	PasswordRef       algebraic.Option[secret.Ref]
	PromptMode        ports.PrivilegePromptMode
}

// AppendPlaybookPrivilegeBindingParams 将 Playbook 提权目标用户、脱敏口令引用、交互提示策略与
// 按 NodeID 升序计算的节点/步骤提权策略摘要写入 OperationBinding.Parameters，防 Round-1/Round-2 审批篡改。
func AppendPlaybookPrivilegeBindingParams(params map[string]string, spec PlaybookPrivilegeBindingSpec) error {
	digest, err := DigestNodePrivilegePolicies(
		spec.Playbook, spec.Targets, spec.CLIPrivilege, spec.SettingsPrivilege,
	)
	if err != nil {
		return err
	}
	targetUser := "default:root"
	if u, ok := spec.TargetUser.Get(); ok && u.IsValid() {
		targetUser = u.String()
	}
	passRef := "none"
	if ref, ok := spec.PasswordRef.Get(); ok && ref.IsValid() {
		passRef = "ref:" + ref.String()
	}
	params["privilege_target_user"] = targetUser
	params["privilege_password_ref"] = passRef
	params["privilege_prompt_mode"] = spec.PromptMode.BindingString()
	params["node_privilege_digest"] = digest.String()
	return nil
}

// DigestNodePrivilegePolicies 按 NodeID 升序对每个目标节点的节点级提权策略、脱敏口令引用及
// 命中该节点的全部步骤生效提权策略做长度前缀 SHA-256 摘要，保证任意节点/步骤提权参数变化必致摘要失配；
// 遇未知/非法步骤动作类型一律 fail-closed 返回 ErrUnsupportedAction。
func DigestNodePrivilegePolicies(
	pb playbook.Playbook,
	targets []TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
) (security.Digest, error) {
	sorted := slices.Clone(targets)
	slices.SortFunc(sorted, func(a, b TargetMeta) int { return a.NodeID.Compare(b.NodeID) })
	h := sha256.New()
	writeLenPrefixed(h, nodePrivilegeDigestDomainTag)
	writeUint64BE(h, uint64(len(sorted)))
	steps := pb.StepSlice()
	for _, t := range sorted {
		if err := writeNodePrivilegeHash(h, t, steps, cliPriv, settingsPriv); err != nil {
			var zero security.Digest
			return zero, err
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum), nil
}

func writeNodePrivilegeHash(
	w io.Writer,
	target TargetMeta,
	steps []playbook.Step,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
) error {
	writeLenPrefixed(w, target.NodeID.String())
	if p, ok := target.Privilege.Get(); ok && p.IsValid() {
		writeLenPrefixed(w, FormatPrivilegePolicy(p))
	} else {
		writeLenPrefixed(w, "none")
	}
	if ref, ok := target.PrivilegePasswordRef.Get(); ok && ref.IsValid() {
		writeLenPrefixed(w, "ref:"+ref.String())
	} else {
		writeLenPrefixed(w, "none")
	}
	matched := make([]playbook.Step, 0, len(steps))
	for _, st := range steps {
		if st.MatchesTags(target.Tags) {
			matched = append(matched, st)
		}
	}
	writeUint64BE(w, uint64(len(matched)))
	for _, st := range matched {
		writeLenPrefixed(w, st.ID().String())
		if err := writeActionPrivilegeHash(w, st.Action(), cliPriv, settingsPriv, target.Privilege); err != nil {
			return err
		}
	}
	return nil
}

func writeActionPrivilegeHash(
	w io.Writer,
	act playbook.StepAction,
	cliPriv, settingsPriv, nodePriv algebraic.Option[inventory.PrivilegePolicy],
) error {
	switch v := act.(type) {
	case *playbook.StepShell:
		writeLenPrefixed(w, "shell")
		writeEffectivePrivilegeTag(w, ResolveEffectivePrivilege(cliPriv, v.Privilege(), settingsPriv, nodePriv))
		return nil
	case *playbook.StepScript:
		writeLenPrefixed(w, "script")
		writeEffectivePrivilegeTag(w, ResolveEffectivePrivilege(cliPriv, v.Privilege(), settingsPriv, nodePriv))
		return nil
	case *playbook.StepCopy:
		writeLenPrefixed(w, "copy:none")
		return nil
	case *playbook.StepTemplate:
		writeLenPrefixed(w, "template:none")
		return nil
	case *playbook.StepEnsure:
		writeLenPrefixed(w, "ensure")
		if err := writeActionPrivilegeHash(w, v.Check(), cliPriv, settingsPriv, nodePriv); err != nil {
			return err
		}
		return writeActionPrivilegeHash(w, v.Action(), cliPriv, settingsPriv, nodePriv)
	default:
		return ErrUnsupportedAction
	}
}

func writeEffectivePrivilegeTag(w io.Writer, eff algebraic.Option[inventory.PrivilegePolicy]) {
	if p, ok := eff.Get(); ok && p.IsValid() {
		writeLenPrefixed(w, FormatPrivilegePolicy(p))
		return
	}
	writeLenPrefixed(w, "unset")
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

// PlaybookNeedsVault 报告 Playbook 提权执行中是否至少有一个目标节点按全仓唯一优先序
// （RequestRef > PromptMode==Force > NodeRef）需要从 SecretVault 借用显式口令引用。
func PlaybookNeedsVault(
	pb playbook.Playbook,
	targets []TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
	cliPassRef algebraic.Option[secret.Ref],
	promptMode ports.PrivilegePromptMode,
) bool {
	steps := pb.StepSlice()
	for _, target := range targets {
		if ports.ResolveEffectivePrivilegePasswordRef(cliPassRef, promptMode, target.PrivilegePasswordRef).IsNone() {
			continue
		}
		if nodeStepsNeedInteractivePrivilege(steps, target, cliPriv, settingsPriv) {
			return true
		}
	}
	return false
}

// PlaybookNeedsForcedPrompt 报告 Playbook 在 PrivilegePromptForce 下是否至少有一个匹配步骤/节点
// 实际需要强制交互提权提示（无请求级显式口令引用，且生效提权启用且非 NonInteractive）。
func PlaybookNeedsForcedPrompt(
	pb playbook.Playbook,
	targets []TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
	cliPassRef algebraic.Option[secret.Ref],
	promptMode ports.PrivilegePromptMode,
) bool {
	if promptMode != ports.PrivilegePromptForce || cliPassRef.IsSome() {
		return false
	}
	steps := pb.StepSlice()
	for _, target := range targets {
		if nodeStepsNeedInteractivePrivilege(steps, target, cliPriv, settingsPriv) {
			return true
		}
	}
	return false
}

func nodeStepsNeedInteractivePrivilege(
	steps []playbook.Step,
	target TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
) bool {
	for _, st := range steps {
		if !st.MatchesTags(target.Tags) {
			continue
		}
		if actionNeedsInteractivePrivilege(st.Action(), cliPriv, settingsPriv, target.Privilege) {
			return true
		}
	}
	return false
}

func actionNeedsInteractivePrivilege(
	act playbook.StepAction,
	cliPriv, settingsPriv, nodePriv algebraic.Option[inventory.PrivilegePolicy],
) bool {
	switch v := act.(type) {
	case *playbook.StepShell:
		return isInteractiveActivePrivilege(ResolveEffectivePrivilege(cliPriv, v.Privilege(), settingsPriv, nodePriv))
	case *playbook.StepScript:
		return isInteractiveActivePrivilege(ResolveEffectivePrivilege(cliPriv, v.Privilege(), settingsPriv, nodePriv))
	case *playbook.StepCopy, *playbook.StepTemplate:
		return false
	case *playbook.StepEnsure:
		return actionNeedsInteractivePrivilege(v.Check(), cliPriv, settingsPriv, nodePriv) ||
			actionNeedsInteractivePrivilege(v.Action(), cliPriv, settingsPriv, nodePriv)
	default:
		return false
	}
}

func isInteractiveActivePrivilege(opt algebraic.Option[inventory.PrivilegePolicy]) bool {
	pol, ok := opt.Get()
	return ok && HasActivePrivilege(opt) && !pol.NonInteractive()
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
