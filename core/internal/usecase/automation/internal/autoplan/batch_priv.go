package autoplan

import (
	"crypto/sha256"
	"errors"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

const batchPrivilegeDigestDomainTag = "xops.automation.batch_privilege.v1"

// ValidateBatchCommandPlan 对批量执行 CommandPlan 执行穷尽 Kind 校验（含 PlanKindScript 禁止 PTY）。
func ValidateBatchCommandPlan(cmd execution.CommandPlan) error {
	if !cmd.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CommandPlan"))
	}
	switch cmd.Kind() {
	case execution.PlanKindCommand:
		return nil
	case execution.PlanKindScript:
		if cmd.PTY() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "PlanKindScript"), domi18n.Str("second", "PTY"))
		}
		return nil
	default:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CommandPlan.Kind"))
	}
}

// ValidateBatchPrivilegeOptionals 校验批量 exec 的可选提权参数（与 Playbook 对齐，拒绝越界 PromptMode 与口令来源互斥组合）。
func ValidateBatchPrivilegeOptionals(
	priv algebraic.Option[inventory.PrivilegePolicy],
	targetUser algebraic.Option[option.Username],
	passRef algebraic.Option[secret.Ref],
	promptMode ports.PrivilegePromptMode,
) error {
	return validatePlaybookPrivilegeOptionals(PlaybookOptionals{
		Privilege:   priv,
		TargetUser:  targetUser,
		PasswordRef: passRef,
		PromptMode:  promptMode,
	})
}

// ResolveBatchNodePrivilege 按 CLI > Node > None 优先序求解单个批量目标节点的生效提权策略。
func ResolveBatchNodePrivilege(
	cliPriv, nodePriv algebraic.Option[inventory.PrivilegePolicy],
) algebraic.Option[inventory.PrivilegePolicy] {
	none := algebraic.None[inventory.PrivilegePolicy]()
	return ResolveEffectivePrivilege(cliPriv, none, none, nodePriv)
}

// BatchUsesPrivilege 报告批量目标集合中是否存在至少一个需要提权执行的节点。
func BatchUsesPrivilege(targets []TargetMeta, cliPriv algebraic.Option[inventory.PrivilegePolicy]) bool {
	for _, t := range targets {
		if HasActivePrivilege(ResolveBatchNodePrivilege(cliPriv, t.Privilege)) {
			return true
		}
	}
	return false
}

// BatchNeedsVault 报告批量提权执行中是否至少有一个目标节点按全仓唯一优先序需要从 SecretVault 借用显式口令引用。
func BatchNeedsVault(
	targets []TargetMeta,
	cliPriv algebraic.Option[inventory.PrivilegePolicy],
	cliPassRef algebraic.Option[secret.Ref],
	promptMode ports.PrivilegePromptMode,
) bool {
	for _, t := range targets {
		eff := ResolveBatchNodePrivilege(cliPriv, t.Privilege)
		pol, ok := eff.Get()
		if !ok || !HasActivePrivilege(eff) || pol.NonInteractive() {
			continue
		}
		if ports.ResolveEffectivePrivilegePasswordRef(cliPassRef, promptMode, t.PrivilegePasswordRef).IsSome() {
			return true
		}
	}
	return false
}

// ForcedBatchTargetKind 描述单个批量目标在 PrivilegePromptForce 下的分流类别。
type ForcedBatchTargetKind uint8

const (
	// ForcedBatchTargetNone 表示非提权或 NonInteractive 目标，无需强制交互提示，必须在 PromptSecret 闭包外执行。
	ForcedBatchTargetNone ForcedBatchTargetKind = iota
	// ForcedBatchTargetConcrete 表示具体三态（sudo/doas/su）交互提权目标，可直接按 PromptGroup 分组提示。
	ForcedBatchTargetConcrete
	// ForcedBatchTargetAuto 表示 auto 交互提权目标，需在提示前并发只读探测具体提权工具后再归入对应 PromptGroup。
	ForcedBatchTargetAuto
)

// ForcedBatchTargetPlan 承载单个批量目标在 PrivilegePromptForce 下的分流结论与静态认证域元数据。
type ForcedBatchTargetPlan struct {
	Kind        ForcedBatchTargetKind
	Group       privpass.PromptGroup
	MethodLabel string
	Method      ports.PrivilegeMethod
}

// ClassifyBatchForcedTarget 按 CLI > Node 优先序判定单个批量目标在 PrivilegePromptForce 下是否需要强制交互提示及归属分组；
// 仅当 PromptMode==Force、请求级 PasswordRef 为空且生效提权启用且非 NonInteractive 时返回 Concrete 或 Auto，其余一律返回 None。
func ClassifyBatchForcedTarget(
	cliPriv, nodePriv algebraic.Option[inventory.PrivilegePolicy],
	cliPassRef algebraic.Option[secret.Ref],
	promptMode ports.PrivilegePromptMode,
) ForcedBatchTargetPlan {
	if promptMode != ports.PrivilegePromptForce || cliPassRef.IsSome() {
		return ForcedBatchTargetPlan{Kind: ForcedBatchTargetNone}
	}
	eff := ResolveBatchNodePrivilege(cliPriv, nodePriv)
	if !isInteractiveActivePrivilege(eff) {
		return ForcedBatchTargetPlan{Kind: ForcedBatchTargetNone}
	}
	pol, _ := eff.Get()
	if m, ok := MapConcretePrivilegeMethod(pol.Method()); ok {
		return ForcedBatchTargetPlan{
			Kind:        ForcedBatchTargetConcrete,
			Group:       privpass.PromptGroupForMethod(m),
			MethodLabel: m.String(),
			Method:      m,
		}
	}
	if pol.Method() == inventory.PrivilegePolicyAuto {
		return ForcedBatchTargetPlan{
			Kind:        ForcedBatchTargetAuto,
			MethodLabel: pol.Method().String(),
		}
	}
	return ForcedBatchTargetPlan{Kind: ForcedBatchTargetNone}
}

// BatchNeedsForcedPrompt 报告批量执行目标集合中是否至少有一个节点在 PrivilegePromptForce 下实际需要强制交互提权提示。
func BatchNeedsForcedPrompt(
	targets []TargetMeta,
	cliPriv algebraic.Option[inventory.PrivilegePolicy],
	cliPassRef algebraic.Option[secret.Ref],
	promptMode ports.PrivilegePromptMode,
) bool {
	if promptMode != ports.PrivilegePromptForce || cliPassRef.IsSome() {
		return false
	}
	for _, t := range targets {
		if isInteractiveActivePrivilege(ResolveBatchNodePrivilege(cliPriv, t.Privilege)) {
			return true
		}
	}
	return false
}

// PartitionByPromptGroup 将已排序的待提示任务切片按口令认证域分为两组：
// 索引 0 为当前用户口令域（PromptGroupUser: sudo/doas），索引 1 为目标用户口令域（PromptGroupTarget: su），组内严格保序。
func PartitionByPromptGroup[T any](items []T, groupOf func(T) privpass.PromptGroup) [2][]T {
	var groups [2][]T
	for _, item := range items {
		if groupOf(item) == privpass.PromptGroupTarget {
			groups[1] = append(groups[1], item)
			continue
		}
		groups[0] = append(groups[0], item)
	}
	return groups
}

// ShouldCancelAfterPromptErr 报告某认证域提示失败后是否应取消后续批次：
// 开启 FailFast 或用户主动取消/交互不可用时一律中止后续分组，避免二次弹窗。
func ShouldCancelAfterPromptErr(failFast bool, err error) bool {
	return failFast || errors.Is(err, ports.ErrInteractionCanceled) || errors.Is(err, ports.ErrInteractionUnavailable)
}

// BatchPrivilegeBindingSpec 封装批量 exec 提权审批绑定所需的全维度只读元数据（0 明文）。
type BatchPrivilegeBindingSpec struct {
	Targets      []TargetMeta
	CLIPrivilege algebraic.Option[inventory.PrivilegePolicy]
	TargetUser   algebraic.Option[option.Username]
	PasswordRef  algebraic.Option[secret.Ref]
	PromptMode   ports.PrivilegePromptMode
}

// AppendBatchPrivilegeBindingParams 将批量 exec 提权参数与按 NodeID 排序的节点提权摘要写入 OperationBinding.Parameters。
func AppendBatchPrivilegeBindingParams(params map[string]string, spec BatchPrivilegeBindingSpec) {
	if params == nil {
		return
	}
	hasPriv := BatchUsesPrivilege(spec.Targets, spec.CLIPrivilege)
	params["has_privilege"] = strconv.FormatBool(hasPriv)
	if !hasPriv {
		return
	}
	if cp, ok := spec.CLIPrivilege.Get(); ok && cp.IsValid() {
		params["cli_privilege"] = FormatPrivilegePolicy(cp)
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
	params["node_privilege_digest"] = digestBatchNodePrivileges(spec.Targets, spec.CLIPrivilege).String()
}

func digestBatchNodePrivileges(targets []TargetMeta, cliPriv algebraic.Option[inventory.PrivilegePolicy]) security.Digest {
	h := sha256.New()
	writeLenPrefixed(h, batchPrivilegeDigestDomainTag)
	writeUint64BE(h, uint64(len(targets)))
	for _, t := range targets {
		writeLenPrefixed(h, t.NodeID.String())
		writeEffectivePrivilegeTag(h, ResolveBatchNodePrivilege(cliPriv, t.Privilege))
		if ref, ok := t.PrivilegePasswordRef.Get(); ok && ref.IsValid() {
			writeLenPrefixed(h, "ref:"+ref.String())
		} else {
			writeLenPrefixed(h, "none")
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum)
}
