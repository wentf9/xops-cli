package autoplan

import (
	"crypto/sha256"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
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

// ValidateBatchPrivilegeOptionals 校验批量 exec 的可选提权参数（与 Playbook 对齐，拒绝口令来源互斥组合）。
func ValidateBatchPrivilegeOptionals(
	priv algebraic.Option[inventory.PrivilegePolicy],
	targetUser algebraic.Option[option.Username],
	passRef algebraic.Option[secret.Ref],
	promptPass bool,
) error {
	return validatePlaybookPrivilegeOptionals(PlaybookOptionals{
		Privilege:      priv,
		TargetUser:     targetUser,
		PasswordRef:    passRef,
		PromptPassword: promptPass,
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

// BatchNeedsVault 报告批量提权执行中是否至少有一个目标节点需要从 SecretVault 借用口令引用。
func BatchNeedsVault(
	targets []TargetMeta,
	cliPriv algebraic.Option[inventory.PrivilegePolicy],
	cliPassRef algebraic.Option[secret.Ref],
) bool {
	for _, t := range targets {
		eff := ResolveBatchNodePrivilege(cliPriv, t.Privilege)
		pol, ok := eff.Get()
		if !ok || !HasActivePrivilege(eff) || pol.NonInteractive() {
			continue
		}
		if cliPassRef.IsSome() || t.PrivilegePasswordRef.IsSome() {
			return true
		}
	}
	return false
}

// BatchPrivilegeBindingSpec 封装批量 exec 提权审批绑定所需的全维度只读元数据（0 明文）。
type BatchPrivilegeBindingSpec struct {
	Targets        []TargetMeta
	CLIPrivilege   algebraic.Option[inventory.PrivilegePolicy]
	TargetUser     algebraic.Option[option.Username]
	PasswordRef    algebraic.Option[secret.Ref]
	PromptPassword bool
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
	params["prompt_privilege_password"] = strconv.FormatBool(spec.PromptPassword)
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
