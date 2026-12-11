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
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

const batchPrivilegeDigestDomainTag = "xops.automation.batch_privilege.v1"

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

func ResolveBatchNodePrivilege(
	cliPriv, nodePriv algebraic.Option[inventory.PrivilegePolicy],
) algebraic.Option[inventory.PrivilegePolicy] {
	none := algebraic.None[inventory.PrivilegePolicy]()
	return ResolveEffectivePrivilege(cliPriv, none, none, nodePriv)
}

func BatchUsesPrivilege(targets []TargetMeta, cliPriv algebraic.Option[inventory.PrivilegePolicy]) bool {
	for _, t := range targets {
		if HasActivePrivilege(ResolveBatchNodePrivilege(cliPriv, t.Privilege)) {
			return true
		}
	}
	return false
}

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

type ForcedBatchTargetKind uint8

const (
	ForcedBatchTargetNone ForcedBatchTargetKind = iota
	ForcedBatchTargetConcrete
	ForcedBatchTargetAuto
)

type ForcedBatchTargetPlan struct {
	Kind        ForcedBatchTargetKind
	Group       privpass.PromptGroup
	MethodLabel string
	Method      ports.PrivilegeMethod
}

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

func PartitionByPromptGroup[T any](items []T, groupOf func(T) privpass.PromptGroup) [3][]T {
	return privpass.PartitionByPromptGroup(items, groupOf)
}

func ShouldCancelAfterPromptErr(failFast bool, err error) bool {
	return privpass.ShouldCancelAfterPromptErr(failFast, err)
}

type BatchPrivilegeBindingSpec struct {
	Targets      []TargetMeta
	CLIPrivilege algebraic.Option[inventory.PrivilegePolicy]
	TargetUser   algebraic.Option[option.Username]
	PasswordRef  algebraic.Option[secret.Ref]
	PromptMode   ports.PrivilegePromptMode
}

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
