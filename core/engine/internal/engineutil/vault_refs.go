package engineutil

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func PlanHasBatchMode(p plan.SealedConnectionPlan) bool {
	return p.HasBatchMode()
}

func CollectPlanSecretStores(p plan.SealedConnectionPlan, extraRefs ...algebraic.Option[secret.Ref]) []string {
	seen := make(map[string]struct{})
	for _, s := range p.ReferencedSecretStores() {
		seen[s] = struct{}{}
	}
	addOptionSecretRefStores(seen, extraRefs...)
	return sortedStoreSet(seen)
}

func CollectResolvedTargetSecretStores(resolved ucinv.ResolvedTarget, extraRefs ...algebraic.Option[secret.Ref]) []string {
	if !resolved.IsValid() {
		return nil
	}
	seen := make(map[string]struct{})
	for _, s := range resolved.Plan().ReferencedSecretStores() {
		seen[s] = struct{}{}
	}
	addOptionSecretRefStores(seen, resolved.PrivilegePasswordRef())
	addOptionSecretRefStores(seen, extraRefs...)
	return sortedStoreSet(seen)
}

func ResolvePrivilegeExecUnlockRef(
	resolved ucinv.ResolvedTarget,
	reqPolicy algebraic.Option[inventory.PrivilegePolicy],
	useNodeDefault bool,
	explicitPriv ports.PrivilegeRequest,
	reqPassRef algebraic.Option[secret.Ref],
	promptMode ports.PrivilegePromptMode,
) algebraic.Option[secret.Ref] {
	pol := reqPolicy
	if useNodeDefault {
		pol = inventory.ResolveNodeOrAutoPrivilegePolicy(pol, true, resolved.Privilege())
	} else if !explicitPriv.IsValid() && pol.IsNone() {
		pol = resolved.Privilege()
	}
	if explicitPriv.IsValid() && explicitPriv.NonInteractive() {
		return algebraic.None[secret.Ref]()
	}
	return ResolveActivePrivilegeUnlockRef(resolved, pol, explicitPriv.Method(), reqPassRef, promptMode)
}

func ResolveSessionPrivilegeUnlockRef(
	resolved ucinv.ResolvedTarget,
	reqPolicy algebraic.Option[inventory.PrivilegePolicy],
	useNodeDefault bool,
	reqPassRef algebraic.Option[secret.Ref],
	promptMode ports.PrivilegePromptMode,
) algebraic.Option[secret.Ref] {
	effPol := inventory.ResolveNodeOrAutoPrivilegePolicy(reqPolicy, useNodeDefault, resolved.Privilege())
	if pol, ok := effPol.Get(); !ok || !pol.IsValid() || pol.Method() == inventory.PrivilegePolicyNone {
		return reqPassRef
	}
	return ResolveActivePrivilegeUnlockRef(resolved, effPol, ports.PrivilegeMethodInvalid, reqPassRef, promptMode)
}

func ResolveTransferPrivilegeUnlockRef(resolved ucinv.ResolvedTarget, effPriv uctrans.PrivilegeOptions) algebraic.Option[secret.Ref] {
	if !effPriv.IsActive() {
		return effPriv.PasswordRef
	}
	return ResolveActivePrivilegeUnlockRef(resolved, effPriv.Policy, ports.PrivilegeMethodInvalid, effPriv.PasswordRef, effPriv.PromptMode)
}

func ResolveActivePrivilegeUnlockRef(
	resolved ucinv.ResolvedTarget,
	polOpt algebraic.Option[inventory.PrivilegePolicy],
	explicitMethod ports.PrivilegeMethod,
	reqPassRef algebraic.Option[secret.Ref],
	promptMode ports.PrivilegePromptMode,
) algebraic.Option[secret.Ref] {
	pol, hasPol := polOpt.Get()
	if hasPol && pol.IsValid() && pol.NonInteractive() {
		return algebraic.None[secret.Ref]()
	}
	if effRef := ports.ResolveEffectivePrivilegePasswordRef(reqPassRef, promptMode, resolved.PrivilegePasswordRef()); effRef.IsSome() {
		return effRef
	}
	if promptMode.Effective() == ports.PrivilegePromptForce {
		return algebraic.None[secret.Ref]()
	}
	allowFallback := false
	if hasPol && pol.IsValid() && pol.Method() != inventory.PrivilegePolicyNone {
		allowFallback = pol.Method().AllowsLoginPasswordFallback() || pol.Method() == inventory.PrivilegePolicyAuto
	} else if explicitMethod.IsValid() {
		allowFallback = explicitMethod == ports.PrivilegeMethodSudo || explicitMethod == ports.PrivilegeMethodDoas
	}
	if !allowFallback {
		return algebraic.None[secret.Ref]()
	}
	if targetHop, ok := resolved.Plan().Target(); ok && targetHop.IsValid() {
		return inventory.ExtractLoginPasswordRef(targetHop.Auth())
	}
	return algebraic.None[secret.Ref]()
}

func CollectOptionSecretStores(refs ...algebraic.Option[secret.Ref]) []string {
	seen := make(map[string]struct{})
	addOptionSecretRefStores(seen, refs...)
	return sortedStoreSet(seen)
}

func MergeSecretStores(groups ...[]string) []string {
	seen := make(map[string]struct{})
	for _, group := range groups {
		for _, raw := range group {
			if s := strings.TrimSpace(raw); s != "" {
				seen[s] = struct{}{}
			}
		}
	}
	return sortedStoreSet(seen)
}

func addOptionSecretRefStores(seen map[string]struct{}, refs ...algebraic.Option[secret.Ref]) {
	for _, opt := range refs {
		if ref, ok := opt.Get(); ok && ref.IsValid() {
			if s := strings.TrimSpace(ref.Store()); s != "" {
				seen[s] = struct{}{}
			}
		}
	}
}

func sortedStoreSet(seen map[string]struct{}) []string {
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}
