package engine

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/internal/gate"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func CollectReferencedVaultStores(resolved ResolvedTarget) []string {
	return engineutil.CollectResolvedTargetSecretStores(resolved)
}

func (f *VaultFacade) EnsureVaultStoreUnlockedInteractive(ctx context.Context, store string) error {
	e := f.engine()
	return runOpErr(e, ctx, func(c context.Context) error {
		target := strings.TrimSpace(store)
		if target == "" {
			return e.ensureDefaultStoreUnlockedInteractive(c, nil)
		}
		return e.ensureStoresUnlockedInteractive(c, []string{target}, nil)
	})
}

func (e *Engine) canPreUnlockInteractive() bool {
	return e != nil && e.initialized && !e.isMCPSandboxRestricted() &&
		e.profile != gate.PolicyProfileStrictAgent && e.credential != nil &&
		e.interaction != nil && e.interaction.CanInteract()
}

func (e *Engine) ensureDefaultStoreUnlockedInteractive(ctx context.Context, approver ports.ApprovalPort) error {
	if !e.canPreUnlockInteractive() {
		return nil
	}
	return e.unlockMu.WithLock(ctx, func() error {
		if !e.canPreUnlockInteractive() {
			return nil
		}
		return e.credential.EnsureStoreUnlockedIfInteractiveControlled(ctx, "", approver)
	})
}

func (e *Engine) ensureStoresUnlockedInteractive(ctx context.Context, stores []string, approver ports.ApprovalPort) error {
	cleaned := engineutil.MergeSecretStores(stores)
	if !e.canPreUnlockInteractive() || len(cleaned) == 0 {
		return nil
	}
	return e.unlockMu.WithLock(ctx, func() error {
		if !e.canPreUnlockInteractive() {
			return nil
		}
		for _, store := range cleaned {
			if err := e.credential.EnsureStoreUnlockedIfInteractiveControlled(ctx, store, approver); err != nil {
				return err
			}
		}
		return nil
	})
}

func (e *Engine) collectTargetUnlockStores(ctx context.Context, resolved ResolvedTarget, leafMuxBypassesChain bool, extraRefs ...algebraic.Option[secret.Ref]) ([]string, error) {
	if !resolved.IsValid() || resolved.Policy().BatchMode() || engineutil.PlanHasBatchMode(resolved.Plan()) {
		return nil, nil
	}
	hopStores := resolved.Plan().ReferencedSecretStores()
	if e.session != nil {
		var err error
		if hopStores, err = e.session.HopStoresNeedingVaultUnlock(ctx, resolved.Plan(), leafMuxBypassesChain); err != nil {
			return nil, err
		}
	}
	return engineutil.MergeSecretStores(hopStores, engineutil.CollectOptionSecretStores(extraRefs...)), nil
}

func (e *Engine) ensureTargetVaultsUnlockedInteractive(
	ctx context.Context,
	resolved ResolvedTarget,
	leafMuxBypassesChain bool,
	approver ports.ApprovalPort,
	extraRefs ...algebraic.Option[secret.Ref],
) error {
	if !e.canPreUnlockInteractive() {
		return nil
	}
	stores, err := e.collectTargetUnlockStores(ctx, resolved, leafMuxBypassesChain, extraRefs...)
	if err != nil {
		return err
	}
	return e.ensureStoresUnlockedInteractive(ctx, stores, approver)
}

func (e *Engine) ensureBatchSCPVaultsUnlockedInteractive(
	ctx context.Context,
	reqTargets []BatchSCPTarget,
	resolvedTargets []uctrans.BatchSCPTarget,
	defaultPriv uctrans.PrivilegeOptions,
	approver ports.ApprovalPort,
) error {
	if !e.canPreUnlockInteractive() || len(reqTargets) == 0 {
		return nil
	}
	var all []string
	for i, item := range reqTargets {
		var itemPriv uctrans.PrivilegeOptions
		if i < len(resolvedTargets) {
			itemPriv = resolvedTargets[i].Privilege
		}
		stores, err := e.collectTargetUnlockStores(ctx, item.Target, false, engineutil.ResolveTransferPrivilegeUnlockRef(item.Target, itemPriv), defaultPriv.PasswordRef)
		if err != nil {
			return err
		}
		all = append(all, stores...)
	}
	return e.ensureStoresUnlockedInteractive(ctx, all, approver)
}
