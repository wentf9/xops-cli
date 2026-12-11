package credential

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credmigrate"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	VaultDefaultStoreSyncer  = credmigrate.VaultDefaultStoreSyncer
	MigrateSecretsRequest    = credmigrate.MigrateSecretsRequest
	MigratedSecretItem       = credmigrate.MigratedSecretItem
	MigrateSecretsResultSpec = credmigrate.MigrateSecretsResultSpec
	MigrateSecretsResult     = credmigrate.MigrateSecretsResult
)

func NewMigrateSecretsResult(spec MigrateSecretsResultSpec) (MigrateSecretsResult, error) {
	return credmigrate.NewMigrateSecretsResult(spec)
}

func (s *Service) MigrateSecrets(ctx context.Context, req MigrateSecretsRequest) (MigrateSecretsResult, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return algebraic.Zero[MigrateSecretsResult](), err
	}
	return credmigrate.Execute(ctx, credmigrate.MigrateDeps{
		Gate: s.gate, Vault: s.vault, Store: s.store, Clock: s.clock,
		DefaultStoreSyncer:     s.defaultStoreSyncer,
		ErrStoreUnavailable:    ErrStoreUnavailable,
		ErrInvalidSecretBox:    ErrInvalidSecretBox,
		ErrSagaRolledBack:      ErrSagaRolledBack,
		ErrUncertainDurability: ErrUncertainDurability,
		ErrSagaUncertain:       ErrSagaUncertain,
		ErrVaultConfigSyncFail: ErrVaultConfigSyncFailed,
		ClassifyOpErrorCode:    classifyOpErrorCode,
		ResolveKnownStores:     s.resolveAuthoritativeKnownStores,
		EnsureStoreUnlocked:    s.ensureStoreUnlockedIfControlled,
		CollectPendingRefs:     s.collectPendingRefs,
		AllocateRandomRef:      s.allocateRandomRef,
	}, req)
}

func (s *Service) ensureStoreUnlockedIfControlled(ctx context.Context, storeName string, approver ports.ApprovalPort) error {
	if s.vaultControlRouter != nil {
		if slices.Contains(s.ControlledStores(), storeName) {
			return s.EnsureVaultUnlockedInteractiveWithApprover(ctx, storeName, approver)
		}
		return nil
	}
	if s.vaultControl != nil {
		st, err := s.Status(ctx, StatusRequest{Approver: approver})
		if err != nil {
			return err
		}
		known := st.KnownStores()
		if slices.Contains(known, storeName) || (len(known) == 0 && (s.defaultVaultStore == "" || s.defaultVaultStore == storeName)) {
			if st.State() == ports.VaultStateUnlocked {
				return nil
			}
			return s.EnsureVaultUnlockedInteractiveWithApprover(ctx, "", approver)
		}
	}
	return nil
}
