package credential

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credenrollbatch"
)

type (
	EnrollBatchRequest    = credenrollbatch.EnrollBatchRequest
	EnrollBatchResultSpec = credenrollbatch.EnrollBatchResultSpec
	EnrollBatchResult     = credenrollbatch.EnrollBatchResult
	EnrollImportHooks     = credenrollbatch.ImportHooks
)

func NewEnrollBatchResult(spec EnrollBatchResultSpec) (EnrollBatchResult, error) {
	return credenrollbatch.NewEnrollBatchResult(spec)
}

func (s *Service) EnrollImportBatch(ctx context.Context, hooks EnrollImportHooks, req EnrollBatchRequest) (EnrollBatchResult, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return algebraic.Zero[EnrollBatchResult](), err
	}
	return credenrollbatch.Execute(ctx, credenrollbatch.EnrollBatchDeps{
		Gate: s.gate, Vault: s.vault, Store: s.store, Clock: s.clock,
		DefaultVaultStore:      s.defaultVaultStore,
		ErrStoreUnavailable:    ErrStoreUnavailable,
		ErrInvalidSecretBox:    ErrInvalidSecretBox,
		ErrSagaRolledBack:      ErrSagaRolledBack,
		ErrUncertainDurability: ErrUncertainDurability,
		ErrSagaUncertain:       ErrSagaUncertain,
		ClassifyOpErrorCode:    classifyOpErrorCode,
		ResolveKnownStores:     s.resolveAuthoritativeKnownStores,
		EnsureStoreUnlocked:    s.ensureStoreUnlockedIfControlled,
		CollectPendingRefs:     s.collectPendingRefs,
		AllocateRandomRef:      s.allocateRandomRef,
	}, hooks, req)
}
