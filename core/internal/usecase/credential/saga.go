package credential

import (
	"context"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

const maxVaultSagaSteps = 16

type GraphMutator func(ctx context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error)

type NewSecretVerifier func(ctx context.Context, newRef secret.Ref) error

type OldSecretRefsResolver func(ctx context.Context, snap ports.InventorySnapshot) (primary algebraic.Option[secret.Ref], extra []secret.Ref, err error)

type VaultSagaRequest struct {
	NewRef             secret.Ref
	TargetStore        string
	OldRef             algebraic.Option[secret.Ref]
	ResolveOldRefs     OldSecretRefsResolver
	ExpectedRevision   algebraic.Option[ports.Revision]
	ExpectedCASVersion uint64
	VerifyNewRef       NewSecretVerifier
	MutateGraph        GraphMutator
	ExtraPending       []inventory.PendingSecretRef
	Action             string
	NodeID             string
	ScopeSummary       string
	Risk               algebraic.Option[security.RiskLevel]
	Approver           ports.ApprovalPort
	OperationStream    *events.OperationStream
}

type InteractiveVaultSagaRequest struct {
	Prompt ports.SecretPromptRequest
	Saga   VaultSagaRequest
}

type RotateSecretRequest struct {
	OldRef             secret.Ref
	NewRef             secret.Ref
	TargetStore        string
	ExpectedRevision   algebraic.Option[ports.Revision]
	ExpectedCASVersion uint64
	VerifyNewRef       NewSecretVerifier
	ExtraPending       []inventory.PendingSecretRef
	ScopeSummary       string
	Risk               algebraic.Option[security.RiskLevel]
	Approver           ports.ApprovalPort
	OperationStream    *events.OperationStream
}

type InteractiveRotateSecretRequest struct {
	Prompt ports.SecretPromptRequest
	Rotate RotateSecretRequest
}

//xops:opaque
//xops:failclosed
type SagaResult struct {
	state      fsm.VaultSagaState
	newRef     secret.Ref
	oldRef     algebraic.Option[secret.Ref]
	revision   algebraic.Option[ports.Revision]
	durability algebraic.Option[ports.DurabilityOutcome]
	events     []fsm.VaultSagaEvent
	valid      bool
}

func (r SagaResult) IsValid() bool {
	return r.valid && r.state != nil && r.state.IsValid() && r.state.IsTerminal() && r.newRef.IsValid()
}

func (r SagaResult) IsZero() bool { return !r.IsValid() }

func (r SagaResult) State() fsm.VaultSagaState {
	if !r.IsValid() {
		return nil
	}
	return r.state
}

func (r SagaResult) StateKind() fsm.VaultSagaStateKind {
	if !r.IsValid() {
		return fsm.VaultSagaKindInvalid
	}
	return r.state.Kind()
}

func (r SagaResult) NewRef() secret.Ref { return r.newRef }

func (r SagaResult) OldRef() algebraic.Option[secret.Ref] { return r.oldRef }

func (r SagaResult) Revision() algebraic.Option[ports.Revision] { return r.revision }

func (r SagaResult) Durability() algebraic.Option[ports.DurabilityOutcome] { return r.durability }

func (r SagaResult) Events() []fsm.VaultSagaEvent { return slices.Clone(r.events) }

func (r SagaResult) OldDeleted() bool {
	if done, ok := r.State().(*fsm.VaultSagaCompleted); ok && done.IsValid() {
		return done.OldDeleted()
	}
	return false
}

func (r SagaResult) Compensated() bool {
	if rb, ok := r.State().(*fsm.VaultSagaRolledBack); ok && rb.IsValid() {
		return rb.Compensated()
	}
	return false
}

func (r SagaResult) IsUncertainDurability() bool {
	return r.StateKind() == fsm.VaultSagaKindUncertainDurability
}

func (r SagaResult) IsFailedUncertain() bool {
	return r.StateKind() == fsm.VaultSagaKindFailedUncertain
}

func (s *Service) ExecuteVaultSaga(
	ctx context.Context,
	req VaultSagaRequest,
	//xops:borrowed
	newSecret *secret.SecretBox,
) (SagaResult, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateSagaRequest(ctx, req); err != nil {
		return SagaResult{}, err
	}
	if !newSecret.IsValid() {
		return SagaResult{}, ErrInvalidSecretBox
	}
	return s.executeSagaAuthorized(ctx, req, algebraic.None[ports.SecretPromptRequest](), newSecret)
}

func (s *Service) ExecuteVaultSagaFromBytes(ctx context.Context, req VaultSagaRequest, raw []byte) (SagaResult, error) {
	var res SagaResult
	err := secret.WithBytes(raw, func(box *secret.SecretBox) error {
		var runErr error
		res, runErr = s.ExecuteVaultSaga(ctx, req, box)
		return runErr
	})
	return res, err
}

func (s *Service) ExecuteVaultSagaInteractive(ctx context.Context, req InteractiveVaultSagaRequest) (SagaResult, error) {
	if req.Saga.OperationStream != nil {
		defer req.Saga.OperationStream.Close()
	}
	if err := s.validateInteractionCall(ctx, req.Prompt); err != nil {
		return SagaResult{}, err
	}
	if err := s.validateSagaRequest(ctx, req.Saga); err != nil {
		return SagaResult{}, err
	}
	return s.executeSagaAuthorized(ctx, req.Saga, algebraic.Some(req.Prompt), nil)
}

func (s *Service) RotateSecret(
	ctx context.Context,
	req RotateSecretRequest,
	//xops:borrowed
	newSecret *secret.SecretBox,
) (SagaResult, error) {
	sagaReq, err := s.buildRotateSagaRequest(req)
	if err != nil {
		if req.OperationStream != nil {
			req.OperationStream.Close()
		}
		return SagaResult{}, err
	}
	return s.ExecuteVaultSaga(ctx, sagaReq, newSecret)
}

func (s *Service) RotateSecretInteractive(ctx context.Context, req InteractiveRotateSecretRequest) (SagaResult, error) {
	sagaReq, err := s.buildRotateSagaRequest(req.Rotate)
	if err != nil {
		if req.Rotate.OperationStream != nil {
			req.Rotate.OperationStream.Close()
		}
		return SagaResult{}, err
	}
	return s.ExecuteVaultSagaInteractive(ctx, InteractiveVaultSagaRequest{
		Prompt: req.Prompt,
		Saga:   sagaReq,
	})
}

func (s *Service) buildRotateSagaRequest(req RotateSecretRequest) (VaultSagaRequest, error) {
	if !req.OldRef.IsValid() {
		return VaultSagaRequest{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "OldRef"))
	}
	targetStore := req.TargetStore
	if !req.NewRef.IsValid() && targetStore == "" {
		targetStore = req.OldRef.Store()
	}
	summary := req.ScopeSummary
	if summary == "" {
		summary = "rotate secret " + req.OldRef.String()
	}
	return VaultSagaRequest{
		NewRef:             req.NewRef,
		TargetStore:        targetStore,
		OldRef:             algebraic.Some(req.OldRef),
		ExpectedRevision:   req.ExpectedRevision,
		ExpectedCASVersion: req.ExpectedCASVersion,
		VerifyNewRef:       req.VerifyNewRef,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			nextGraph, replaced, err := ReplaceSecretRefInGraph(snap.Graph(), req.OldRef, newRef)
			if err != nil {
				return algebraic.Zero[inventory.Graph](), err
			}
			if replaced == 0 {
				return algebraic.Zero[inventory.Graph](), domi18n.EF(ports.ErrNotFound, domi18n.KeyUCCredRefNotInGraph, domi18n.BoundStr("ref", req.OldRef.String()))
			}
			return nextGraph, nil
		},
		ExtraPending:    req.ExtraPending,
		Action:          "vault_rotate",
		ScopeSummary:    summary,
		Risk:            req.Risk,
		Approver:        req.Approver,
		OperationStream: req.OperationStream,
	}, nil
}

func (s *Service) validateSagaRequest(ctx context.Context, req VaultSagaRequest) error {
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return err
	}
	if s.store == nil {
		return ErrStoreUnavailable
	}
	if req.MutateGraph == nil {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldNil, domi18n.Str("field", "MutateGraph"))
	}
	if !req.NewRef.IsValid() && s.resolveSagaTargetStore(req.TargetStore) == "" {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "NewRef, TargetStore"))
	}
	if req.ResolveOldRefs != nil && req.OldRef.IsSome() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "OldRef"), domi18n.Str("second", "ResolveOldRefs"))
	}
	if old, ok := req.OldRef.Get(); ok && !old.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "OldRef"))
	}
	if rev, ok := req.ExpectedRevision.Get(); ok && !rev.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedRevision"))
	}
	for i, p := range req.ExtraPending {
		if !p.Ref.IsValid() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "ExtraPending"), domi18n.Int("index", i))
		}
	}
	return nil
}

func (s *Service) resolveSagaTargetStore(raw string) string {
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		return trimmed
	}
	return s.defaultVaultStore
}

func (s *Service) resolveSagaNewRef(req VaultSagaRequest) (secret.Ref, error) {
	if req.NewRef.IsValid() {
		return req.NewRef, nil
	}
	ref, err := s.allocateRandomRef(s.resolveSagaTargetStore(req.TargetStore))
	if err != nil {
		return algebraic.Zero[secret.Ref](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return ref, nil
}
