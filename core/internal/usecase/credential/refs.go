package credential

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type FindReferencesRequest struct {
	Ref             secret.Ref
	ExtraPending    []inventory.PendingSecretRef
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type DeleteSecretRequest struct {
	Ref             secret.Ref
	ExtraPending    []inventory.PendingSecretRef
	ScopeSummary    string
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type GCUnreferencedRequest struct {
	Candidates      []secret.Ref
	ExtraPending    []inventory.PendingSecretRef
	ScopeSummary    string
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type GCUnreferencedResult = credutil.GCUnreferencedResult

type RetainedSecret = credutil.RetainedSecret

func (s *Service) FindReferences(ctx context.Context, req FindReferencesRequest) ([]inventory.SecretReference, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return nil, err
	}
	if s.store == nil {
		return nil, ErrStoreUnavailable
	}
	if !req.Ref.IsValid() {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Ref"))
	}
	gateReq, err := buildInspectGateRequest(
		"find_secret_references", "", map[string]string{"secret_ref": req.Ref.String()},
		req.Risk.OrElse(security.RiskSafe), "find secret references "+req.Ref.String(), req.Approver, req.OperationStream,
	)
	if err != nil {
		return nil, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var refs []inventory.SecretReference
	err = gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		snap, lErr := s.store.Load(authCtx)
		if lErr != nil {
			return lErr
		}
		pending, pErr := s.collectPendingRefs(req.ExtraPending)
		if pErr != nil {
			return pErr
		}
		refs = snap.Graph().FindSecretReferences(req.Ref, pending...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return refs, nil
}

func (s *Service) DeleteSecret(ctx context.Context, req DeleteSecretRequest) error {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return err
	}
	if s.store == nil {
		return ErrStoreUnavailable
	}
	if !req.Ref.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Ref"))
	}
	summary := req.ScopeSummary
	if summary == "" {
		summary = "delete secret " + req.Ref.String()
	}
	effRisk := credutil.EnforceMinRisk(security.RiskDangerous, req.Risk)
	gateReq, err := buildMutateGateRequest(
		"vault_delete_secret", "", map[string]string{"secret_ref": req.Ref.String()},
		effRisk, summary, req.Approver, req.OperationStream,
	)
	if err != nil {
		return domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return gate.WithAuthorized[security.CapMutate](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) error {
		return s.deleteSecretAuthorized(authCtx, auth, req)
	})
}

func (s *Service) deleteSecretAuthorized(authCtx context.Context, auth gate.Authorized[security.CapMutate], req DeleteSecretRequest) error {
	snap, lErr := s.store.Load(authCtx)
	if lErr != nil {
		return lErr
	}
	pending, pErr := s.collectPendingRefs(req.ExtraPending)
	if pErr != nil {
		return pErr
	}
	canGC, refs := snap.Graph().CanGCSecret(req.Ref, pending...)
	if !canGC {
		return newSecretReferencedError(req.Ref, refs)
	}
	if uErr := s.EnsureStoreUnlockedIfInteractiveControlled(authCtx, req.Ref.Store(), req.Approver); uErr != nil {
		return uErr
	}
	delErr := s.vault.Delete(authCtx, req.Ref)
	if delErr != nil && !errors.Is(delErr, ports.ErrSecretNotFound) && credutil.ClassifyVaultDeleteError(delErr) == fsm.SideEffectOutcomeUnknown {
		reportUnknownAuditOutcome(auth, "vault_delete_outcome_unknown", delErr.Error())
	}
	return delErr
}

func (s *Service) GCUnreferencedSecrets(ctx context.Context, req GCUnreferencedRequest) (GCUnreferencedResult, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return GCUnreferencedResult{}, err
	}
	if s.store == nil {
		return GCUnreferencedResult{}, ErrStoreUnavailable
	}
	candidates, err := credutil.CanonicalizeSecretRefs(req.Candidates, ErrInvalidRequest)
	if err != nil {
		return GCUnreferencedResult{}, err
	}
	summary := req.ScopeSummary
	if summary == "" {
		summary = fmt.Sprintf("gc %d candidate secrets", len(candidates))
	}
	effRisk := credutil.EnforceMinRisk(security.RiskModerate, req.Risk)
	gateReq, err := buildMutateGateRequest("vault_gc_secrets", "", nil, effRisk, summary, req.Approver, req.OperationStream)
	if err != nil {
		return GCUnreferencedResult{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var out GCUnreferencedResult
	err = gate.WithAuthorized[security.CapMutate](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) error {
		if len(candidates) == 0 {
			return nil
		}
		var deleteAttempted bool
		var runErr error
		out, deleteAttempted, runErr = s.gcCandidatesAuthorized(authCtx, candidates, req.ExtraPending, true, req.Approver)
		if runErr != nil && deleteAttempted && (len(out.Deleted) > 0 || credutil.ClassifyVaultDeleteError(runErr) == fsm.SideEffectOutcomeUnknown) {
			reportUnknownAuditOutcome(auth, "vault_gc_partial_or_unknown", runErr.Error())
		}
		return runErr
	})
	return out, err
}

func (s *Service) gcCandidatesAuthorized(
	ctx context.Context,
	candidates []secret.Ref,
	extraPending []inventory.PendingSecretRef,
	allowInteractiveUnlock bool,
	approver ports.ApprovalPort,
) (GCUnreferencedResult, bool, error) {
	snap, err := s.store.Load(ctx)
	if err != nil {
		return GCUnreferencedResult{}, false, err
	}
	pending, err := s.collectPendingRefs(extraPending)
	if err != nil {
		return GCUnreferencedResult{}, false, err
	}
	if allowInteractiveUnlock {
		if uErr := s.ensureUnreferencedCandidateStoresUnlocked(ctx, snap.Graph(), candidates, pending, approver); uErr != nil {
			return GCUnreferencedResult{}, false, uErr
		}
	}
	res, gcErr := GCUnreferencedOnGraph(ctx, s.vault, snap.Graph(), candidates, pending)
	return res, true, gcErr
}

func (s *Service) ensureUnreferencedCandidateStoresUnlocked(
	ctx context.Context,
	g inventory.Graph,
	candidates []secret.Ref,
	pending []inventory.PendingSecretRef,
	approver ports.ApprovalPort,
) error {
	if s.interaction == nil || !s.interaction.CanInteract() {
		return nil
	}
	seen := make(map[string]struct{})
	var stores []string
	for _, ref := range candidates {
		if canGC, _ := g.CanGCSecret(ref, pending...); !canGC {
			continue
		}
		store := ref.Store()
		if _, dup := seen[store]; dup {
			continue
		}
		seen[store] = struct{}{}
		stores = append(stores, store)
	}
	slices.Sort(stores)
	for _, store := range stores {
		if err := s.EnsureStoreUnlockedIfInteractiveControlled(ctx, store, approver); err != nil {
			return err
		}
	}
	return nil
}

func GCUnreferencedOnGraph(
	ctx context.Context,
	vault ports.SecretVault,
	g inventory.Graph,
	candidates []secret.Ref,
	pending []inventory.PendingSecretRef,
) (GCUnreferencedResult, error) {
	return credutil.GCUnreferencedOnGraph(ctx, vault, g, candidates, pending)
}

func reportUnknownAuditOutcome(auth gate.Authorized[security.CapMutate], code, detail string) {
	if code == "" || !auth.IsValid() {
		return
	}
	if unk, err := execution.NewOutcomeUnknown(execution.ExecPhaseRunning, code, detail); err == nil {
		_ = auth.ReportOutcome(unk)
	}
}

func ReplaceSecretRefInGraph(g inventory.Graph, oldRef, newRef secret.Ref) (inventory.Graph, int, error) {
	return credutil.ReplaceSecretRefInGraph(g, oldRef, newRef, ErrInvalidRequest)
}
