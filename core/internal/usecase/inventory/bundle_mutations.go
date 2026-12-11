package inventory

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	SharedRefPolicy                = invresolve.SharedRefPolicy
	UpsertManagedNodeBundleRequest = invresolve.UpsertManagedNodeBundleRequest
	RememberTargetRequest          = invresolve.RememberTargetRequest
	RememberBuiltEntities          = invresolve.RememberBuiltEntities
	EnrollTOTPRequest              = invresolve.EnrollTOTPRequest
	EnrollChallengeRequest         = invresolve.EnrollChallengeRequest
)

const (
	SharedRefPolicyReject        = invresolve.SharedRefPolicyReject
	SharedRefPolicyForkDedicated = invresolve.SharedRefPolicyForkDedicated
)

type (
	//xops:opaque
	//xops:failclosed
	RememberTargetResult struct {
		host     inventory.Host
		identity inventory.Identity
		node     inventory.Node
		mutation MutationResult
		valid    bool
	}
	//xops:opaque
	//xops:failclosed
	EnrollTOTPResult struct {
		identity  inventory.Identity
		rule      *inventory.RuleTOTP
		secretRef secret.Ref
		revision  ports.Revision
		saga      credential.SagaResult
		valid     bool
	}
	//xops:opaque
	//xops:failclosed
	EnrollChallengeResult struct {
		identity inventory.Identity
		rule     inventory.ChallengeRule
		mutation MutationResult
		valid    bool
	}
)

func (r RememberTargetResult) IsValid() bool {
	return r.valid && r.host.IsValid() && r.identity.IsValid() && r.node.IsValid() && r.mutation.IsValid()
}
func (r RememberTargetResult) IsZero() bool                 { return !r.IsValid() }
func (r RememberTargetResult) Host() inventory.Host         { return r.host }
func (r RememberTargetResult) Identity() inventory.Identity { return r.identity }
func (r RememberTargetResult) Node() inventory.Node         { return r.node }
func (r RememberTargetResult) Mutation() MutationResult     { return r.mutation }

func (r EnrollTOTPResult) IsValid() bool {
	return r.valid && r.identity.IsValid() && r.rule != nil && r.rule.IsValid() && r.secretRef.IsValid() && r.revision.IsValid() && r.saga.IsValid()
}
func (r EnrollTOTPResult) IsZero() bool                      { return !r.IsValid() }
func (r EnrollTOTPResult) Identity() inventory.Identity      { return r.identity }
func (r EnrollTOTPResult) Rule() *inventory.RuleTOTP         { return r.rule }
func (r EnrollTOTPResult) SecretRef() secret.Ref             { return r.secretRef }
func (r EnrollTOTPResult) Revision() ports.Revision          { return r.revision }
func (r EnrollTOTPResult) SagaResult() credential.SagaResult { return r.saga }

func (r EnrollChallengeResult) IsValid() bool {
	return r.valid && r.identity.IsValid() && r.rule != nil && r.rule.IsValid() && r.mutation.IsValid()
}
func (r EnrollChallengeResult) IsZero() bool                  { return !r.IsValid() }
func (r EnrollChallengeResult) Identity() inventory.Identity  { return r.identity }
func (r EnrollChallengeResult) Rule() inventory.ChallengeRule { return r.rule }
func (r EnrollChallengeResult) Mutation() MutationResult      { return r.mutation }

func (s *Service) UpsertManagedNodeBundle(ctx context.Context, req UpsertManagedNodeBundleRequest) (MutationResult, error) {
	if err := invresolve.ValidateManagedNodeBundle(req.Host, req.Identity, req.Node); err != nil {
		closeIfNonNil(req.OperationStream)
		return MutationResult{}, err
	}
	if from, ok := req.RenameFrom.Get(); ok && !from.IsValid() {
		closeIfNonNil(req.OperationStream)
		return MutationResult{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RenameFrom"))
	}
	if req.AllowBindExistingHost && !req.CreateOnly {
		closeIfNonNil(req.OperationStream)
		return MutationResult{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "AllowBindExistingHost"))
	}
	if req.CreateOnly && req.RenameFrom.IsSome() {
		closeIfNonNil(req.OperationStream)
		return MutationResult{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "CreateOnly"), domi18n.Str("second", "RenameFrom"))
	}
	if !req.SharedRefPolicy.IsValid() {
		closeIfNonNil(req.OperationStream)
		return MutationResult{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SharedRefPolicy"))
	}
	if req.CreateOnly && req.SharedRefPolicy == SharedRefPolicyForkDedicated {
		closeIfNonNil(req.OperationStream)
		return MutationResult{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "CreateOnly"), domi18n.Str("second", "SharedRefPolicy"))
	}
	target := credential.SingleNodeGateTarget(req.Node.ID().String())
	if from, ok := req.RenameFrom.Get(); ok && !from.Equal(req.Node.ID()) {
		target = credential.MultiNodeGateTarget(from.String(), req.Node.ID().String())
	}
	return s.runCASMutation(ctx, casMutationSpec{
		valid: true, label: "ManagedNodeBundle", action: "upsert_managed_node_bundle",
		target: target, targetID: req.Node.ID().String(),
		buildParams: func() (map[string]string, error) { return invmutate.BundleGateParams(req) }, sum: req.ScopeSummary,
		expectedRevision: req.ExpectedRevision, gcSecrets: req.GCUnreferencedOldSecrets && !req.CreateOnly,
		risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			hosts, idents, profiles, nodes, refs, renamed, warnings, err := invmutate.ApplyManagedNodeBundleWithRename(g, req, guard)
			return casMutationOutcome{Hosts: hosts, Idents: idents, Profiles: profiles, DefaultIdentity: g.DefaultIdentity(), Nodes: nodes, OldRefs: refs, Renamed: renamed, Warnings: warnings}, err
		},
	})
}

func (s *Service) RememberTarget(ctx context.Context, req RememberTargetRequest) (RememberTargetResult, error) {
	if err := invresolve.ValidateRememberTargetRequest(req); err != nil {
		closeIfNonNil(req.OperationStream)
		return RememberTargetResult{}, err
	}
	var built invresolve.RememberBuiltEntities
	target := credential.GlobalGateTarget()
	targetLabel := req.Endpoint.String()
	if nid, ok := req.NodeID.Get(); ok {
		target = credential.SingleNodeGateTarget(nid.String())
		targetLabel = nid.String()
	}
	mut, err := s.runCASMutation(ctx, casMutationSpec{
		valid: true, label: "RememberTarget", action: "remember_target",
		target: target, targetID: targetLabel,
		buildParams: func() (map[string]string, error) { return invmutate.RememberGateParams(req) }, sum: req.ScopeSummary,
		expectedRevision: req.ExpectedRevision, risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			hosts, idents, nodes, ent, mErr := invresolve.ApplyRememberTarget(g, req)
			if mErr == nil {
				mErr = invmutate.CheckActiveEnrollConflict(guard.ActiveEnrollNodes, ent.Node.ID())
			}
			built = ent
			return casMutationOutcome{Hosts: hosts, Idents: idents, Profiles: g.Profiles(), DefaultIdentity: g.DefaultIdentity(), Nodes: nodes}, mErr
		},
	})
	if err != nil {
		return RememberTargetResult{}, err
	}
	return RememberTargetResult{host: built.Host, identity: built.Identity, node: built.Node, mutation: mut, valid: true}, nil
}

func (s *Service) BuildRememberTargetGraph(
	ctx context.Context,
	base inventory.Graph,
	req RememberTargetRequest,
) (inventory.Graph, RememberBuiltEntities, error) {
	if s == nil || !s.valid {
		return algebraic.Zero[inventory.Graph](), RememberBuiltEntities{}, ErrServiceNotInitialized
	}
	if ctx == nil {
		return algebraic.Zero[inventory.Graph](), RememberBuiltEntities{}, ErrNilContext
	}
	if err := invresolve.ValidateRememberTargetRequest(req); err != nil {
		return algebraic.Zero[inventory.Graph](), RememberBuiltEntities{}, err
	}
	hosts, idents, nodes, built, err := invresolve.ApplyRememberTarget(base, req)
	if err != nil {
		return algebraic.Zero[inventory.Graph](), RememberBuiltEntities{}, err
	}
	if err := invmutate.CheckActiveEnrollConflict(s.snapshotActiveEnrollNodes(), built.Node.ID()); err != nil {
		return algebraic.Zero[inventory.Graph](), RememberBuiltEntities{}, err
	}
	nextGraph, err := s.buildValidatedGraph(ctx, base, hosts, idents, base.Profiles(), base.DefaultIdentity(), nodes)
	if err != nil {
		return algebraic.Zero[inventory.Graph](), RememberBuiltEntities{}, err
	}
	return nextGraph, built, nil
}

func (s *Service) RebuildValidatedGraph(
	ctx context.Context,
	base inventory.Graph,
	hosts []inventory.Host,
	idents []inventory.Identity,
	nodes []inventory.Node,
) (inventory.Graph, error) {
	if s == nil || !s.valid {
		return algebraic.Zero[inventory.Graph](), ErrServiceNotInitialized
	}
	if ctx == nil {
		return algebraic.Zero[inventory.Graph](), ErrNilContext
	}
	return s.buildValidatedGraph(ctx, base, hosts, idents, base.Profiles(), base.DefaultIdentity(), nodes)
}

func (s *Service) EnrollTOTP(
	ctx context.Context,
	req EnrollTOTPRequest,
	//xops:borrowed
	seed *secret.SecretBox,
) (res EnrollTOTPResult, err error) {
	if err = s.requireStoreAndGate(ctx, req.Risk); err != nil {
		closeIfNonNil(req.OperationStream)
		return EnrollTOTPResult{}, err
	}
	if s.credSvc == nil {
		closeIfNonNil(req.OperationStream)
		return EnrollTOTPResult{}, ErrVaultUnavailable
	}
	if !req.NewRef.IsValid() && strings.TrimSpace(req.TargetStore) == "" {
		req.TargetStore = s.credSvc.DefaultVaultStore()
	}
	otpSpec, meta, err := invresolve.ResolveTOTPRequestMeta(req)
	if err != nil {
		closeIfNonNil(req.OperationStream)
		return EnrollTOTPResult{}, err
	}
	var builtIdent inventory.Identity
	var builtRule *inventory.RuleTOTP
	var sagaRes credential.SagaResult
	calledSaga := false
	err = secret.WithCanonicalOTPAuthURI(seed, otpSpec, func(uriBox *secret.SecretBox) error {
		calledSaga = true
		sagaReq := s.buildEnrollTOTPSagaRequest(req, meta, &builtIdent, &builtRule)
		var sErr error
		sagaRes, sErr = s.credSvc.ExecuteVaultSaga(ctx, sagaReq, uriBox)
		return sErr
	})
	if err != nil {
		if !calledSaga {
			closeIfNonNil(req.OperationStream)
		}
		return EnrollTOTPResult{saga: sagaRes}, err
	}
	if rev, ok := sagaRes.Revision().Get(); ok && rev.IsValid() {
		return EnrollTOTPResult{identity: builtIdent, rule: builtRule, secretRef: sagaRes.NewRef(), revision: rev, saga: sagaRes, valid: true}, nil
	}
	return EnrollTOTPResult{saga: sagaRes}, domi18n.WrapSentinel(ErrCommitOutcomeUnknown, domi18n.E(domi18n.KeyCommonFieldRequired, domi18n.Str("field", "saga_revision")))
}

func (s *Service) EnrollTOTPFromBytes(ctx context.Context, req EnrollTOTPRequest, rawSeed []byte) (res EnrollTOTPResult, err error) {
	err = secret.WithBytes(rawSeed, func(seedBox *secret.SecretBox) (rErr error) {
		res, rErr = s.EnrollTOTP(ctx, req, seedBox)
		return rErr
	})
	return res, err
}

func (s *Service) buildEnrollTOTPSagaRequest(
	req EnrollTOTPRequest,
	meta inventory.ChallengeRuleMeta,
	builtIdent *inventory.Identity,
	builtRule **inventory.RuleTOTP,
) credential.VaultSagaRequest {
	var resolveOld credential.OldSecretRefsResolver
	if req.ReplaceRule && meta.Name != "" {
		resolveOld = func(_ context.Context, snap ports.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
			return invresolve.FindReplacedChallengeRuleRef(snap.Graph(), req.IdentityID, meta.Name), nil, nil
		}
	}
	scopeSummary := req.ScopeSummary
	if scopeSummary == "" {
		scopeSummary = "enroll totp " + req.IdentityID.String()
	}
	return credential.VaultSagaRequest{
		NewRef: req.NewRef, TargetStore: req.TargetStore, ResolveOldRefs: resolveOld,
		ExpectedRevision: req.ExpectedRevision, ExtraPending: req.ExtraPending,
		Action: "enroll_totp", ScopeSummary: scopeSummary,
		Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
		MutateGraph: func(c context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			if err := invmutate.CheckIdentityAdHocProfile(snap.Graph(), req.IdentityID, s.guardAdHocRules, s.isStrictAgentOrMCP()); err != nil {
				return algebraic.Zero[inventory.Graph](), err
			}
			rule, err := inventory.NewRuleTOTP(meta, newRef)
			if err != nil {
				return algebraic.Zero[inventory.Graph](), err
			}
			idents, updated, _, err := invresolve.AttachChallengeRuleToGraph(snap.Graph(), req.IdentityID, rule, req.ReplaceRule)
			if err != nil {
				return algebraic.Zero[inventory.Graph](), err
			}
			next, err := s.buildValidatedGraph(c, snap.Graph(), snap.Graph().Hosts(), idents, snap.Graph().Profiles(), snap.Graph().DefaultIdentity(), snap.Graph().Nodes())
			if err == nil {
				*builtIdent, *builtRule = updated, rule
			}
			return next, err
		},
	}
}

func (s *Service) EnrollChallenge(ctx context.Context, req EnrollChallengeRequest) (EnrollChallengeResult, error) {
	if err := invresolve.ValidateEnrollChallengeRequest(req); err != nil {
		closeIfNonNil(req.OperationStream)
		return EnrollChallengeResult{}, err
	}
	var updated inventory.Identity
	mut, err := s.runCASMutation(ctx, casMutationSpec{
		valid: true, label: "ChallengeRule", action: "enroll_challenge",
		target: credential.GlobalGateTarget(), targetID: req.IdentityID.String(),
		buildParams:      func() (map[string]string, error) { return invmutate.EnrollChallengeGateParams(req) },
		sum:              req.ScopeSummary,
		expectedRevision: req.ExpectedRevision, gcSecrets: req.ReplaceRule && req.GCUnreferencedOldSecrets,
		risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			if err := invmutate.CheckIdentityMutationGuards(g, req.IdentityID, guard); err != nil {
				return casMutationOutcome{}, err
			}
			idents, nextIdent, oldRefs, mErr := invresolve.AttachChallengeRuleToGraph(g, req.IdentityID, req.Rule, req.ReplaceRule)
			updated = nextIdent
			return casMutationOutcome{Hosts: g.Hosts(), Idents: idents, Profiles: g.Profiles(), DefaultIdentity: g.DefaultIdentity(), Nodes: g.Nodes(), OldRefs: oldRefs}, mErr
		},
	})
	if err != nil {
		return EnrollChallengeResult{}, err
	}
	return EnrollChallengeResult{identity: updated, rule: req.Rule, mutation: mut, valid: true}, nil
}
