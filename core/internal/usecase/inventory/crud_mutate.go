package inventory

import (
	"context"
	"slices"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	HostMutationRequest       = invmutate.HostMutationRequest
	DeleteHostRequest         = invmutate.DeleteHostRequest
	IdentityMutationRequest   = invmutate.IdentityMutationRequest
	DeleteIdentityRequest     = invmutate.DeleteIdentityRequest
	ProfileMutationRequest    = invmutate.ProfileMutationRequest
	DeleteProfileRequest      = invmutate.DeleteProfileRequest
	SetDefaultIdentityRequest = invmutate.SetDefaultIdentityRequest
	NodeMutationRequest       = invmutate.NodeMutationRequest
	DeleteNodeRequest         = invmutate.DeleteNodeRequest
	BatchDeleteNodesRequest   = invmutate.BatchDeleteNodesRequest
	NodeRenameRecord          = invmutate.NodeRenameRecord
	MutationWarning           = invmutate.MutationWarning
	RenameNodeRequest         = invmutate.RenameNodeRequest
)

type (
	//xops:opaque
	//xops:failclosed
	RenameNodeResult struct {
		record   NodeRenameRecord
		mutation MutationResult
		valid    bool
	}
	//xops:opaque
	//xops:failclosed
	MutationResult struct {
		revision        ports.Revision
		durability      ports.DurabilityOutcome
		deletedSecrets  []secret.Ref
		retainedSecrets []RetainedSecret
		renamedNodes    []NodeRenameRecord
		warnings        []MutationWarning
		valid           bool
	}
	casMutationOutcome = invmutate.MutationOutcome
	casMutationSpec    struct {
		valid, gcSecrets, requireSecretsUnref bool
		label, action, targetID, sum          string
		target                                credential.GateTargetBinding
		buildParams                           func() (map[string]string, error)
		expectedRevision                      algebraic.Option[ports.Revision]
		extraPending                          []inventory.PendingSecretRef
		risk                                  algebraic.Option[security.RiskLevel]
		approver                              ports.ApprovalPort
		stream                                *events.OperationStream
		mutate                                func(inventory.Graph, invmutate.GuardInput) (casMutationOutcome, error)
	}
)

func (r RenameNodeResult) IsValid() bool {
	return r.valid && r.record.OldID.IsValid() && r.record.NewID.IsValid() && r.mutation.IsValid()
}
func (r RenameNodeResult) IsZero() bool            { return !r.IsValid() }
func (r RenameNodeResult) OldID() inventory.NodeID { return r.record.OldID }
func (r RenameNodeResult) NewID() inventory.NodeID { return r.record.NewID }
func (r RenameNodeResult) KeptOldAlias() bool      { return r.record.KeptOldAlias }
func (r RenameNodeResult) RewrittenJumpNodes() []inventory.NodeID {
	return slices.Clone(r.record.RewrittenJumpNodes)
}
func (r RenameNodeResult) RewrittenJumpProfiles() []inventory.ProfileID {
	return slices.Clone(r.record.RewrittenJumpProfiles)
}
func (r RenameNodeResult) RewrittenParentNodes() []inventory.NodeID {
	return slices.Clone(r.record.RewrittenParentNodes)
}
func (r RenameNodeResult) PolicyDriftWarnings() []domi18n.Message {
	return slices.Clone(r.record.PolicyDriftWarnings)
}
func (r RenameNodeResult) Mutation() MutationResult { return r.mutation }

func (r MutationResult) IsValid() bool {
	return r.valid && r.revision.IsValid() && r.durability.IsValid()
}
func (r MutationResult) IsZero() bool                        { return !r.IsValid() }
func (r MutationResult) Revision() ports.Revision            { return r.revision }
func (r MutationResult) Durability() ports.DurabilityOutcome { return r.durability }
func (r MutationResult) DeletedSecrets() []secret.Ref        { return slices.Clone(r.deletedSecrets) }
func (r MutationResult) RetainedSecrets() []RetainedSecret   { return slices.Clone(r.retainedSecrets) }
func (r MutationResult) RenamedNodes() []NodeRenameRecord {
	return invmutate.CloneRenameRecords(r.renamedNodes)
}
func (r MutationResult) Warnings() []MutationWarning { return invmutate.CloneWarnings(r.warnings) }

func (s *Service) CreateHost(ctx context.Context, req HostMutationRequest) (MutationResult, error) {
	return s.mutateHost(ctx, req, false)
}
func (s *Service) UpdateHost(ctx context.Context, req HostMutationRequest) (MutationResult, error) {
	return s.mutateHost(ctx, req, true)
}
func (s *Service) CreateIdentity(ctx context.Context, req IdentityMutationRequest) (MutationResult, error) {
	return s.mutateIdentity(ctx, req, false)
}
func (s *Service) UpdateIdentity(ctx context.Context, req IdentityMutationRequest) (MutationResult, error) {
	return s.mutateIdentity(ctx, req, true)
}
func (s *Service) CreateProfile(ctx context.Context, req ProfileMutationRequest) (MutationResult, error) {
	return s.mutateProfile(ctx, req, invmutate.ProfileMutateCreate, "create_profile")
}
func (s *Service) UpdateProfile(ctx context.Context, req ProfileMutationRequest) (MutationResult, error) {
	return s.mutateProfile(ctx, req, invmutate.ProfileMutateUpdate, "update_profile")
}
func (s *Service) UpsertProfile(ctx context.Context, req ProfileMutationRequest) (MutationResult, error) {
	return s.mutateProfile(ctx, req, invmutate.ProfileMutateUpsert, "upsert_profile")
}
func (s *Service) CreateNode(ctx context.Context, req NodeMutationRequest) (MutationResult, error) {
	return s.mutateNode(ctx, req, false)
}
func (s *Service) UpdateNode(ctx context.Context, req NodeMutationRequest) (MutationResult, error) {
	return s.mutateNode(ctx, req, true)
}

func (s *Service) RenameNode(ctx context.Context, req RenameNodeRequest) (RenameNodeResult, error) {
	var rec NodeRenameRecord
	mut, err := s.runCASMutation(ctx, casMutationSpec{
		valid: req.OldID.IsValid() && req.NewID.IsValid(), label: "RenameNode", action: "rename_node",
		target:      credential.MultiNodeGateTarget(req.OldID.String(), req.NewID.String()),
		targetID:    req.OldID.String() + "->" + req.NewID.String(),
		buildParams: func() (map[string]string, error) { return invmutate.RenameGateParams(req) }, sum: req.ScopeSummary,
		expectedRevision: req.ExpectedRevision, risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			nodes, profiles, records, mErr := invmutate.ApplyBatchNodeRename(g, invmutate.BatchRenameSpec{
				Pairs: []invmutate.RenamePair{{OldID: req.OldID, NewID: req.NewID}}, KeepOldIDAsAlias: req.KeepOldIDAsAlias,
				CascadeReferences: req.CascadeReferences, StrictPolicyDrift: req.StrictPolicyDrift, Guard: guard,
			})
			if mErr == nil && len(records) == 1 {
				rec = records[0]
			}
			return casMutationOutcome{Hosts: g.Hosts(), Idents: g.Identities(), Profiles: profiles, DefaultIdentity: g.DefaultIdentity(), Nodes: nodes, Renamed: records}, mErr
		},
	})
	if err != nil {
		return RenameNodeResult{}, err
	}
	return RenameNodeResult{record: rec, mutation: mut, valid: true}, nil
}

func (s *Service) mutateHost(ctx context.Context, req HostMutationRequest, upd bool) (MutationResult, error) {
	action := "create_host"
	if upd {
		action = "update_host"
	}
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.Host.IsValid(), label: "Host", action: action,
		target: credential.GlobalGateTarget(), targetID: req.Host.ID().String(),
		buildParams: func() (map[string]string, error) { return invmutate.HostGateParams(req, upd) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyHostMutation(g, req, upd, guard)
		},
	})
}

func (s *Service) DeleteHost(ctx context.Context, req DeleteHostRequest) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.ID.IsValid(), label: "HostID", action: "delete_host", target: credential.GlobalGateTarget(), targetID: req.ID.String(),
		buildParams: func() (map[string]string, error) { return invmutate.DeleteHostGateParams(req) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, _ invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyDeleteHost(g, req.ID)
		},
	})
}

func (s *Service) mutateIdentity(ctx context.Context, req IdentityMutationRequest, upd bool) (MutationResult, error) {
	action := "create_identity"
	if upd {
		action = "update_identity"
	}
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.Identity.IsValid(), label: "Identity", action: action,
		target: credential.GlobalGateTarget(), targetID: req.Identity.ID().String(),
		buildParams: func() (map[string]string, error) { return invmutate.IdentityGateParams(req, upd) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: upd && req.GCUnreferencedOldSecrets, risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyIdentityMutation(g, req, upd, guard)
		},
	})
}

func (s *Service) DeleteIdentity(ctx context.Context, req DeleteIdentityRequest) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.ID.IsValid(), label: "IdentityID", action: "delete_identity", target: credential.GlobalGateTarget(), targetID: req.ID.String(),
		buildParams: func() (map[string]string, error) { return invmutate.DeleteIdentityGateParams(req) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: req.DeleteUnusedSecrets,
		requireSecretsUnref: req.RequireSecretsUnreferenced, extraPending: req.ExtraPending, risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, _ invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyDeleteIdentity(g, req.ID)
		},
	})
}

func (s *Service) mutateProfile(ctx context.Context, req ProfileMutationRequest, mode invmutate.ProfileMutationMode, action string) (MutationResult, error) {
	includeGC := mode != invmutate.ProfileMutateCreate
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.Profile.IsValid(), label: "Profile", action: action, target: credential.GlobalGateTarget(), targetID: req.Profile.ID().String(),
		buildParams: func() (map[string]string, error) { return invmutate.ProfileGateParams(req, includeGC) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: includeGC && req.GCUnreferencedOldSecrets,
		risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyProfileMutation(g, req, mode, guard)
		},
	})
}

func (s *Service) DeleteProfile(ctx context.Context, req DeleteProfileRequest) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.ID.IsValid(), label: "ProfileID", action: "delete_profile", target: credential.GlobalGateTarget(), targetID: req.ID.String(),
		buildParams: func() (map[string]string, error) { return invmutate.DeleteProfileGateParams(req) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: req.DeleteUnusedSecrets,
		requireSecretsUnref: req.RequireSecretsUnreferenced, extraPending: req.ExtraPending, risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyDeleteProfile(g, req.ID, guard)
		},
	})
}

func (s *Service) SetDefaultIdentity(ctx context.Context, req SetDefaultIdentityRequest) (MutationResult, error) {
	id, hasID := req.IdentityID.Get()
	targetID := "none"
	if hasID {
		targetID = id.String()
	}
	return s.runCASMutation(ctx, casMutationSpec{
		valid: !hasID || id.IsValid(), label: "IdentityID", action: "set_default_identity", target: credential.GlobalGateTarget(), targetID: targetID,
		buildParams: func() (map[string]string, error) { return invmutate.SetDefaultIdentityGateParams(req) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplySetDefaultIdentity(g, req.IdentityID, guard)
		},
	})
}

func (s *Service) mutateNode(ctx context.Context, req NodeMutationRequest, upd bool) (MutationResult, error) {
	action := "create_node"
	if upd {
		action = "update_node"
	}
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.Node.IsValid(), label: "Node", action: action,
		target: credential.SingleNodeGateTarget(req.Node.ID().String()), targetID: req.Node.ID().String(),
		buildParams: func() (map[string]string, error) { return invmutate.NodeGateParams(req, upd) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: upd && req.GCUnreferencedOldSecrets, risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyNodeMutation(g, req, upd, guard)
		},
	})
}

func (s *Service) DeleteNode(ctx context.Context, req DeleteNodeRequest) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.ID.IsValid(), label: "NodeID", action: "delete_node", target: credential.SingleNodeGateTarget(req.ID.String()), targetID: req.ID.String(),
		buildParams: func() (map[string]string, error) { return invmutate.DeleteNodeGateParams(req) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: req.DeleteUnusedSecrets,
		requireSecretsUnref: req.RequireSecretsUnreferenced, extraPending: req.ExtraPending, risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyDeleteNode(g, req.ID, req.PruneOrphanedEntities, guard)
		},
	})
}

func (s *Service) BatchDeleteNodes(ctx context.Context, req BatchDeleteNodesRequest) (MutationResult, error) {
	uniqueIDs, err := invmutate.NormalizeBatchDeleteNodeIDs(req.IDs)
	if err != nil {
		closeIfNonNil(req.OperationStream)
		return MutationResult{}, err
	}
	if err := s.requireStoreAndGate(ctx, req.Risk); err != nil {
		closeIfNonNil(req.OperationStream)
		return MutationResult{}, err
	}
	rawIDs := make([]string, len(uniqueIDs))
	for i, id := range uniqueIDs {
		rawIDs[i] = id.String()
	}
	effRisk := credential.EnforceMinRisk(security.RiskModerate, req.Risk)
	boundIDs, total, truncated := invmutate.SelectNodeIDsForGate(rawIDs, s.gate.Policy(), effRisk, invmutate.DefaultMaxImportBoundNodeIDs)
	target := credential.SingleNodeGateTarget(boundIDs[0])
	if len(boundIDs) > 1 {
		target = credential.MultiNodeGateTarget(boundIDs...)
	}
	return s.runCASMutation(ctx, casMutationSpec{
		valid: true, label: "NodeIDs", action: "batch_delete_nodes", target: target, targetID: strconv.Itoa(len(uniqueIDs)) + " nodes",
		buildParams: func() (map[string]string, error) {
			params, pErr := invmutate.BatchDeleteNodesGateParams(uniqueIDs, req)
			if pErr != nil {
				return nil, pErr
			}
			if truncated {
				params["affected_node_count"] = strconv.Itoa(total)
				params["node_ids_truncated"] = "true"
			}
			return params, nil
		},
		sum: req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: req.DeleteUnusedSecrets,
		requireSecretsUnref: req.RequireSecretsUnreferenced, extraPending: req.ExtraPending, risk: req.Risk, approver: req.Approver, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyBatchDeleteNodes(g, uniqueIDs, req.PruneOrphanedEntities, guard)
		},
	})
}

func (s *Service) runCASMutation(ctx context.Context, spec casMutationSpec) (MutationResult, error) {
	var vErr error
	switch {
	case !spec.valid:
		vErr = domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", spec.label))
	case spec.expectedRevision.IsSome() && !spec.expectedRevision.OrElse(algebraic.Zero[ports.Revision]()).IsValid():
		vErr = domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedRevision"))
	case spec.gcSecrets && s.vault == nil:
		vErr = ErrVaultUnavailable
	default:
		vErr = invresolve.ValidateExtraPending(spec.extraPending)
	}
	var params map[string]string
	if vErr == nil && spec.buildParams != nil {
		params, vErr = spec.buildParams()
	}
	if vErr != nil {
		closeIfNonNil(spec.stream)
		return MutationResult{}, vErr
	}
	summary := spec.sum
	if summary == "" {
		summary = spec.action + " " + spec.targetID
	}
	return runMutate(ctx, s, spec.action, spec.target, params, summary, spec.risk, spec.approver, spec.stream, func(
		c context.Context,
		guard invmutate.GuardInput,
	) (MutationResult, string, string, error) {
		res, unkCode, err := s.execCASMutation(c, spec, guard)
		return res, unkCode, invresolve.ErrMsg(err), err
	})
}

func (s *Service) execCASMutation(ctx context.Context, spec casMutationSpec, guard invmutate.GuardInput) (MutationResult, string, error) {
	snap, err := s.loadSnapshotAt(ctx, spec.expectedRevision)
	if err != nil {
		return MutationResult{}, "", err
	}
	mo, err := spec.mutate(snap.Graph(), guard)
	var nextGraph inventory.Graph
	if err == nil {
		nextGraph, err = s.buildValidatedGraph(ctx, snap.Graph(), mo.Hosts, mo.Idents, mo.Profiles, mo.DefaultIdentity, mo.Nodes)
	}
	if err == nil {
		err = credential.CheckGraphMutationBaseline(snap.Graph(), nextGraph, invmutate.CollectRenameEndpointIDs(mo.Renamed), guard.Baseline)
	}
	if err == nil && spec.requireSecretsUnref && len(mo.OldRefs) > 0 {
		err = s.ensureRefsUnreferenced(nextGraph, mo.OldRefs, spec.extraPending)
	}
	if err != nil {
		return MutationResult{}, "", err
	}
	_, newRev, out, unkCode, err := s.commitGraphCAS(ctx, snap.Revision(), nextGraph, "commit_missing_revision")
	if err != nil || !spec.gcSecrets || len(mo.OldRefs) == 0 {
		return MutationResult{revision: newRev, durability: out, renamedNodes: mo.Renamed, warnings: mo.Warnings, valid: err == nil}, unkCode, err
	}
	gcRes, _, gcErr := s.gcSecretsDetached(ctx, algebraic.Zero[security.OperationID](), mo.OldRefs, spec.extraPending)
	res := MutationResult{revision: newRev, durability: out, deletedSecrets: gcRes.Deleted, retainedSecrets: gcRes.Retained, renamedNodes: mo.Renamed, warnings: mo.Warnings, valid: true}
	if gcErr != nil {
		return res, "post_commit_secret_gc_failed", gcErr
	}
	return res, "", nil
}

func (s *Service) ensureRefsUnreferenced(next inventory.Graph, refs []secret.Ref, extra []inventory.PendingSecretRef) error {
	pending, err := s.mergePendingRefsExcluding(algebraic.Zero[security.OperationID](), extra)
	if err != nil {
		return err
	}
	return invresolve.EnsureRefsUnreferenced(next, refs, pending)
}

func (s *Service) gcSecretsDetached(
	ctx context.Context,
	excludeLease security.OperationID,
	candidates []secret.Ref,
	extra []inventory.PendingSecretRef,
) (credential.GCUnreferencedResult, bool, error) {
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupEffectTimeout)
	defer cancel()
	snap, err := s.store.Load(cleanCtx)
	if err != nil {
		return credential.GCUnreferencedResult{}, true, err
	}
	pending, err := s.mergePendingRefsExcluding(excludeLease, extra)
	if err != nil {
		return credential.GCUnreferencedResult{}, true, err
	}
	res, delErr := credential.GCUnreferencedOnGraph(cleanCtx, s.vault, snap.Graph(), candidates, pending)
	return res, false, delErr
}
