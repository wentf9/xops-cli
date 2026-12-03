package inventory

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

// 资产 CAS 写请求与节点重命名/提醒契约类型别名（定义下沉至 invmutate）。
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
	NodeRenameRecord          = invmutate.NodeRenameRecord
	MutationWarning           = invmutate.MutationWarning
	RenameNodeRequest         = invmutate.RenameNodeRequest
)

// RenameNodeResult 与 MutationResult 定义。
type (
	// RenameNodeResult 封装单次 CAS 节点重命名及级联重写完成后的不可变摘要；零值恒无效。
	//
	//xops:opaque
	//xops:failclosed
	RenameNodeResult struct {
		record   NodeRenameRecord
		mutation MutationResult
		valid    bool
	}
	// MutationResult 封装 CAS 资产写入/删除成功后的不可变版本、持久化结论、凭据回收与联动重命名/提醒摘要；零值恒无效。
	//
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
		approval                              algebraic.Option[gate.ApprovalSubmission]
		stream                                *events.OperationStream
		mutate                                func(inventory.Graph, invmutate.GuardInput) (casMutationOutcome, error)
	}
)

// RenameNodeResult 只读访问器（零值恒无效）。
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

// MutationResult 只读访问器（零值恒无效）。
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

// Create*/Update*/Upsert*/SetDefaultIdentity/RenameNode 提供经 CapMutate 鉴权、Tarjan DAG 校验、护栏单调性防线与可选旧凭据安全 GC 的 CAS 写操作。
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

// RenameNode 在单次 CapMutate（多目标绑定 OldID 与 NewID 及全量重命名参数）与单次 CAS 提交中原子重命名节点并级联重写下游 Node.Proxy / Profile.Proxy / ParentNode 引用。
func (s *Service) RenameNode(ctx context.Context, req RenameNodeRequest) (RenameNodeResult, error) {
	var rec NodeRenameRecord
	mut, err := s.runCASMutation(ctx, casMutationSpec{
		valid: req.OldID.IsValid() && req.NewID.IsValid(), label: "RenameNode", action: "rename_node",
		target:      credential.MultiNodeGateTarget(req.OldID.String(), req.NewID.String()),
		targetID:    req.OldID.String() + "->" + req.NewID.String(),
		buildParams: func() (map[string]string, error) { return invmutate.RenameGateParams(req) }, sum: req.ScopeSummary,
		expectedRevision: req.ExpectedRevision, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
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
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.Host.IsValid(), label: "Host", action: invresolve.PickIf(upd, "update_host", "create_host"),
		target: credential.GlobalGateTarget(), targetID: req.Host.ID().String(),
		buildParams: func() (map[string]string, error) { return invmutate.HostGateParams(req, upd) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyHostMutation(g, req, upd, guard)
		},
	})
}

// DeleteHost 经 CapMutate 鉴权与节点反向引用保护后执行 CAS 删除 Host。
func (s *Service) DeleteHost(ctx context.Context, req DeleteHostRequest) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.ID.IsValid(), label: "HostID", action: "delete_host", target: credential.GlobalGateTarget(), targetID: req.ID.String(),
		buildParams: func() (map[string]string, error) { return invmutate.DeleteHostGateParams(req) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph, _ invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyDeleteHost(g, req.ID)
		},
	})
}

func (s *Service) mutateIdentity(ctx context.Context, req IdentityMutationRequest, upd bool) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.Identity.IsValid(), label: "Identity", action: invresolve.PickIf(upd, "update_identity", "create_identity"),
		target: credential.GlobalGateTarget(), targetID: req.Identity.ID().String(),
		buildParams: func() (map[string]string, error) { return invmutate.IdentityGateParams(req, upd) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: upd && req.GCUnreferencedOldSecrets, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyIdentityMutation(g, req, upd, guard)
		},
	})
}

// DeleteIdentity 经 CapMutate 鉴权、反向引用保护（含 Profile/DefaultIdentity）及 6 位置+Pending 凭据完整性校验后执行 CAS 删除 Identity。
func (s *Service) DeleteIdentity(ctx context.Context, req DeleteIdentityRequest) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.ID.IsValid(), label: "IdentityID", action: "delete_identity", target: credential.GlobalGateTarget(), targetID: req.ID.String(),
		buildParams: func() (map[string]string, error) { return invmutate.DeleteIdentityGateParams(req) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: req.DeleteUnusedSecrets,
		requireSecretsUnref: req.RequireSecretsUnreferenced, extraPending: req.ExtraPending, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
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
		risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyProfileMutation(g, req, mode, guard)
		},
	})
}

// DeleteProfile 经 CapMutate 鉴权、节点/adhoc_rules 反向引用保护及 6 位置+Pending 凭据完整性校验后执行 CAS 删除 Profile。
func (s *Service) DeleteProfile(ctx context.Context, req DeleteProfileRequest) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.ID.IsValid(), label: "ProfileID", action: "delete_profile", target: credential.GlobalGateTarget(), targetID: req.ID.String(),
		buildParams: func() (map[string]string, error) { return invmutate.DeleteProfileGateParams(req) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: req.DeleteUnusedSecrets,
		requireSecretsUnref: req.RequireSecretsUnreferenced, extraPending: req.ExtraPending, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyDeleteProfile(g, req.ID, guard)
		},
	})
}

// SetDefaultIdentity 经 CapMutate 鉴权、受影响节点护栏复核与静态全图必解身份校验后设置或清除 inventory.default_identity。
func (s *Service) SetDefaultIdentity(ctx context.Context, req SetDefaultIdentityRequest) (MutationResult, error) {
	id, hasID := req.IdentityID.Get()
	targetID := invresolve.PickIf(hasID, id.String(), "none")
	return s.runCASMutation(ctx, casMutationSpec{
		valid: !hasID || id.IsValid(), label: "IdentityID", action: "set_default_identity", target: credential.GlobalGateTarget(), targetID: targetID,
		buildParams: func() (map[string]string, error) { return invmutate.SetDefaultIdentityGateParams(req) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplySetDefaultIdentity(g, req.IdentityID, guard)
		},
	})
}

func (s *Service) mutateNode(ctx context.Context, req NodeMutationRequest, upd bool) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.Node.IsValid(), label: "Node", action: invresolve.PickIf(upd, "update_node", "create_node"),
		target: credential.SingleNodeGateTarget(req.Node.ID().String()), targetID: req.Node.ID().String(),
		buildParams: func() (map[string]string, error) { return invmutate.NodeGateParams(req, upd) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: upd && req.GCUnreferencedOldSecrets, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyNodeMutation(g, req, upd, guard)
		},
	})
}

// DeleteNode 经 CapMutate 鉴权、ProxyJump/Profile.Proxy/ParentNode/全局代理/在途租约与提权凭据保护后执行 CAS 删除 Node。
func (s *Service) DeleteNode(ctx context.Context, req DeleteNodeRequest) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.ID.IsValid(), label: "NodeID", action: "delete_node", target: credential.SingleNodeGateTarget(req.ID.String()), targetID: req.ID.String(),
		buildParams: func() (map[string]string, error) { return invmutate.DeleteNodeGateParams(req) },
		sum:         req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: req.DeleteUnusedSecrets,
		requireSecretsUnref: req.RequireSecretsUnreferenced, extraPending: req.ExtraPending, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph, guard invmutate.GuardInput) (casMutationOutcome, error) {
			return invmutate.ApplyDeleteNode(g, req.ID, guard)
		},
	})
}

func (s *Service) runCASMutation(ctx context.Context, spec casMutationSpec) (MutationResult, error) {
	var vErr error
	switch {
	case !spec.valid:
		vErr = domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", spec.label))
	case spec.expectedRevision.IsSome() && !spec.expectedRevision.OrElse(invresolve.ZeroVal[ports.Revision]()).IsValid():
		vErr = domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedRevision"))
	case spec.gcSecrets && s.vault == nil:
		vErr = ErrVaultUnavailable // 显式请求凭据 GC 但未注入 SecretVault 时写前失败关闭，严禁静默跳过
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
	return runMutate(ctx, s, spec.action, spec.target, params, invresolve.PickIf(spec.sum != "", spec.sum, spec.action+" "+spec.targetID), spec.risk, spec.approval, spec.stream, func(c context.Context, guard invmutate.GuardInput) (MutationResult, string, string, error) {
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
	gcRes, _, gcErr := s.gcSecretsDetached(ctx, invresolve.ZeroVal[security.OperationID](), mo.OldRefs, spec.extraPending)
	res := MutationResult{revision: newRev, durability: out, deletedSecrets: gcRes.Deleted, retainedSecrets: gcRes.Retained, renamedNodes: mo.Renamed, warnings: mo.Warnings, valid: true}
	return res, invresolve.PickIf(gcErr != nil, "post_commit_secret_gc_failed", ""), gcErr // 配置已生效，后置 GC 失败须上报 OutcomeUnknown
}

func (s *Service) ensureRefsUnreferenced(next inventory.Graph, refs []secret.Ref, extra []inventory.PendingSecretRef) error {
	pending, err := s.mergePendingRefsExcluding(invresolve.ZeroVal[security.OperationID](), extra)
	if err != nil {
		return err
	}
	return invresolve.EnsureRefsUnreferenced(next, refs, pending)
}

// gcSecretsDetached 在有界 context.WithoutCancel 下重载快照并复用 credential.GCUnreferencedOnGraph 安全清理无引用凭据，
// 返回 loadFailed 以便区分加载失败（SideEffectFailedNotApplied）与删除失败（SideEffectOutcomeUnknown）。
func (s *Service) gcSecretsDetached(ctx context.Context, excludeLease security.OperationID, candidates []secret.Ref, extra []inventory.PendingSecretRef) (credential.GCUnreferencedResult, bool, error) {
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
