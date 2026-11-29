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
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

// 资产 CAS 写请求与 MutationResult 定义。
type (
	// HostMutationRequest 描述创建或更新 Host 的乐观并发 CAS 写请求。
	HostMutationRequest struct {
		Host             inventory.Host
		ExpectedRevision algebraic.Option[ports.Revision]
		ScopeSummary     string
		Risk             algebraic.Option[security.RiskLevel]
		Approval         algebraic.Option[gate.ApprovalSubmission]
		OperationStream  *events.OperationStream
	}
	// DeleteHostRequest 描述删除 Host 的 CAS 写请求（受节点反向引用保护）。
	DeleteHostRequest struct {
		ID               inventory.HostID
		ExpectedRevision algebraic.Option[ports.Revision]
		ScopeSummary     string
		Risk             algebraic.Option[security.RiskLevel]
		Approval         algebraic.Option[gate.ApprovalSubmission]
		OperationStream  *events.OperationStream
	}
	// IdentityMutationRequest 描述创建或更新 Identity 的 CAS 写请求（可选回收旧凭据）。
	IdentityMutationRequest struct {
		Identity                 inventory.Identity
		ExpectedRevision         algebraic.Option[ports.Revision]
		GCUnreferencedOldSecrets bool
		ScopeSummary             string
		Risk                     algebraic.Option[security.RiskLevel]
		Approval                 algebraic.Option[gate.ApprovalSubmission]
		OperationStream          *events.OperationStream
	}
	// DeleteIdentityRequest 描述删除 Identity 的 CAS 写请求（受反向引用及 5 位置+Pending 凭据保护）。
	DeleteIdentityRequest struct {
		ID                                              inventory.IdentityID
		ExpectedRevision                                algebraic.Option[ports.Revision]
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		ExtraPending                                    []inventory.PendingSecretRef
		ScopeSummary                                    string
		Risk                                            algebraic.Option[security.RiskLevel]
		Approval                                        algebraic.Option[gate.ApprovalSubmission]
		OperationStream                                 *events.OperationStream
	}
	// NodeMutationRequest 描述创建或更新 Node 的 CAS 写请求（执行跨命名空间 Tarjan DAG 校验）。
	NodeMutationRequest struct {
		Node                     inventory.Node
		ExpectedRevision         algebraic.Option[ports.Revision]
		GCUnreferencedOldSecrets bool
		ScopeSummary             string
		Risk                     algebraic.Option[security.RiskLevel]
		Approval                 algebraic.Option[gate.ApprovalSubmission]
		OperationStream          *events.OperationStream
	}
	// DeleteNodeRequest 描述删除 Node 的 CAS 写请求（受 ProxyJump 反向引用及提权凭据保护）。
	DeleteNodeRequest struct {
		ID                                              inventory.NodeID
		ExpectedRevision                                algebraic.Option[ports.Revision]
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		ExtraPending                                    []inventory.PendingSecretRef
		ScopeSummary                                    string
		Risk                                            algebraic.Option[security.RiskLevel]
		Approval                                        algebraic.Option[gate.ApprovalSubmission]
		OperationStream                                 *events.OperationStream
	}
	// MutationResult 封装 CAS 资产写入/删除成功后的不可变版本、持久化结论与凭据回收摘要；零值恒无效。
	//
	//xops:opaque
	//xops:failclosed
	MutationResult struct {
		revision        ports.Revision
		durability      ports.DurabilityOutcome
		deletedSecrets  []secret.Ref
		retainedSecrets []RetainedSecret
		valid           bool
	}
	casMutationSpec struct {
		valid, gcSecrets, requireSecretsUnref bool
		label, action, nodeID, targetID, sum  string
		expectedRevision                      algebraic.Option[ports.Revision]
		extraPending                          []inventory.PendingSecretRef
		risk                                  algebraic.Option[security.RiskLevel]
		approval                              algebraic.Option[gate.ApprovalSubmission]
		stream                                *events.OperationStream
		mutate                                func(inventory.Graph) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, error)
	}
)

// MutationResult 只读访问器（零值恒无效）。
func (r MutationResult) IsValid() bool {
	return r.valid && r.revision.IsValid() && r.durability.IsValid()
}
func (r MutationResult) IsZero() bool                        { return !r.IsValid() }
func (r MutationResult) Revision() ports.Revision            { return r.revision }
func (r MutationResult) Durability() ports.DurabilityOutcome { return r.durability }
func (r MutationResult) DeletedSecrets() []secret.Ref        { return slices.Clone(r.deletedSecrets) }
func (r MutationResult) RetainedSecrets() []RetainedSecret   { return slices.Clone(r.retainedSecrets) }

// Create*/Update* 提供经 CapMutate 鉴权、跨命名空间 Tarjan DAG 校验与可选旧凭据安全 GC 的乐观并发 CAS 写操作。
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
func (s *Service) CreateNode(ctx context.Context, req NodeMutationRequest) (MutationResult, error) {
	return s.mutateNode(ctx, req, false)
}
func (s *Service) UpdateNode(ctx context.Context, req NodeMutationRequest) (MutationResult, error) {
	return s.mutateNode(ctx, req, true)
}

func (s *Service) mutateHost(ctx context.Context, req HostMutationRequest, upd bool) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.Host.IsValid(), label: "Host", action: invresolve.PickIf(upd, "update_host", "create_host"), targetID: req.Host.ID().String(),
		sum: req.ScopeSummary, expectedRevision: req.ExpectedRevision, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, error) {
			hosts, _, err := invresolve.UpsertAsset(g.Hosts(), req.Host, upd, "host", req.Host.ID().String(), func(h inventory.Host) bool { return h.ID().Equal(req.Host.ID()) })
			return hosts, g.Identities(), g.Nodes(), nil, err
		},
	})
}

// DeleteHost 经 CapMutate 鉴权与节点反向引用保护后执行 CAS 删除 Host。
func (s *Service) DeleteHost(ctx context.Context, req DeleteHostRequest) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.ID.IsValid(), label: "HostID", action: "delete_host", targetID: req.ID.String(),
		sum: req.ScopeSummary, expectedRevision: req.ExpectedRevision, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, error) {
			hosts, _, err := invresolve.RemoveProtectedAsset(g.Hosts(), "host", req.ID.String(), func(h inventory.Host) bool { return h.ID().Equal(req.ID) }, func() (bool, []inventory.AssetReference) { return g.CanDeleteHost(req.ID) })
			return hosts, g.Identities(), g.Nodes(), nil, err
		},
	})
}

func (s *Service) mutateIdentity(ctx context.Context, req IdentityMutationRequest, upd bool) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.Identity.IsValid(), label: "Identity", action: invresolve.PickIf(upd, "update_identity", "create_identity"), targetID: req.Identity.ID().String(),
		sum: req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: upd && req.GCUnreferencedOldSecrets, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, error) {
			idents, prev, err := invresolve.UpsertAsset(g.Identities(), req.Identity, upd, "identity", req.Identity.ID().String(), func(i inventory.Identity) bool { return i.ID().Equal(req.Identity.ID()) })
			return g.Hosts(), idents, g.Nodes(), invresolve.SecretRefsIf(err == nil && upd, func() []secret.Ref { return invresolve.SecretRefsForIdentity(g, prev.ID()) }), err
		},
	})
}

// DeleteIdentity 经 CapMutate 鉴权、反向引用保护及 5 位置+Pending 凭据完整性校验后执行 CAS 删除 Identity。
func (s *Service) DeleteIdentity(ctx context.Context, req DeleteIdentityRequest) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.ID.IsValid(), label: "IdentityID", action: "delete_identity", targetID: req.ID.String(),
		sum: req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: req.DeleteUnusedSecrets,
		requireSecretsUnref: req.RequireSecretsUnreferenced, extraPending: req.ExtraPending, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, error) {
			idents, _, err := invresolve.RemoveProtectedAsset(g.Identities(), "identity", req.ID.String(), func(i inventory.Identity) bool { return i.ID().Equal(req.ID) }, func() (bool, []inventory.AssetReference) { return g.CanDeleteIdentity(req.ID) })
			return g.Hosts(), idents, g.Nodes(), invresolve.SecretRefsIf(err == nil, func() []secret.Ref { return invresolve.SecretRefsForIdentity(g, req.ID) }), err
		},
	})
}

func (s *Service) mutateNode(ctx context.Context, req NodeMutationRequest, upd bool) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.Node.IsValid(), label: "Node", action: invresolve.PickIf(upd, "update_node", "create_node"), nodeID: req.Node.ID().String(), targetID: req.Node.ID().String(),
		sum: req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: upd && req.GCUnreferencedOldSecrets, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, error) {
			nodes, prev, err := invresolve.UpsertAsset(g.Nodes(), req.Node, upd, "node", req.Node.ID().String(), func(n inventory.Node) bool { return n.ID().Equal(req.Node.ID()) })
			return g.Hosts(), g.Identities(), nodes, invresolve.SecretRefsIf(err == nil && upd, func() []secret.Ref { return invresolve.NodePrivSecretRefs(prev) }), err
		},
	})
}

// DeleteNode 经 CapMutate 鉴权、跨命名空间 ProxyJump 反向引用与提权凭据保护后执行 CAS 删除 Node。
func (s *Service) DeleteNode(ctx context.Context, req DeleteNodeRequest) (MutationResult, error) {
	return s.runCASMutation(ctx, casMutationSpec{
		valid: req.ID.IsValid(), label: "NodeID", action: "delete_node", nodeID: req.ID.String(), targetID: req.ID.String(),
		sum: req.ScopeSummary, expectedRevision: req.ExpectedRevision, gcSecrets: req.DeleteUnusedSecrets,
		requireSecretsUnref: req.RequireSecretsUnreferenced, extraPending: req.ExtraPending, risk: req.Risk, approval: req.Approval, stream: req.OperationStream,
		mutate: func(g inventory.Graph) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, error) {
			nodes, rem, err := invresolve.RemoveProtectedAsset(g.Nodes(), "node", req.ID.String(), func(n inventory.Node) bool { return n.ID().Equal(req.ID) }, func() (bool, []inventory.AssetReference) { return g.CanDeleteNode(req.ID) })
			return g.Hosts(), g.Identities(), nodes, invresolve.SecretRefsIf(err == nil, func() []secret.Ref { return invresolve.NodePrivSecretRefs(rem) }), err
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
	if vErr != nil {
		closeIfNonNil(spec.stream)
		return MutationResult{}, vErr
	}
	return runMutate(ctx, s, spec.action, spec.nodeID, invresolve.PickIf(spec.sum != "", spec.sum, spec.action+" "+spec.targetID), spec.risk, spec.approval, spec.stream, func(c context.Context, _ security.TraceID, _ security.OperationID) (MutationResult, string, string, error) {
		res, unkCode, err := s.execCASMutation(c, spec)
		return res, unkCode, invresolve.ErrMsg(err), err
	})
}

func (s *Service) execCASMutation(ctx context.Context, spec casMutationSpec) (MutationResult, string, error) {
	snap, err := s.loadSnapshotAt(ctx, spec.expectedRevision)
	if err != nil {
		return MutationResult{}, "", err
	}
	hosts, idents, nodes, refs, err := spec.mutate(snap.Graph())
	var nextGraph inventory.Graph
	if err == nil {
		nextGraph, err = s.buildValidatedGraph(ctx, snap.Graph(), hosts, idents, nodes)
	}
	if err == nil && spec.requireSecretsUnref && len(refs) > 0 {
		err = s.ensureRefsUnreferenced(nextGraph, refs, spec.extraPending)
	}
	if err != nil {
		return MutationResult{}, "", err
	}
	_, newRev, out, unkCode, err := s.commitGraphCAS(ctx, snap.Revision(), nextGraph, "commit_missing_revision")
	if err != nil || !spec.gcSecrets || len(refs) == 0 {
		return MutationResult{revision: newRev, durability: out, valid: err == nil}, unkCode, err
	}
	gcRes, _, gcErr := s.gcSecretsDetached(ctx, invresolve.ZeroVal[security.OperationID](), refs, spec.extraPending)
	res := MutationResult{revision: newRev, durability: out, deletedSecrets: gcRes.Deleted, retainedSecrets: gcRes.Retained, valid: true}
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
