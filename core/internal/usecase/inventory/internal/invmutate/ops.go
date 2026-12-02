package invmutate

import (
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

// MutationOutcome 承载单次纯内存资产图变换的产出集合（新三实体切片、旧凭据回收候选、重命名记录与结构化警告）。
type MutationOutcome struct {
	Hosts    []inventory.Host
	Idents   []inventory.Identity
	Nodes    []inventory.Node
	OldRefs  []secret.Ref
	Renamed  []NodeRenameRecord
	Warnings []MutationWarning
}

// ApplyHostMutation 执行新建或更新 Host（含可选派生 NodeID 联动同步）的纯图变换。
func ApplyHostMutation(g inventory.Graph, req HostMutationRequest, upd bool, guard GuardInput) (MutationOutcome, error) {
	if !upd {
		hosts, _, err := invresolve.UpsertAsset(g.Hosts(), req.Host, false, "host", req.Host.ID().String(), func(h inventory.Host) bool {
			return h.ID().Equal(req.Host.ID())
		})
		return MutationOutcome{Hosts: hosts, Idents: g.Identities(), Nodes: g.Nodes()}, err
	}
	hosts, nodes, renamed, warnings, err := ApplyHostUpdateWithDerivedSync(g, req.Host, req.SyncDerivedNodeIDs, guard)
	return MutationOutcome{Hosts: hosts, Idents: g.Identities(), Nodes: nodes, Renamed: renamed, Warnings: warnings}, err
}

// ApplyDeleteHost 执行带节点反向引用保护的 Host 删除纯图变换。
func ApplyDeleteHost(g inventory.Graph, id inventory.HostID) (MutationOutcome, error) {
	hosts, _, err := invresolve.RemoveProtectedAsset(g.Hosts(), "host", id.String(), func(h inventory.Host) bool {
		return h.ID().Equal(id)
	}, func() (bool, []inventory.AssetReference) { return g.CanDeleteHost(id) })
	return MutationOutcome{Hosts: hosts, Idents: g.Identities(), Nodes: g.Nodes()}, err
}

// ApplyIdentityMutation 执行新建或更新 Identity（含可选派生 NodeID 联动同步与旧凭据候选收集）的纯图变换。
func ApplyIdentityMutation(g inventory.Graph, req IdentityMutationRequest, upd bool, guard GuardInput) (MutationOutcome, error) {
	if !upd {
		idents, _, err := invresolve.UpsertAsset(g.Identities(), req.Identity, false, "identity", req.Identity.ID().String(), func(i inventory.Identity) bool {
			return i.ID().Equal(req.Identity.ID())
		})
		return MutationOutcome{Hosts: g.Hosts(), Idents: idents, Nodes: g.Nodes()}, err
	}
	idents, nodes, oldRefs, renamed, warnings, err := ApplyIdentityUpdateWithDerivedSync(g, req.Identity, req.SyncDerivedNodeIDs, guard)
	return MutationOutcome{Hosts: g.Hosts(), Idents: idents, Nodes: nodes, OldRefs: oldRefs, Renamed: renamed, Warnings: warnings}, err
}

// ApplyDeleteIdentity 执行带节点反向引用保护与旧凭据候选收集的 Identity 删除纯图变换。
func ApplyDeleteIdentity(g inventory.Graph, id inventory.IdentityID) (MutationOutcome, error) {
	idents, _, err := invresolve.RemoveProtectedAsset(g.Identities(), "identity", id.String(), func(i inventory.Identity) bool {
		return i.ID().Equal(id)
	}, func() (bool, []inventory.AssetReference) { return g.CanDeleteIdentity(id) })
	oldRefs := invresolve.SecretRefsIf(err == nil, func() []secret.Ref { return invresolve.SecretRefsForIdentity(g, id) })
	return MutationOutcome{Hosts: g.Hosts(), Idents: idents, Nodes: g.Nodes(), OldRefs: oldRefs}, err
}

// ApplyNodeMutation 执行新建或更新 Node（含在途租约冲突检查、移除别名级联与旧提权凭据收集）的纯图变换。
func ApplyNodeMutation(g inventory.Graph, req NodeMutationRequest, upd bool, guard GuardInput) (MutationOutcome, error) {
	if !upd {
		if err := CheckActiveEnrollConflict(guard.ActiveEnrollNodes, req.Node.ID()); err != nil {
			return MutationOutcome{}, err
		}
		nodes, _, err := invresolve.UpsertAsset(g.Nodes(), req.Node, false, "node", req.Node.ID().String(), func(n inventory.Node) bool {
			return n.ID().Equal(req.Node.ID())
		})
		return MutationOutcome{Hosts: g.Hosts(), Idents: g.Identities(), Nodes: nodes}, err
	}
	nodes, prev, err := ApplyUpdateNodeWithAliasCascade(g, req.Node, req.CascadeRemovedAliasRefs, guard)
	oldRefs := invresolve.SecretRefsIf(err == nil, func() []secret.Ref { return invresolve.NodePrivSecretRefs(prev) })
	return MutationOutcome{Hosts: g.Hosts(), Idents: g.Identities(), Nodes: nodes, OldRefs: oldRefs}, err
}

// ApplyDeleteNode 执行跨命名空间代理/入站 OpenSSH/在途租约与图内反向引用保护的 Node 删除纯图变换。
func ApplyDeleteNode(g inventory.Graph, id inventory.NodeID, guard GuardInput) (MutationOutcome, error) {
	if err := CheckDeleteNodeGuards(g, id, guard); err != nil {
		return MutationOutcome{}, err
	}
	nodes, rem, err := invresolve.RemoveProtectedAsset(g.Nodes(), "node", id.String(), func(n inventory.Node) bool {
		return n.ID().Equal(id)
	}, func() (bool, []inventory.AssetReference) { return g.CanDeleteNode(id) })
	oldRefs := invresolve.SecretRefsIf(err == nil, func() []secret.Ref { return invresolve.NodePrivSecretRefs(rem) })
	return MutationOutcome{Hosts: g.Hosts(), Idents: g.Identities(), Nodes: nodes, OldRefs: oldRefs}, err
}
