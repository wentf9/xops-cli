package invmutate

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

// ProfileMutationMode 区分 Profile 的创建、更新与 Upsert 写语义。
type ProfileMutationMode uint8

const (
	ProfileMutateCreate ProfileMutationMode = iota + 1
	ProfileMutateUpdate
	ProfileMutateUpsert
)

// MutationOutcome 承载单次纯内存资产图变换的完整产出集合（含 Profiles 与 DefaultIdentity 防擦除保留、旧凭据回收候选、重命名记录与结构化警告）。
type MutationOutcome struct {
	Hosts           []inventory.Host
	Idents          []inventory.Identity
	Profiles        []inventory.Profile
	DefaultIdentity algebraic.Option[inventory.IdentityID]
	Nodes           []inventory.Node
	OldRefs         []secret.Ref
	Renamed         []NodeRenameRecord
	Warnings        []MutationWarning
}

// ApplyHostMutation 执行新建或更新 Host（含可选派生 NodeID 联动同步与 Profile.Proxy 级联）的纯图变换。
func ApplyHostMutation(g inventory.Graph, req HostMutationRequest, upd bool, guard GuardInput) (MutationOutcome, error) {
	if !upd {
		hosts, _, err := invresolve.UpsertAsset(g.Hosts(), req.Host, false, "host", req.Host.ID().String(), func(h inventory.Host) bool {
			return h.ID().Equal(req.Host.ID())
		})
		return MutationOutcome{Hosts: hosts, Idents: g.Identities(), Profiles: g.Profiles(), DefaultIdentity: g.DefaultIdentity(), Nodes: g.Nodes()}, err
	}
	hosts, profiles, nodes, renamed, warnings, err := ApplyHostUpdateWithDerivedSync(g, req.Host, req.SyncDerivedNodeIDs, guard)
	return MutationOutcome{Hosts: hosts, Idents: g.Identities(), Profiles: profiles, DefaultIdentity: g.DefaultIdentity(), Nodes: nodes, Renamed: renamed, Warnings: warnings}, err
}

// ApplyDeleteHost 执行带节点反向引用保护的 Host 删除纯图变换。
func ApplyDeleteHost(g inventory.Graph, id inventory.HostID) (MutationOutcome, error) {
	hosts, _, err := invresolve.RemoveProtectedAsset(g.Hosts(), "host", id.String(), func(h inventory.Host) bool {
		return h.ID().Equal(id)
	}, func() (bool, []inventory.AssetReference) { return g.CanDeleteHost(id) })
	return MutationOutcome{Hosts: hosts, Idents: g.Identities(), Profiles: g.Profiles(), DefaultIdentity: g.DefaultIdentity(), Nodes: g.Nodes()}, err
}

// ApplyIdentityMutation 执行新建或更新 Identity（含有效身份影响面护栏、可选派生 NodeID 联动同步与旧凭据候选收集）的纯图变换。
func ApplyIdentityMutation(g inventory.Graph, req IdentityMutationRequest, upd bool, guard GuardInput) (MutationOutcome, error) {
	if !upd {
		idents, _, err := invresolve.UpsertAsset(g.Identities(), req.Identity, false, "identity", req.Identity.ID().String(), func(i inventory.Identity) bool {
			return i.ID().Equal(req.Identity.ID())
		})
		return MutationOutcome{Hosts: g.Hosts(), Idents: idents, Profiles: g.Profiles(), DefaultIdentity: g.DefaultIdentity(), Nodes: g.Nodes()}, err
	}
	idents, profiles, nodes, oldRefs, renamed, warnings, err := ApplyIdentityUpdateWithDerivedSync(g, req.Identity, req.SyncDerivedNodeIDs, guard)
	return MutationOutcome{Hosts: g.Hosts(), Idents: idents, Profiles: profiles, DefaultIdentity: g.DefaultIdentity(), Nodes: nodes, OldRefs: oldRefs, Renamed: renamed, Warnings: warnings}, err
}

// ApplyDeleteIdentity 执行带节点/Profile/DefaultIdentity 反向引用保护与旧凭据候选收集的 Identity 删除纯图变换。
func ApplyDeleteIdentity(g inventory.Graph, id inventory.IdentityID) (MutationOutcome, error) {
	idents, _, err := invresolve.RemoveProtectedAsset(g.Identities(), "identity", id.String(), func(i inventory.Identity) bool {
		return i.ID().Equal(id)
	}, func() (bool, []inventory.AssetReference) { return g.CanDeleteIdentity(id) })
	oldRefs := invresolve.SecretRefsIf(err == nil, func() []secret.Ref { return invresolve.SecretRefsForIdentity(g, id) })
	return MutationOutcome{Hosts: g.Hosts(), Idents: idents, Profiles: g.Profiles(), DefaultIdentity: g.DefaultIdentity(), Nodes: g.Nodes(), OldRefs: oldRefs}, err
}

// ApplyProfileMutation 执行创建、更新或 Upsert Profile 的纯图变换（ADR-021 R-B4）：
//   - strict_agent / MCP 下严禁新建或修改被顶层只读 adhoc_rules 引用的 Profile；
//   - 更新既有 Profile 时对全部归属节点执行 CheckAffectedNodesMutationGuard 并收集旧 PrivilegePasswordRef 候选。
func ApplyProfileMutation(g inventory.Graph, req ProfileMutationRequest, mode ProfileMutationMode, guard GuardInput) (MutationOutcome, error) {
	pid := req.Profile.ID()
	if guard.IsStrictAgentOrMCP() && len(guard.AdHocRules.ReferencesProfile(pid)) > 0 {
		return MutationOutcome{}, domi18n.EF(gate.ErrAuthorizationDenied, domi18n.KeyUCInvAdHocRuleProfileProtected, domi18n.BoundStr("profile", pid.String()))
	}
	profiles := g.Profiles()
	idx := slices.IndexFunc(profiles, func(p inventory.Profile) bool { return p.ID().Equal(pid) })
	switch {
	case mode == ProfileMutateCreate && idx >= 0:
		return MutationOutcome{}, domi18n.EF(invresolve.ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "profile"), domi18n.BoundStr("value", pid.String()))
	case mode == ProfileMutateUpdate && idx < 0:
		return MutationOutcome{}, domi18n.EF(invresolve.ErrAssetNotFound, domi18n.KeyUCInvProfileNotFound, domi18n.BoundStr("profile", pid.String()))
	}
	var oldRefs []secret.Ref
	if idx >= 0 {
		if err := CheckAffectedNodesMutationGuard(nodesReferencingProfile(g.Nodes(), pid), guard); err != nil {
			return MutationOutcome{}, err
		}
		oldRefs = inventory.ProfilePrivSecretRefs(profiles[idx])
		profiles[idx] = req.Profile
	} else {
		profiles = append(profiles, req.Profile)
	}
	return MutationOutcome{Hosts: g.Hosts(), Idents: g.Identities(), Profiles: profiles, DefaultIdentity: g.DefaultIdentity(), Nodes: g.Nodes(), OldRefs: oldRefs}, nil
}

// ApplyDeleteProfile 执行带节点与顶层 adhoc_rules 反向引用保护及提权凭据候选收集的 Profile 删除纯图变换。
func ApplyDeleteProfile(g inventory.Graph, id inventory.ProfileID, guard GuardInput) (MutationOutcome, error) {
	profiles := g.Profiles()
	idx := slices.IndexFunc(profiles, func(p inventory.Profile) bool { return p.ID().Equal(id) })
	if idx < 0 {
		return MutationOutcome{}, domi18n.EF(invresolve.ErrAssetNotFound, domi18n.KeyUCInvProfileNotFound, domi18n.BoundStr("profile", id.String()))
	}
	rules := guard.AdHocRules
	if !rules.IsValid() {
		rules = inventory.EmptyAdHocRuleSet()
	}
	if ok, refs := g.CanDeleteProfile(id, rules); !ok {
		return MutationOutcome{}, invresolve.NewAssetReferencedError("profile", id.String(), refs)
	}
	rem := profiles[idx]
	nextProfiles := slices.Delete(profiles, idx, idx+1)
	return MutationOutcome{
		Hosts: g.Hosts(), Idents: g.Identities(), Profiles: nextProfiles, DefaultIdentity: g.DefaultIdentity(),
		Nodes: g.Nodes(), OldRefs: inventory.ProfilePrivSecretRefs(rem),
	}, nil
}

// ApplySetDefaultIdentity 执行设置或清除 inventory.default_identity 的纯图变换（ADR-021 R-B4）：
// 校验目标身份存在性，并对全部依赖 DefaultIdentity 兜底的节点执行 CheckAffectedNodesMutationGuard。
func ApplySetDefaultIdentity(g inventory.Graph, nextDef algebraic.Option[inventory.IdentityID], guard GuardInput) (MutationOutcome, error) {
	if id, has := nextDef.Get(); has {
		if !slices.ContainsFunc(g.Identities(), func(i inventory.Identity) bool { return i.ID().Equal(id) }) {
			return MutationOutcome{}, domi18n.WrapSentinel(invresolve.ErrAssetNotFound,
				domi18n.WrapSentinelDetail(inventory.ErrMissingAssetRef, nil, "identity "+id.String()))
		}
	}
	if !algebraic.EqualOption(g.DefaultIdentity(), nextDef) {
		if err := CheckAffectedNodesMutationGuard(nodesUsingDefaultIdentity(g), guard); err != nil {
			return MutationOutcome{}, err
		}
	}
	return MutationOutcome{Hosts: g.Hosts(), Idents: g.Identities(), Profiles: g.Profiles(), DefaultIdentity: nextDef, Nodes: g.Nodes()}, nil
}

// ApplyNodeMutation 执行新建或更新 Node（含在途租约冲突检查、移除别名级联含 Profile.Proxy 与旧提权凭据收集）的纯图变换。
func ApplyNodeMutation(g inventory.Graph, req NodeMutationRequest, upd bool, guard GuardInput) (MutationOutcome, error) {
	if !upd {
		if err := CheckActiveEnrollConflict(guard.ActiveEnrollNodes, req.Node.ID()); err != nil {
			return MutationOutcome{}, err
		}
		nodes, _, err := invresolve.UpsertAsset(g.Nodes(), req.Node, false, "node", req.Node.ID().String(), func(n inventory.Node) bool {
			return n.ID().Equal(req.Node.ID())
		})
		return MutationOutcome{Hosts: g.Hosts(), Idents: g.Identities(), Profiles: g.Profiles(), DefaultIdentity: g.DefaultIdentity(), Nodes: nodes}, err
	}
	nodes, profiles, prev, err := ApplyUpdateNodeWithAliasCascade(g, req.Node, req.CascadeRemovedAliasRefs, guard)
	oldRefs := invresolve.SecretRefsIf(err == nil, func() []secret.Ref { return invresolve.NodePrivSecretRefs(prev) })
	return MutationOutcome{Hosts: g.Hosts(), Idents: g.Identities(), Profiles: profiles, DefaultIdentity: g.DefaultIdentity(), Nodes: nodes, OldRefs: oldRefs}, err
}

// ApplyDeleteNode 执行全局代理/在途租约与图内反向引用（含 Profile.Proxy）保护的 Node 删除纯图变换。
func ApplyDeleteNode(g inventory.Graph, id inventory.NodeID, guard GuardInput) (MutationOutcome, error) {
	if err := CheckDeleteNodeGuards(g, id, guard); err != nil {
		return MutationOutcome{}, err
	}
	nodes, rem, err := invresolve.RemoveProtectedAsset(g.Nodes(), "node", id.String(), func(n inventory.Node) bool {
		return n.ID().Equal(id)
	}, func() (bool, []inventory.AssetReference) { return g.CanDeleteNode(id) })
	oldRefs := invresolve.SecretRefsIf(err == nil, func() []secret.Ref { return invresolve.NodePrivSecretRefs(rem) })
	return MutationOutcome{Hosts: g.Hosts(), Idents: g.Identities(), Profiles: g.Profiles(), DefaultIdentity: g.DefaultIdentity(), Nodes: nodes, OldRefs: oldRefs}, err
}

func nodesReferencingProfile(nodes []inventory.Node, pid inventory.ProfileID) []inventory.Node {
	var out []inventory.Node
	for _, n := range nodes {
		if slices.ContainsFunc(n.Profiles(), pid.Equal) {
			out = append(out, n)
		}
	}
	return out
}

func nodesUsingDefaultIdentity(g inventory.Graph) []inventory.Node {
	var out []inventory.Node
	for _, n := range g.Nodes() {
		if n.IdentityRef().IsSome() {
			continue
		}
		inheritedFromProfile := false
		for _, pid := range n.Profiles() {
			if p, ok := g.LookupProfile(pid); ok && p.IdentityRef().IsSome() {
				inheritedFromProfile = true
				break
			}
		}
		if !inheritedFromProfile {
			out = append(out, n)
		}
	}
	return out
}
