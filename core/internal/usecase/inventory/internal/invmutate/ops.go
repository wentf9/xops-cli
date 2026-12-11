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

type ProfileMutationMode uint8

const (
	ProfileMutateCreate ProfileMutationMode = iota + 1
	ProfileMutateUpdate
	ProfileMutateUpsert
)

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

func ApplyDeleteHost(g inventory.Graph, id inventory.HostID) (MutationOutcome, error) {
	hosts, _, err := invresolve.RemoveProtectedAsset(g.Hosts(), "host", id.String(), func(h inventory.Host) bool {
		return h.ID().Equal(id)
	}, func() (bool, []inventory.AssetReference) { return g.CanDeleteHost(id) })
	return MutationOutcome{Hosts: hosts, Idents: g.Identities(), Profiles: g.Profiles(), DefaultIdentity: g.DefaultIdentity(), Nodes: g.Nodes()}, err
}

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

func ApplyDeleteIdentity(g inventory.Graph, id inventory.IdentityID) (MutationOutcome, error) {
	idents, _, err := invresolve.RemoveProtectedAsset(g.Identities(), "identity", id.String(), func(i inventory.Identity) bool {
		return i.ID().Equal(id)
	}, func() (bool, []inventory.AssetReference) { return g.CanDeleteIdentity(id) })
	oldRefs := invresolve.SecretRefsIf(err == nil, func() []secret.Ref { return invresolve.SecretRefsForIdentity(g, id) })
	return MutationOutcome{Hosts: g.Hosts(), Idents: idents, Profiles: g.Profiles(), DefaultIdentity: g.DefaultIdentity(), Nodes: g.Nodes(), OldRefs: oldRefs}, err
}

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

func ApplyDeleteNode(g inventory.Graph, id inventory.NodeID, pruneOrphans bool, guard GuardInput) (MutationOutcome, error) {
	if err := CheckDeleteNodeGuards(g, id, guard); err != nil {
		return MutationOutcome{}, err
	}
	nodes, rem, err := invresolve.RemoveProtectedAsset(g.Nodes(), "node", id.String(), func(n inventory.Node) bool {
		return n.ID().Equal(id)
	}, func() (bool, []inventory.AssetReference) { return g.CanDeleteNode(id) })
	if err != nil {
		return MutationOutcome{}, err
	}
	hosts, idents, profiles, defIdent := g.Hosts(), g.Identities(), g.Profiles(), g.DefaultIdentity()
	oldRefs := invresolve.NodePrivSecretRefs(rem)
	if pruneOrphans {
		hosts, idents, oldRefs = pruneDeletedNodeOrphans(g, rem, hosts, idents, nodes, profiles, defIdent, oldRefs)
	}
	return MutationOutcome{
		Hosts: hosts, Idents: idents, Profiles: profiles, DefaultIdentity: defIdent,
		Nodes: nodes, OldRefs: invresolve.DedupSortedRefs(oldRefs),
	}, nil
}

func pruneDeletedNodeOrphans(
	g inventory.Graph,
	rem inventory.Node,
	hosts []inventory.Host,
	idents []inventory.Identity,
	nextNodes []inventory.Node,
	profiles []inventory.Profile,
	defIdent algebraic.Option[inventory.IdentityID],
	oldRefs []secret.Ref,
) ([]inventory.Host, []inventory.Identity, []secret.Ref) {
	if !anyNodeUsesHost(nextNodes, rem.HostRef()) {
		hosts = slices.DeleteFunc(hosts, func(h inventory.Host) bool { return h.ID().Equal(rem.HostRef()) })
	}
	if remIdentID, hasIdent := rem.IdentityRef().Get(); hasIdent && !isIdentityStillInUse(remIdentID, nextNodes, profiles, defIdent) {
		oldRefs = append(oldRefs, invresolve.SecretRefsForIdentity(g, remIdentID)...)
		idents = slices.DeleteFunc(idents, func(i inventory.Identity) bool { return i.ID().Equal(remIdentID) })
	}
	return hosts, idents, oldRefs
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
