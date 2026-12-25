package invmutate

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

func ApplyManagedNodeBundleWithRename(
	g inventory.Graph,
	req invresolve.UpsertManagedNodeBundleRequest,
	guard GuardInput,
) ([]inventory.Host, []inventory.Identity, []inventory.Profile, []inventory.Node, []secret.Ref, []NodeRenameRecord, []MutationWarning, error) {
	if err := invresolve.ValidateManagedNodeBundle(req.Host, req.Identity, req.Node); err != nil {
		return nil, nil, nil, nil, nil, nil, nil, err
	}
	if req.AllowBindExistingHost && !req.CreateOnly {
		return nil, nil, nil, nil, nil, nil, nil, domi18n.EF(invresolve.ErrInvalidRequest,
			domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "AllowBindExistingHost"))
	}
	var forkErr error
	req, forkErr = invresolve.ResolveBundleSharedRefFork(g, req)
	if forkErr != nil {
		return nil, nil, nil, nil, nil, nil, nil, forkErr
	}
	if req.CreateOnly {
		if req.RenameFrom.IsSome() {
			return nil, nil, nil, nil, nil, nil, nil, domi18n.EF(invresolve.ErrInvalidRequest,
				domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "CreateOnly"), domi18n.Str("second", "RenameFrom"))
		}
		return applyBundleInPlaceCAS(g, req, req.Node, nil, guard)
	}
	renameFrom, hasRename, nextNode, warnings, err := resolveBundleRenameTarget(g, req)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, nil, err
	}
	if !hasRename {
		return applyBundleInPlaceCAS(g, req, nextNode, warnings, guard)
	}
	return applyBundleRenameCAS(g, req, renameFrom, nextNode, guard)
}

func checkBundleCreateOnlyEntities(g inventory.Graph, req invresolve.UpsertManagedNodeBundleRequest) error {
	if err := checkBundleCreateOnlyNodeCollision(g.Nodes(), req.Node); err != nil {
		return err
	}
	if err := checkBundleCreateOnlyHostCollision(g, req.Host, req.AllowBindExistingHost); err != nil {
		return err
	}
	return checkBundleCreateOnlyIdentityCollision(g.Identities(), req.Identity)
}

func checkBundleCreateOnlyNodeCollision(nodes []inventory.Node, nextNode inventory.Node) error {
	used := invresolve.IndexManagedNames(nodes)
	if used[nextNode.ID().String()] {
		return domi18n.EF(invresolve.ErrAssetAlreadyExists,
			domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", nextNode.ID().String()))
	}
	for _, a := range nextNode.Aliases() {
		if used[a.String()] {
			return domi18n.EF(invresolve.ErrAssetAlreadyExists,
				domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", a.String()))
		}
	}
	return nil
}

func checkBundleCreateOnlyHostCollision(g inventory.Graph, nextHost inventory.Host, allowBindExisting bool) error {
	targetID := nextHost.ID()
	usedOther := make(map[string]bool, len(g.Hosts())*2)
	for _, h := range g.Hosts() {
		if h.ID().Equal(targetID) {
			if !allowBindExisting || anyNodeUsesHost(g.Nodes(), targetID) {
				return domi18n.EF(invresolve.ErrAssetAlreadyExists,
					domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "host"), domi18n.BoundStr("value", targetID.String()))
			}
			continue
		}
		usedOther[h.ID().String()] = true
		for _, a := range h.Aliases() {
			usedOther[a.String()] = true
		}
	}
	if usedOther[targetID.String()] {
		return domi18n.EF(invresolve.ErrAssetAlreadyExists,
			domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "host"), domi18n.BoundStr("value", targetID.String()))
	}
	for _, a := range nextHost.Aliases() {
		if usedOther[a.String()] {
			return domi18n.EF(invresolve.ErrAssetAlreadyExists,
				domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "host"), domi18n.BoundStr("value", a.String()))
		}
	}
	return nil
}

func checkBundleCreateOnlyIdentityCollision(idents []inventory.Identity, nextIdentOpt algebraic.Option[inventory.Identity]) error {
	nextIdent, hasIdent := nextIdentOpt.Get()
	if !hasIdent {
		return nil
	}
	if slices.ContainsFunc(idents, func(i inventory.Identity) bool { return i.ID().Equal(nextIdent.ID()) }) {
		return domi18n.EF(invresolve.ErrAssetAlreadyExists,
			domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "identity"), domi18n.BoundStr("value", nextIdent.ID().String()))
	}
	return nil
}

func applyBundleInPlaceCAS(
	g inventory.Graph,
	req invresolve.UpsertManagedNodeBundleRequest,
	nextNode inventory.Node,
	warnings []MutationWarning,
	guard GuardInput,
) ([]inventory.Host, []inventory.Identity, []inventory.Profile, []inventory.Node, []secret.Ref, []NodeRenameRecord, []MutationWarning, error) {
	if req.CreateOnly {
		if err := checkBundleCreateOnlyEntities(g, req); err != nil {
			return nil, nil, nil, nil, nil, nil, nil, err
		}
	}
	if err := CheckActiveEnrollConflict(guard.ActiveEnrollNodes, nextNode.ID()); err != nil {
		return nil, nil, nil, nil, nil, nil, nil, err
	}
	if err := checkBundleSharedAffectedNodes(g, req.Host, req.Identity, nextNode.ID(), req.SharedRefPolicy, guard); err != nil {
		return nil, nil, nil, nil, nil, nil, nil, err
	}
	prevNode, existed := findNode(g.Nodes(), nextNode.ID())
	if !existed {
		hosts, idents, nodes, refs, aErr := invresolve.ApplyManagedNodeBundle(g, req.Host, req.Identity, nextNode)
		if req.CreateOnly {
			refs = nil
		}
		return hosts, idents, g.Profiles(), nodes, refs, nil, warnings, aErr
	}
	if mutates, mErr := bundleMutatesExistingSelf(g, prevNode, nextNode, req.Host, req.Identity); mErr != nil {
		return nil, nil, nil, nil, nil, nil, nil, mErr
	} else if mutates {
		if downstream := strictlyDownstreamProxyJumpNodeIDs(g, prevNode.ID()); len(downstream) > 0 {
			if err := CheckAffectedNodeIDsGuard(downstream, guard); err != nil {
				return nil, nil, nil, nil, nil, nil, nil, err
			}
		}
	}
	nodes := g.Nodes()
	replaceNodeByID(nodes, nextNode)
	nodes, profiles, _, _, err := cascadeRemovedAliasesOnBundleRename(g, nodes, g.Profiles(), prevNode, nextNode, req.CascadeReferences, guard)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, nil, err
	}
	hosts, idents, oldRefs := mergeBundleEntitiesAndPruneOrphans(g, prevNode, req.Host, req.Identity, nodes, profiles, req.PruneOrphanedEntities)
	return hosts, idents, profiles, nodes, oldRefs, nil, warnings, nil
}

func bundleMutatesExistingSelf(
	g inventory.Graph,
	prevNode, nextNode inventory.Node,
	nextHost inventory.Host,
	nextIdentOpt algebraic.Option[inventory.Identity],
) (bool, error) {
	if !prevNode.Equal(nextNode) {
		return true, nil
	}
	if idx := slices.IndexFunc(g.Hosts(), func(h inventory.Host) bool { return h.ID().Equal(nextHost.ID()) }); idx >= 0 {
		same, err := sameCanonicalPayload(g.Hosts()[idx], nextHost)
		if err != nil || !same {
			return !same, err
		}
	}
	if nextIdent, has := nextIdentOpt.Get(); has {
		if idx := slices.IndexFunc(g.Identities(), func(i inventory.Identity) bool { return i.ID().Equal(nextIdent.ID()) }); idx >= 0 {
			same, err := sameCanonicalPayload(g.Identities()[idx], nextIdent)
			if err != nil || !same {
				return !same, err
			}
		}
	}
	return false, nil
}

func resolveBundleRenameTarget(
	g inventory.Graph,
	req invresolve.UpsertManagedNodeBundleRequest,
) (inventory.NodeID, bool, inventory.Node, []MutationWarning, error) {
	if from, ok := req.RenameFrom.Get(); ok {
		if !from.IsValid() {
			return algebraic.Zero[inventory.NodeID](), false, algebraic.Zero[inventory.Node](), nil,
				domi18n.EF(invresolve.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RenameFrom"))
		}
		if !from.Equal(req.Node.ID()) {
			return from, true, req.Node, nil, nil
		}
		if _, found := findNode(g.Nodes(), from); !found {
			return algebraic.Zero[inventory.NodeID](), false, algebraic.Zero[inventory.Node](), nil,
				domi18n.WrapSentinelDetail(invresolve.ErrAssetNotFound, nil, "node "+from.String())
		}
	}
	prevNode, found := findNode(g.Nodes(), req.Node.ID())
	if !found {
		return algebraic.Zero[inventory.NodeID](), false, req.Node, nil, nil
	}
	oldHost, oldUser, nextUser, okUsers := resolveBundleCompareUsers(g, prevNode, req)
	if !okUsers {
		return algebraic.Zero[inventory.NodeID](), false, req.Node, nil, nil
	}
	syncedID, canSync := inventory.DeriveSyncedNodeID(prevNode.ID(), oldUser, oldHost.Endpoint(), nextUser, req.Host.Endpoint())
	if req.SyncDerivedID && canSync {
		filteredAliases := excludeAliasMatchingID(req.Node.Aliases(), syncedID)
		rebuilt, err := rebuildNodeWith(req.Node, syncedID, req.Node.HostRef(), req.Node.IdentityRef(), filteredAliases, req.Node.Proxy(), req.Node.Origin())
		if err != nil {
			return algebraic.Zero[inventory.NodeID](), false, algebraic.Zero[inventory.Node](), nil, err
		}
		return prevNode.ID(), true, rebuilt, nil, nil
	}
	warnings := collectBundleStaleIDWarnings(prevNode.ID(), oldHost.Endpoint(), req.Host.Endpoint(), oldUser, nextUser, syncedID, canSync)
	return algebraic.Zero[inventory.NodeID](), false, req.Node, warnings, nil
}

func collectBundleStaleIDWarnings(
	nodeID inventory.NodeID,
	oldEP, nextEP netaddr.Endpoint,
	oldUser, nextUser option.Username,
	syncedID inventory.NodeID,
	canSync bool,
) []MutationWarning {
	if canSync {
		return []MutationWarning{newStaleNodeIDWarning(nodeID, syncedID.String(), nextEP.String())}
	}
	if !oldEP.Equal(nextEP) || !oldUser.Equal(nextUser) {
		if _, mm := inventory.DetectNodeIDEndpointMismatch(nodeID, nextUser, nextEP); mm {
			return []MutationWarning{newStaleNodeIDWarning(nodeID, "", nextEP.String())}
		}
	}
	return nil
}

func resolveBundleCompareUsers(g inventory.Graph, prevNode inventory.Node, req invresolve.UpsertManagedNodeBundleRequest) (inventory.Host, option.Username, option.Username, bool) {
	hostMap, identMap := indexHosts(g.Hosts()), indexIdentities(g.Identities())
	oldHost, okH := hostMap[prevNode.HostRef()]
	oldIdentID, okOldI := g.EffectiveNodeIdentity(prevNode)
	oldIdent, okOldFound := identMap[oldIdentID]
	if !okH || !okOldI || !okOldFound {
		return algebraic.Zero[inventory.Host](), algebraic.Zero[option.Username](), algebraic.Zero[option.Username](), false
	}
	if nextIdent, hasNext := req.Identity.Get(); hasNext {
		return oldHost, oldIdent.User(), nextIdent.User(), true
	}
	if effNextID, okNext := g.EffectiveNodeIdentity(req.Node); okNext {
		if nextIdent, found := identMap[effNextID]; found {
			return oldHost, oldIdent.User(), nextIdent.User(), true
		}
	}
	return algebraic.Zero[inventory.Host](), algebraic.Zero[option.Username](), algebraic.Zero[option.Username](), false
}

func excludeAliasMatchingID(aliases []inventory.Alias, id inventory.NodeID) []inventory.Alias {
	if len(aliases) == 0 {
		return nil
	}
	out := make([]inventory.Alias, 0, len(aliases))
	for _, a := range aliases {
		if a.String() != id.String() {
			out = append(out, a)
		}
	}
	return out
}

func applyBundleRenameCAS(
	g inventory.Graph,
	req invresolve.UpsertManagedNodeBundleRequest,
	oldID inventory.NodeID,
	nextNode inventory.Node,
	guard GuardInput,
) ([]inventory.Host, []inventory.Identity, []inventory.Profile, []inventory.Node, []secret.Ref, []NodeRenameRecord, []MutationWarning, error) {
	prevNode, found := findNode(g.Nodes(), oldID)
	if !found {
		return nil, nil, nil, nil, nil, nil, nil, domi18n.WrapSentinelDetail(invresolve.ErrAssetNotFound, nil, "node "+oldID.String())
	}
	if err := checkBundleSharedAffectedNodes(g, req.Host, req.Identity, oldID, req.SharedRefPolicy, guard); err != nil {
		return nil, nil, nil, nil, nil, nil, nil, err
	}
	renamedNodes, renamedProfiles, records, err := ApplyBatchNodeRename(g, BatchRenameSpec{
		Pairs:             []RenamePair{{OldID: oldID, NewID: nextNode.ID()}},
		KeepOldIDAsAlias:  req.KeepOldIDAsAlias,
		CascadeReferences: req.CascadeReferences,
		StrictPolicyDrift: req.StrictPolicyDrift,
		Guard:             guard,
	})
	if err != nil {
		return nil, nil, nil, nil, nil, nil, nil, err
	}
	finalAliases, err := adjustRenamedNodeAliases(nextNode.Aliases(), oldID, nextNode.ID(), req.KeepOldIDAsAlias)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, nil, err
	}
	finalNode, err := rebuildNodeWith(nextNode, nextNode.ID(), req.Host.ID(), nextNode.IdentityRef(), finalAliases, nextNode.Proxy(), nextNode.Origin())
	if err != nil {
		return nil, nil, nil, nil, nil, nil, nil, err
	}
	replaceNodeByID(renamedNodes, finalNode)
	var aliasJumpNodes []inventory.NodeID
	var aliasJumpProfiles []inventory.ProfileID
	renamedNodes, renamedProfiles, aliasJumpNodes, aliasJumpProfiles, err = cascadeRemovedAliasesOnBundleRename(g, renamedNodes, renamedProfiles, prevNode, finalNode, req.CascadeReferences, guard)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, nil, err
	}
	if len(records) == 1 && (len(aliasJumpNodes) > 0 || len(aliasJumpProfiles) > 0) {
		records[0].RewrittenJumpNodes = sortDedupNodeIDs(append(records[0].RewrittenJumpNodes, aliasJumpNodes...))
		records[0].RewrittenJumpProfiles = sortDedupProfileIDs(append(records[0].RewrittenJumpProfiles, aliasJumpProfiles...))
	}
	hosts, idents, oldRefs := mergeBundleEntitiesAndPruneOrphans(g, prevNode, req.Host, req.Identity, renamedNodes, renamedProfiles, req.PruneOrphanedEntities)
	return hosts, idents, renamedProfiles, renamedNodes, oldRefs, records, nil, nil
}

func replaceNodeByID(nodes []inventory.Node, target inventory.Node) {
	for i, n := range nodes {
		if n.ID().Equal(target.ID()) {
			nodes[i] = target
			return
		}
	}
}

func cascadeRemovedAliasesOnBundleRename(
	g inventory.Graph,
	nodes []inventory.Node,
	profiles []inventory.Profile,
	prevNode, finalNode inventory.Node,
	cascadeRefs bool,
	guard GuardInput,
) ([]inventory.Node, []inventory.Profile, []inventory.NodeID, []inventory.ProfileID, error) {
	removed := excludeAliasMatchingID(DiffRemovedAliases(prevNode.Aliases(), finalNode.Aliases()), finalNode.ID())
	if len(removed) == 0 {
		return nodes, profiles, nil, nil, nil
	}
	removedSet := make(map[string]bool, len(removed))
	for _, a := range removed {
		removedSet[a.String()] = true
	}
	if err := CheckExternalNodeReferences(finalNode.ID(), removedSet, guard.GlobalProxy); err != nil {
		return nil, nil, nil, nil, err
	}
	aliasRefs := g.FindAliasReferences(prevNode.ID(), removed)
	if len(aliasRefs) == 0 {
		return nodes, profiles, nil, nil, nil
	}
	if !cascadeRefs {
		return nil, nil, nil, nil, invresolve.NewAssetReferencedError("node", prevNode.ID().String(), aliasRefs)
	}
	nextNodes, aliasNodeIDs, err := rewriteAliasHopsToCanonical(nodes, removedSet, finalNode.ID())
	if err != nil {
		return nil, nil, nil, nil, err
	}
	nextProfiles, aliasProfIDs, err := rewriteProfileAliasHopsToCanonical(profiles, removedSet, finalNode.ID(), guard)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if affected := collectAliasCascadeAffectedNodeIDs(g, aliasNodeIDs, aliasProfIDs); len(affected) > 0 {
		if err := CheckAffectedNodeIDsGuard(affected, guard); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	return nextNodes, nextProfiles, aliasNodeIDs, aliasProfIDs, nil
}

func mergeBundleEntitiesAndPruneOrphans(
	g inventory.Graph,
	prevNode inventory.Node,
	nextHost inventory.Host,
	nextIdentOpt algebraic.Option[inventory.Identity],
	nextNodes []inventory.Node,
	nextProfiles []inventory.Profile,
	pruneOrphans bool,
) ([]inventory.Host, []inventory.Identity, []secret.Ref) {
	hosts := upsertOrAppendHost(g.Hosts(), nextHost)
	idents := g.Identities()
	var oldRefs []secret.Ref
	oldRefs = append(oldRefs, invresolve.NodePrivSecretRefs(prevNode)...)
	nextIdent, hasNextIdent := nextIdentOpt.Get()
	if hasNextIdent {
		var replacedIdent bool
		idents, replacedIdent = upsertOrAppendIdentity(idents, nextIdent)
		if replacedIdent {
			oldRefs = append(oldRefs, invresolve.SecretRefsForIdentity(g, nextIdent.ID())...)
		}
	}
	if pruneOrphans && !prevNode.HostRef().Equal(nextHost.ID()) && !anyNodeUsesHost(nextNodes, prevNode.HostRef()) {
		hosts = slices.DeleteFunc(hosts, func(h inventory.Host) bool { return h.ID().Equal(prevNode.HostRef()) })
	}
	if prevIdentID, hadPrevIdent := prevNode.IdentityRef().Get(); pruneOrphans && hadPrevIdent &&
		(!hasNextIdent || !prevIdentID.Equal(nextIdent.ID())) &&
		!isIdentityStillInUse(prevIdentID, nextNodes, nextProfiles, g.DefaultIdentity()) {
		oldRefs = append(oldRefs, invresolve.SecretRefsForIdentity(g, prevIdentID)...)
		idents = slices.DeleteFunc(idents, func(i inventory.Identity) bool { return i.ID().Equal(prevIdentID) })
	}
	return hosts, idents, invresolve.DedupSortedRefs(oldRefs)
}

func upsertOrAppendHost(items []inventory.Host, h inventory.Host) []inventory.Host {
	if idx := slices.IndexFunc(items, func(x inventory.Host) bool { return x.ID().Equal(h.ID()) }); idx >= 0 {
		items[idx] = h
		return items
	}
	return append(items, h)
}

func upsertOrAppendIdentity(items []inventory.Identity, id inventory.Identity) ([]inventory.Identity, bool) {
	if idx := slices.IndexFunc(items, func(x inventory.Identity) bool { return x.ID().Equal(id.ID()) }); idx >= 0 {
		items[idx] = id
		return items, true
	}
	return append(items, id), false
}

func anyNodeUsesHost(nodes []inventory.Node, id inventory.HostID) bool {
	return slices.ContainsFunc(nodes, func(n inventory.Node) bool { return n.HostRef().Equal(id) })
}

func isIdentityStillInUse(
	id inventory.IdentityID,
	nodes []inventory.Node,
	profiles []inventory.Profile,
	defaultIdent algebraic.Option[inventory.IdentityID],
) bool {
	if defID, hasDef := defaultIdent.Get(); hasDef && defID.Equal(id) {
		return true
	}
	profMap := make(map[inventory.ProfileID]inventory.Profile, len(profiles))
	for _, p := range profiles {
		profMap[p.ID()] = p
		if pid, has := p.IdentityRef().Get(); has && pid.Equal(id) {
			return true
		}
	}
	for _, n := range nodes {
		if nid, has := n.IdentityRef().Get(); has && nid.Equal(id) {
			return true
		}
		if effID, ok := effectiveNodeIdentityFromParts(n, profMap, defaultIdent); ok && effID.Equal(id) {
			return true
		}
	}
	return false
}

func effectiveNodeIdentityFromParts(
	n inventory.Node,
	profMap map[inventory.ProfileID]inventory.Profile,
	defaultIdent algebraic.Option[inventory.IdentityID],
) (inventory.IdentityID, bool) {
	if iid, ok := n.IdentityRef().Get(); ok {
		return iid, true
	}
	for _, pid := range n.Profiles() {
		if p, ok := profMap[pid]; ok {
			if iid, has := p.IdentityRef().Get(); has {
				return iid, true
			}
		}
	}
	return defaultIdent.Get()
}

func checkBundleSharedAffectedNodes(
	g inventory.Graph,
	nextHost inventory.Host,
	nextIdentOpt algebraic.Option[inventory.Identity],
	selfNodeID inventory.NodeID,
	sharedPolicy invresolve.SharedRefPolicy,
	guard GuardInput,
) error {
	affected, err := collectBundleSharedHostAffected(g, nextHost, selfNodeID)
	if err != nil {
		return err
	}
	affected, err = appendBundleSharedIdentAffected(g, nextIdentOpt, selfNodeID, guard, affected)
	if err != nil {
		return err
	}
	if err := CheckAffectedNodeIDsGuard(expandDownstreamProxyJumpNodes(g, affected), guard); err != nil {
		return err
	}
	if sharedPolicy == invresolve.SharedRefPolicyReject {
		return invresolve.CheckBundleSharedRefReject(g, nextHost, nextIdentOpt, selfNodeID)
	}
	return nil
}

func collectBundleSharedHostAffected(g inventory.Graph, nextHost inventory.Host, selfNodeID inventory.NodeID) ([]inventory.Node, error) {
	idx := slices.IndexFunc(g.Hosts(), func(h inventory.Host) bool { return h.ID().Equal(nextHost.ID()) })
	if idx < 0 {
		return nil, nil
	}
	same, err := sameCanonicalPayload(g.Hosts()[idx], nextHost)
	if err != nil || same {
		return nil, err
	}
	return appendOtherReferencingNodes(nil, nodesReferencingHost(g.Nodes(), nextHost.ID()), selfNodeID), nil
}

func appendBundleSharedIdentAffected(
	g inventory.Graph,
	nextIdentOpt algebraic.Option[inventory.Identity],
	selfNodeID inventory.NodeID,
	guard GuardInput,
	affected []inventory.Node,
) ([]inventory.Node, error) {
	nextIdent, hasIdent := nextIdentOpt.Get()
	if !hasIdent {
		return affected, nil
	}
	idx := slices.IndexFunc(g.Identities(), func(i inventory.Identity) bool { return i.ID().Equal(nextIdent.ID()) })
	if idx < 0 {
		return affected, nil
	}
	same, err := sameCanonicalPayload(g.Identities()[idx], nextIdent)
	if err != nil || same {
		return affected, err
	}
	if err := CheckIdentityAdHocProfileGuard(g, nextIdent.ID(), guard); err != nil {
		return nil, err
	}
	return appendOtherReferencingNodes(affected, nodesReferencingIdentity(g, nextIdent.ID()), selfNodeID), nil
}
