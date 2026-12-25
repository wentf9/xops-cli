package invmutate

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

func ApplyBatchNodeRename(
	g inventory.Graph,
	spec BatchRenameSpec,
) ([]inventory.Node, []inventory.Profile, []NodeRenameRecord, error) {
	if len(spec.Pairs) == 0 {
		return g.Nodes(), g.Profiles(), nil, nil
	}
	pairMap, err := validateBatchRenamePairs(g, spec)
	if err != nil {
		return nil, nil, nil, err
	}
	driftMap, err := CheckGuardrailRenamePolicy(spec.Guard, spec.Pairs, spec.StrictPolicyDrift, spec.IndirectSync)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := checkBatchRenameExternalAndRefGuards(g, spec); err != nil {
		return nil, nil, nil, err
	}
	strMap, oldByStr := buildRenameStringMaps(pairMap)
	nextNodes, jumpHits, parentHits, err := rewriteGraphForBatchRename(g.Nodes(), pairMap, strMap, oldByStr, spec.KeepOldIDAsAlias, spec.CascadeReferences)
	if err != nil {
		return nil, nil, nil, err
	}
	nextProfiles, profJumpHits, err := rewriteProfilesForBatchRename(g.Profiles(), strMap, oldByStr, spec.CascadeReferences, spec.Guard)
	if err != nil {
		return nil, nil, nil, err
	}
	if affected := collectBatchRenameCascadeAndDownstreamIDs(g, spec.Pairs, jumpHits, parentHits, profJumpHits); len(affected) > 0 {
		if err := CheckAffectedNodeIDsGuard(affected, spec.Guard); err != nil {
			return nil, nil, nil, err
		}
	}
	records := buildBatchRenameRecords(spec.Pairs, spec.KeepOldIDAsAlias, jumpHits, profJumpHits, parentHits, driftMap)
	return nextNodes, nextProfiles, records, nil
}

func collectBatchRenameCascadeAndDownstreamIDs(
	g inventory.Graph,
	pairs []RenamePair,
	jumpHits, parentHits map[inventory.NodeID][]inventory.NodeID,
	profJumpHits map[inventory.NodeID][]inventory.ProfileID,
) []inventory.NodeID {
	oldIDs := make([]inventory.NodeID, len(pairs))
	for i, p := range pairs {
		oldIDs[i] = p.OldID
	}
	var seed []inventory.NodeID
	for _, ids := range jumpHits {
		seed = append(seed, ids...)
	}
	for _, ids := range parentHits {
		seed = append(seed, ids...)
	}
	var profIDs []inventory.ProfileID
	for _, pids := range profJumpHits {
		profIDs = append(profIDs, pids...)
	}
	seed = append(seed, strictlyDownstreamProxyJumpNodeIDs(g, oldIDs...)...)
	return collectAliasCascadeAffectedNodeIDs(g, seed, profIDs)
}

func buildRenameStringMaps(pairMap map[inventory.NodeID]inventory.NodeID) (map[string]inventory.NodeID, map[string]inventory.NodeID) {
	strMap := make(map[string]inventory.NodeID, len(pairMap))
	oldByStr := make(map[string]inventory.NodeID, len(pairMap))
	for oldID, newID := range pairMap {
		strMap[oldID.String()] = newID
		oldByStr[oldID.String()] = oldID
	}
	return strMap, oldByStr
}

func validateBatchRenamePairs(g inventory.Graph, spec BatchRenameSpec) (map[inventory.NodeID]inventory.NodeID, error) {
	existingByID := make(map[inventory.NodeID]bool, len(g.Nodes()))
	for _, n := range g.Nodes() {
		existingByID[n.ID()] = true
	}
	pairMap := make(map[inventory.NodeID]inventory.NodeID, len(spec.Pairs))
	newTargets := make(map[string]inventory.NodeID, len(spec.Pairs))
	for _, p := range spec.Pairs {
		if err := validateSingleRenamePair(p, existingByID, spec.Guard.ActiveEnrollNodes, pairMap, newTargets); err != nil {
			return nil, err
		}
		pairMap[p.OldID] = p.NewID
		newTargets[p.NewID.String()] = p.OldID
	}
	if err := checkBatchNameCollisions(g.Nodes(), pairMap, newTargets, spec.KeepOldIDAsAlias); err != nil {
		return nil, err
	}
	return pairMap, nil
}

func validateSingleRenamePair(
	p RenamePair,
	existingByID map[inventory.NodeID]bool,
	activeEnroll map[inventory.NodeID]bool,
	pairMap map[inventory.NodeID]inventory.NodeID,
	newTargets map[string]inventory.NodeID,
) error {
	switch {
	case !p.OldID.IsValid() || !p.NewID.IsValid():
		return domi18n.EF(invresolve.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "NodeID"))
	case p.OldID.Equal(p.NewID):
		return domi18n.EF(invresolve.ErrInvalidRequest, domi18n.KeyUCInvRenameSameID, domi18n.BoundStr("id", p.NewID.String()))
	case !existingByID[p.OldID]:
		return domi18n.WrapSentinelDetail(invresolve.ErrAssetNotFound, nil, "node "+p.OldID.String())
	}
	if err := CheckActiveEnrollConflict(activeEnroll, p.OldID, p.NewID); err != nil {
		return err
	}
	if _, dupOld := pairMap[p.OldID]; dupOld {
		return domi18n.EF(invresolve.ErrInvalidRequest, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", p.OldID.String()))
	}
	if _, dupNew := newTargets[p.NewID.String()]; dupNew {
		return domi18n.EF(invresolve.ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", p.NewID.String()))
	}
	return nil
}

func checkBatchNameCollisions(nodes []inventory.Node, pairMap map[inventory.NodeID]inventory.NodeID, newTargets map[string]inventory.NodeID, keepOldAlias bool) error {
	if keepOldAlias {
		if err := checkKeptAliasBatchCollisions(pairMap, newTargets); err != nil {
			return err
		}
	}
	for _, n := range nodes {
		if err := checkSingleNodeBatchCollision(n, pairMap, newTargets); err != nil {
			return err
		}
	}
	return nil
}

func checkKeptAliasBatchCollisions(pairMap map[inventory.NodeID]inventory.NodeID, newTargets map[string]inventory.NodeID) error {
	for oldID := range pairMap {
		if _, taken := newTargets[oldID.String()]; taken {
			return domi18n.EF(invresolve.ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", oldID.String()))
		}
	}
	return nil
}

func checkSingleNodeBatchCollision(n inventory.Node, pairMap map[inventory.NodeID]inventory.NodeID, newTargets map[string]inventory.NodeID) error {
	if _, isBeingRenamed := pairMap[n.ID()]; !isBeingRenamed {
		if _, taken := newTargets[n.ID().String()]; taken {
			return domi18n.EF(invresolve.ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", n.ID().String()))
		}
	}
	for _, a := range n.Aliases() {
		if ownerOld, taken := newTargets[a.String()]; taken && !ownerOld.Equal(n.ID()) {
			return domi18n.EF(invresolve.ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", a.String()))
		}
	}
	return nil
}

func checkBatchRenameExternalAndRefGuards(g inventory.Graph, spec BatchRenameSpec) error {
	for _, p := range spec.Pairs {
		if !spec.KeepOldIDAsAlias {
			targetNames := map[string]bool{p.OldID.String(): true}
			if err := CheckExternalNodeReferences(p.OldID, targetNames, spec.Guard.GlobalProxy); err != nil {
				return err
			}
		}
		if !spec.CascadeReferences {
			refs := filterBlockingRenameRefs(g.FindNodeReferences(p.OldID), spec.KeepOldIDAsAlias)
			if len(refs) > 0 {
				return invresolve.NewAssetReferencedError("node", p.OldID.String(), refs)
			}
		}
	}
	return nil
}

func filterBlockingRenameRefs(refs []inventory.AssetReference, keepOldAlias bool) []inventory.AssetReference {
	var blocking []inventory.AssetReference
	for _, r := range refs {
		if r.Location == inventory.AssetRefNodeParent {
			blocking = append(blocking, r)
			continue
		}
		if !keepOldAlias && r.ViaAlias == "" {
			blocking = append(blocking, r)
		}
	}
	return blocking
}

func rewriteGraphForBatchRename(
	nodes []inventory.Node,
	pairMap map[inventory.NodeID]inventory.NodeID,
	strMap, oldByStr map[string]inventory.NodeID,
	keepOldAlias, cascadeRefs bool,
) ([]inventory.Node, map[inventory.NodeID][]inventory.NodeID, map[inventory.NodeID][]inventory.NodeID, error) {
	jumpHits := make(map[inventory.NodeID][]inventory.NodeID)
	parentHits := make(map[inventory.NodeID][]inventory.NodeID)
	next := make([]inventory.Node, 0, len(nodes))
	for _, n := range nodes {
		rebuilt, err := rewriteSingleNodeForBatchRename(n, pairMap, strMap, oldByStr, keepOldAlias, cascadeRefs, jumpHits, parentHits)
		if err != nil {
			return nil, nil, nil, err
		}
		next = append(next, rebuilt)
	}
	return next, jumpHits, parentHits, nil
}

func rewriteSingleNodeForBatchRename(
	n inventory.Node,
	pairMap map[inventory.NodeID]inventory.NodeID,
	strMap, oldByStr map[string]inventory.NodeID,
	keepOldAlias, cascadeRefs bool,
	jumpHits, parentHits map[inventory.NodeID][]inventory.NodeID,
) (inventory.Node, error) {
	targetID, aliases := n.ID(), n.Aliases()
	if newID, renamed := pairMap[n.ID()]; renamed {
		var err error
		targetID = newID
		aliases, err = adjustRenamedNodeAliases(aliases, n.ID(), newID, keepOldAlias)
		if err != nil {
			return algebraic.Zero[inventory.Node](), err
		}
	}
	proxy, origin := n.Proxy(), n.Origin()
	if cascadeRefs {
		var err error
		if proxy, err = rewriteNodeProxyForRename(proxy, targetID, strMap, oldByStr, jumpHits); err != nil {
			return algebraic.Zero[inventory.Node](), err
		}
		if origin, err = rewriteNodeParentOrigin(origin, targetID, pairMap, parentHits); err != nil {
			return algebraic.Zero[inventory.Node](), err
		}
	}
	return rebuildNodeWith(n, targetID, n.HostRef(), n.IdentityRef(), aliases, proxy, origin)
}

func adjustRenamedNodeAliases(aliases []inventory.Alias, oldID, newID inventory.NodeID, keepOldAlias bool) ([]inventory.Alias, error) {
	out := make([]inventory.Alias, 0, len(aliases)+1)
	hasOld := false
	for _, a := range aliases {
		if a.String() == newID.String() {
			continue
		}
		if a.String() == oldID.String() {
			hasOld = true
		}
		out = append(out, a)
	}
	if keepOldAlias && !hasOld {
		oldAsAlias, err := inventory.ParseAlias(oldID.String())
		if err != nil {
			return nil, err
		}
		out = append(out, oldAsAlias)
	}
	return out, nil
}

func rewriteNodeProxyForRename(
	proxy option.ProxyRoute,
	ownerID inventory.NodeID,
	strMap map[string]inventory.NodeID,
	oldByStr map[string]inventory.NodeID,
	jumpHits map[inventory.NodeID][]inventory.NodeID,
) (option.ProxyRoute, error) {
	hitOlds := make(map[inventory.NodeID]bool)
	rewritten, _, err := option.RewriteProxyJumpHops(proxy, func(host string) (string, bool) {
		newID, ok := strMap[host]
		if !ok {
			return "", false
		}
		hitOlds[oldByStr[host]] = true
		return newID.String(), true
	})
	if err != nil {
		return nil, err
	}
	for oldID := range hitOlds {
		jumpHits[oldID] = append(jumpHits[oldID], ownerID)
	}
	return rewritten, nil
}

func rewriteNodeParentOrigin(
	origin inventory.NodeOrigin,
	ownerID inventory.NodeID,
	pairMap map[inventory.NodeID]inventory.NodeID,
	parentHits map[inventory.NodeID][]inventory.NodeID,
) (inventory.NodeOrigin, error) {
	adHoc, ok := origin.(*inventory.OriginAdHoc)
	if !ok {
		return origin, nil
	}
	pid, has := adHoc.ParentNode().Get()
	if !has {
		return origin, nil
	}
	newPID, renamed := pairMap[pid]
	if !renamed {
		return origin, nil
	}
	parentHits[pid] = append(parentHits[pid], ownerID)
	return inventory.NewOriginAdHoc(algebraic.Some(newPID))
}

func buildBatchRenameRecords(
	pairs []RenamePair,
	keepOldAlias bool,
	jumpHits map[inventory.NodeID][]inventory.NodeID,
	profJumpHits map[inventory.NodeID][]inventory.ProfileID,
	parentHits map[inventory.NodeID][]inventory.NodeID,
	driftMap map[inventory.NodeID][]domi18n.Message,
) []NodeRenameRecord {
	out := make([]NodeRenameRecord, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, NodeRenameRecord{
			OldID:                 p.OldID,
			NewID:                 p.NewID,
			KeptOldAlias:          keepOldAlias,
			RewrittenJumpNodes:    sortDedupNodeIDs(jumpHits[p.OldID]),
			RewrittenJumpProfiles: sortDedupProfileIDs(profJumpHits[p.OldID]),
			RewrittenParentNodes:  sortDedupNodeIDs(parentHits[p.OldID]),
			PolicyDriftWarnings:   slices.Clone(driftMap[p.OldID]),
		})
	}
	return out
}

func sortDedupNodeIDs(in []inventory.NodeID) []inventory.NodeID {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.SortFunc(out, inventory.NodeID.Compare)
	return slices.CompactFunc(out, inventory.NodeID.Equal)
}

func ApplyUpdateNodeWithAliasCascade(
	g inventory.Graph,
	updated inventory.Node,
	cascadeRemovedAliasRefs bool,
	guard GuardInput,
) ([]inventory.Node, []inventory.Profile, inventory.Node, error) {
	if err := CheckActiveEnrollConflict(guard.ActiveEnrollNodes, updated.ID()); err != nil {
		return nil, nil, algebraic.Zero[inventory.Node](), err
	}
	nodes, prev, err := invresolve.UpsertAsset(g.Nodes(), updated, true, "node", updated.ID().String(), func(n inventory.Node) bool {
		return n.ID().Equal(updated.ID())
	})
	if err != nil {
		return nil, nil, algebraic.Zero[inventory.Node](), err
	}
	if !prev.Equal(updated) {
		if downstream := strictlyDownstreamProxyJumpNodeIDs(g, prev.ID()); len(downstream) > 0 {
			if err := CheckAffectedNodeIDsGuard(downstream, guard); err != nil {
				return nil, nil, algebraic.Zero[inventory.Node](), err
			}
		}
	}
	removed := DiffRemovedAliases(prev.Aliases(), updated.Aliases())
	if len(removed) == 0 {
		return nodes, g.Profiles(), prev, nil
	}
	removedSet := make(map[string]bool, len(removed))
	for _, a := range removed {
		removedSet[a.String()] = true
	}
	if err := CheckExternalNodeReferences(updated.ID(), removedSet, guard.GlobalProxy); err != nil {
		return nil, nil, algebraic.Zero[inventory.Node](), err
	}
	aliasRefs := g.FindAliasReferences(updated.ID(), removed)
	if len(aliasRefs) == 0 {
		return nodes, g.Profiles(), prev, nil
	}
	if !cascadeRemovedAliasRefs {
		return nil, nil, algebraic.Zero[inventory.Node](), invresolve.NewAssetReferencedError("node", updated.ID().String(), aliasRefs)
	}
	rewrittenNodes, aliasNodeIDs, err := rewriteAliasHopsToCanonical(nodes, removedSet, updated.ID())
	if err != nil {
		return nil, nil, algebraic.Zero[inventory.Node](), err
	}
	rewrittenProfiles, aliasProfIDs, err := rewriteProfileAliasHopsToCanonical(g.Profiles(), removedSet, updated.ID(), guard)
	if err != nil {
		return nil, nil, algebraic.Zero[inventory.Node](), err
	}
	if affected := collectAliasCascadeAffectedNodeIDs(g, aliasNodeIDs, aliasProfIDs); len(affected) > 0 {
		if err := CheckAffectedNodeIDsGuard(affected, guard); err != nil {
			return nil, nil, algebraic.Zero[inventory.Node](), err
		}
	}
	return rewrittenNodes, rewrittenProfiles, prev, nil
}

func rewriteAliasHopsToCanonical(nodes []inventory.Node, removedSet map[string]bool, targetID inventory.NodeID) ([]inventory.Node, []inventory.NodeID, error) {
	out := make([]inventory.Node, 0, len(nodes))
	var rewrittenIDs []inventory.NodeID
	for _, n := range nodes {
		proxy, changed, err := option.RewriteProxyJumpHops(n.Proxy(), func(host string) (string, bool) {
			if removedSet[host] {
				return targetID.String(), true
			}
			return "", false
		})
		if err != nil {
			return nil, nil, err
		}
		if !changed {
			out = append(out, n)
			continue
		}
		rebuilt, err := rebuildNodeWith(n, n.ID(), n.HostRef(), n.IdentityRef(), n.Aliases(), proxy, n.Origin())
		if err != nil {
			return nil, nil, err
		}
		out = append(out, rebuilt)
		rewrittenIDs = append(rewrittenIDs, n.ID())
	}
	return out, rewrittenIDs, nil
}

func rebuildNodeWith(
	orig inventory.Node,
	id inventory.NodeID,
	hostRef inventory.HostID,
	identRef algebraic.Option[inventory.IdentityID],
	aliases []inventory.Alias,
	proxy option.ProxyRoute,
	origin inventory.NodeOrigin,
) (inventory.Node, error) {
	return inventory.NewNode(inventory.NodeSpec{
		ID:                   id,
		HostRef:              hostRef,
		IdentityRef:          identRef,
		Profiles:             orig.Profiles(),
		Aliases:              aliases,
		Tags:                 orig.Tags(),
		Proxy:                proxy,
		Execution:            orig.Execution(),
		Options:              orig.Options(),
		Privilege:            orig.Privilege(),
		PrivilegePasswordRef: orig.PrivilegePasswordRef(),
		Origin:               origin,
		SyncSource:           orig.SyncSource(),
		Description:          orig.Description(),
	})
}
