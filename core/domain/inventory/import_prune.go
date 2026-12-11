package inventory

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type syncNodeOps[N any, K comparable] struct {
	keyOf      func(N) K
	strOf      func(K) string
	originOf   func(N) (syncOriginKey, bool)
	hasSource  func(N) bool
	equal      func(N, N) bool
	remapNew   func(inc N, nodeRemap map[string]string) (N, error)
	merge      func(prev, inc N, nodeRemap map[string]string) (N, error)
	refsAvail  func(N) bool
	dropsVault func(prev, next N) bool
	emit       func(ImportEntry)
}

func runNodeSync[N any, K comparable](
	incoming []N,
	idx *syncIndex[N, K],
	live map[K]N,
	ops syncNodeOps[N, K],
) (map[K]bool, []pendingSyncOp[N, K]) {
	pairs := idx.matchBatch(incoming, ops.keyOf, ops.originOf, ops.hasSource)
	nodeRemap := make(map[string]string)
	for _, p := range pairs {
		if p.kind == syncMatchOrigin && ops.keyOf(p.inc) != ops.keyOf(p.prev) {
			nodeRemap[ops.strOf(ops.keyOf(p.inc))] = ops.strOf(ops.keyOf(p.prev))
		}
	}
	updated := make(map[K]bool)
	var pending []pendingSyncOp[N, K]
	for _, p := range pairs {
		applyNodeSyncMatch(p, live, updated, &pending, nodeRemap, ops)
	}
	return updated, pending
}

func applyNodeSyncMatch[N any, K comparable](
	p syncMatchPair[N], live map[K]N, updated map[K]bool,
	pending *[]pendingSyncOp[N, K], nodeRemap map[string]string, ops syncNodeOps[N, K],
) {
	incID := ops.strOf(ops.keyOf(p.inc))
	switch p.kind {
	case syncMatchOrigin:
		updateSyncedNode(p.prev, p.inc, live, updated, pending, nodeRemap, ops)
	case syncMatchAdd:
		addSyncedNode(p.inc, live, pending, nodeRemap, ops)
	default:
		ops.emit(ImportEntry{AssetKind: "node", AssetID: incID, Action: ImportActionConflict, Reason: syncConflictReason(p.kind)})
	}
}

func addSyncedNode[N any, K comparable](
	inc N, live map[K]N, pending *[]pendingSyncOp[N, K], nodeRemap map[string]string, ops syncNodeOps[N, K],
) {
	incID := ops.strOf(ops.keyOf(inc))
	remapped, err := ops.remapNew(inc, nodeRemap)
	if err != nil {
		ops.emit(ImportEntry{AssetKind: "node", AssetID: incID, Action: ImportActionConflict, Reason: err.Error()})
		return
	}
	k := ops.keyOf(remapped)
	if !ops.refsAvail(remapped) {
		ops.emit(ImportEntry{AssetKind: "node", AssetID: ops.strOf(k), Action: ImportActionConflict, Reason: "dangling_host_or_identity_ref"})
		return
	}
	live[k] = remapped
	*pending = append(*pending, pendingSyncOp[N, K]{key: k, isAdd: true, next: remapped})
}

func updateSyncedNode[N any, K comparable](
	prev, inc N, live map[K]N, updated map[K]bool,
	pending *[]pendingSyncOp[N, K], nodeRemap map[string]string, ops syncNodeOps[N, K],
) {
	prevKey := ops.keyOf(prev)
	prevID := ops.strOf(prevKey)
	merged, err := ops.merge(prev, inc, nodeRemap)
	if err != nil {
		ops.emit(ImportEntry{AssetKind: "node", AssetID: prevID, Action: ImportActionConflict, Reason: err.Error()})
		return
	}
	if !ops.refsAvail(merged) {
		ops.emit(ImportEntry{AssetKind: "node", AssetID: prevID, Action: ImportActionConflict, Reason: "dangling_host_or_identity_ref"})
		return
	}
	if ops.equal(merged, prev) {
		ops.emit(ImportEntry{AssetKind: "node", AssetID: prevID, Action: ImportActionUnchanged})
		return
	}
	if ops.dropsVault(prev, merged) {
		ops.emit(ImportEntry{AssetKind: "node", AssetID: prevID, Action: ImportActionConflict, Reason: "entity_has_vault_secrets"})
		return
	}
	live[prevKey] = merged
	updated[prevKey] = true
	*pending = append(*pending, pendingSyncOp[N, K]{key: prevKey, prev: prev, next: merged})
}

func rollbackPendingIfMissingHost[N any, NK, HK comparable](
	live map[NK]N,
	pending []pendingSyncOp[N, NK],
	updated map[NK]bool,
	hostOf func(N) HK,
	hasHost func(HK) bool,
) bool {
	rolled := false
	for i := range pending {
		op := &pending[i]
		if !op.rolled && !hasHost(hostOf(op.next)) {
			rollbackPendingOp(live, updated, op, "dangling_host_or_identity_ref")
			rolled = true
		}
	}
	return rolled
}

type pruneNodeInfo[K comparable] struct {
	id              K
	name            string
	aliases         []string
	jumpHops        []string
	parentNode      K
	hasParent       bool
	pruneCandidate  bool
	intrinsicReason string
}

func resolvePruneNodesFixedPoint[K comparable](nodes []pruneNodeInfo[K]) (map[K]bool, map[K]string) {
	tentative := make(map[K]bool)
	blocked := make(map[K]string)
	for _, n := range nodes {
		if !n.pruneCandidate {
			continue
		}
		if n.intrinsicReason != "" {
			blocked[n.id] = n.intrinsicReason
			continue
		}
		tentative[n.id] = true
	}
	for {
		usedHops, usedParents := collectSurvivingNodeRefs(nodes, tentative)
		if !pruneBlockPass(nodes, tentative, blocked, usedHops, usedParents) {
			return tentative, blocked
		}
	}
}

func collectSurvivingNodeRefs[K comparable](nodes []pruneNodeInfo[K], tentative map[K]bool) (map[string]bool, map[K]bool) {
	hops := make(map[string]bool)
	parents := make(map[K]bool)
	for _, n := range nodes {
		if tentative[n.id] {
			continue
		}
		for _, h := range n.jumpHops {
			hops[h] = true
		}
		if n.hasParent {
			parents[n.parentNode] = true
		}
	}
	return hops, parents
}

func pruneBlockPass[K comparable](nodes []pruneNodeInfo[K], tentative map[K]bool, blocked map[K]string, usedHops map[string]bool, usedParents map[K]bool) bool {
	changed := false
	for _, n := range nodes {
		if !tentative[n.id] {
			continue
		}
		if reason := nodeSurvivingBlocker(n, usedHops, usedParents); reason != "" {
			delete(tentative, n.id)
			blocked[n.id] = reason
			changed = true
		}
	}
	return changed
}

func nodeSurvivingBlocker[K comparable](n pruneNodeInfo[K], usedHops map[string]bool, usedParents map[K]bool) string {
	if usedHops[n.name] || slices.ContainsFunc(n.aliases, func(a string) bool { return usedHops[a] }) {
		return "referenced_by_node_proxy"
	}
	if usedParents[n.id] {
		return "referenced_by_adhoc_parent"
	}
	return ""
}

func pruneUnmatchedEntities[T any, K comparable](
	kind string, existing []T, idx *syncIndex[T, K], live map[K]T,
	keyOf func(T) K, strOf func(K) string, blockerFn func(T) string, emit func(ImportEntry),
) {
	for _, item := range existing {
		k := keyOf(item)
		if !idx.inScopeMap()[k] || idx.matchedMap()[k] {
			continue
		}
		if reason := blockerFn(item); reason != "" {
			emit(ImportEntry{AssetKind: kind, AssetID: strOf(k), Action: ImportActionConflict, Reason: reason})
			continue
		}
		delete(live, k)
		emit(ImportEntry{AssetKind: kind, AssetID: strOf(k), Action: ImportActionPrune})
	}
}

func executePhaseOneNodePrune[N any, K comparable](
	allNodes []N, infos []pruneNodeInfo[K], live map[K]N,
	keyOf func(N) K, strOf func(K) string, emit func(ImportEntry),
) map[K]bool {
	pruned, blocked := resolvePruneNodesFixedPoint(infos)
	for _, n := range allNodes {
		k := keyOf(n)
		if pruned[k] {
			delete(live, k)
			emit(ImportEntry{AssetKind: "node", AssetID: strOf(k), Action: ImportActionPrune})
		} else if reason, ok := blocked[k]; ok {
			emit(ImportEntry{AssetKind: "node", AssetID: strOf(k), Action: ImportActionConflict, Reason: reason})
		}
	}
	return pruned
}

func collectCommittedAddKeys[T any, K comparable](pending []pendingSyncOp[T, K]) map[K]bool {
	var out map[K]bool
	for i := range pending {
		if pending[i].isAdd && !pending[i].rolled {
			if out == nil {
				out = make(map[K]bool)
			}
			out[pending[i].key] = true
		}
	}
	return out
}

func collectMatchingKeys[T any, K comparable](items []T, keyOf func(T) K, match func(T) bool, cmpKey func(K, K) int) []K {
	var seen map[K]bool
	var out []K
	for _, item := range items {
		if !match(item) {
			continue
		}
		k := keyOf(item)
		if seen == nil {
			seen = make(map[K]bool)
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, cmpKey)
	return out
}

func addTrueKeys[K comparable](dst map[K]bool, sets ...map[K]bool) {
	for _, set := range sets {
		for k, ok := range set {
			if ok {
				dst[k] = true
			}
		}
	}
}

func indexByKey[T any, K comparable](items []T, extraCap int, keyOf func(T) K) map[K]T {
	out := make(map[K]T, len(items)+extraCap)
	for _, item := range items {
		out[keyOf(item)] = item
	}
	return out
}

func validateSyncScopeBase(mode ImportSyncMode, scope SyncScope, hasScope bool, bundle ImportBundle) error {
	if hasScope {
		if !scope.IsValid() {
			return ErrInvalidSyncSource
		}
		if scope.Format() != bundle.sourceFormat {
			return domi18n.EF(ErrInvalidSyncSource, domi18n.KeyCommonMismatch,
				domi18n.Str("field", "sync_scope.format"), domi18n.BoundStr("actual", scope.Format()), domi18n.BoundStr("expected", bundle.sourceFormat))
		}
	}
	if mode == ImportSyncAddOnly {
		return nil
	}
	if !hasScope {
		return domi18n.EF(ErrInvalidImportBundle, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "sync_scope"))
	}
	if len(bundle.hosts) == 0 && len(bundle.identities) == 0 && len(bundle.nodes) == 0 {
		return domi18n.EF(ErrInvalidImportBundle, domi18n.KeyInventoryEmptyImportSyncSource, domi18n.Str("mode", mode.String()))
	}
	if !bundleSourcesMatchScope(bundle, scope) {
		return ErrInvalidSyncSource
	}
	return nil
}

func dropsAnyKey[K comparable](prevSet, nextSet map[K]bool) bool {
	for k := range prevSet {
		if !nextSet[k] {
			return true
		}
	}
	return false
}

func nodeIntrinsicPruneBlocker(hasVaultPriv, isActiveEnroll bool, id string, aliases []string, gHops, pHops map[string]bool) string {
	switch {
	case hasVaultPriv:
		return "entity_has_vault_secrets"
	case isActiveEnroll:
		return "active_enroll_lease"
	case matchesNameSet(id, aliases, gHops):
		return "referenced_by_global_proxy"
	case matchesNameSet(id, aliases, pHops):
		return "referenced_by_profile_proxy"
	default:
		return ""
	}
}

func identPruneBlocker(hasVault, usedByNode, usedByProfile, isDefault bool) string {
	switch {
	case hasVault:
		return "entity_has_vault_secrets"
	case usedByNode:
		return "referenced_by_node"
	case usedByProfile:
		return "referenced_by_profile"
	case isDefault:
		return "referenced_by_default_identity"
	default:
		return ""
	}
}

func matchesNameSet(id string, aliases []string, names map[string]bool) bool {
	return len(names) > 0 && (names[id] || slices.ContainsFunc(aliases, func(a string) bool { return names[a] }))
}

func findMissingGlobalProxyHops[N any](globalHops []string, nodes []N, idOf func(N) string, aliasesOf func(N) []string) []string {
	if len(globalHops) == 0 {
		return nil
	}
	reachable := make(map[string]bool, len(nodes)*2)
	for _, n := range nodes {
		reachable[idOf(n)] = true
		for _, a := range aliasesOf(n) {
			reachable[a] = true
		}
	}
	var missing []string
	for _, h := range globalHops {
		if !reachable[h] {
			missing = append(missing, h)
		}
	}
	return missing
}
