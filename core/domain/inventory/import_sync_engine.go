package inventory

import "slices"

type syncOriginKey struct {
	format     string
	sourceKey  string
	externalID string
}

type syncMatchKind uint8

const (
	syncMatchAdd syncMatchKind = iota
	syncMatchOrigin
	syncMatchAmbiguous
	syncMatchDuplicate
	syncMatchExternalIDMismatch
	syncMatchManualConflict
	syncMatchForeignConflict
)

type syncMatchPair[T any] struct {
	inc  T
	kind syncMatchKind
	prev T
}

type pendingSyncOp[T any, K comparable] struct {
	key      K
	isAdd    bool
	prev     T
	next     T
	rolled   bool
	conflict string
}

func syncConflictReason(kind syncMatchKind) string {
	switch kind {
	case syncMatchAmbiguous:
		return "ambiguous_sync_source"
	case syncMatchDuplicate:
		return "duplicate_sync_match"
	case syncMatchExternalIDMismatch:
		return "external_id_mismatch"
	case syncMatchForeignConflict:
		return "foreign_sync_source_conflict"
	default:
		return "manual_entity_conflict"
	}
}

type syncIndex[T any, K comparable] struct {
	byID      map[K]T
	byOrigin  map[syncOriginKey]K
	ambiguous map[syncOriginKey]bool
	inScope   map[K]bool
	matched   map[K]bool
}

func newSyncIndex[T any, K comparable](
	existing []T,
	keyOf func(T) K,
	originOf func(T) (syncOriginKey, bool),
	inScopeFn func(T) bool,
) *syncIndex[T, K] {
	idx := &syncIndex[T, K]{
		byID:      make(map[K]T, len(existing)),
		byOrigin:  make(map[syncOriginKey]K, len(existing)),
		ambiguous: make(map[syncOriginKey]bool),
		inScope:   make(map[K]bool, len(existing)),
		matched:   make(map[K]bool, len(existing)),
	}
	for _, item := range existing {
		k := keyOf(item)
		idx.byID[k] = item
		if !inScopeFn(item) {
			continue
		}
		idx.inScope[k] = true
		if okKey, has := originOf(item); has {
			if _, dup := idx.byOrigin[okKey]; dup {
				idx.ambiguous[okKey] = true
			} else {
				idx.byOrigin[okKey] = k
			}
		}
	}
	return idx
}

func (idx *syncIndex[T, K]) matchBatch(
	incoming []T,
	keyOf func(T) K,
	originOf func(T) (syncOriginKey, bool),
	hasSourceFn func(T) bool,
) []syncMatchPair[T] {
	pairs := make([]syncMatchPair[T], len(incoming))
	resolved := make([]bool, len(incoming))
	for i, inc := range incoming {
		if pair, ok := idx.matchPassOne(inc, originOf); ok {
			pairs[i], resolved[i] = pair, true
		}
	}
	for i, inc := range incoming {
		if !resolved[i] {
			pairs[i] = idx.matchPassTwo(inc, keyOf(inc), hasSourceFn)
		}
	}
	return pairs
}

func (idx *syncIndex[T, K]) matchPassOne(inc T, originOf func(T) (syncOriginKey, bool)) (syncMatchPair[T], bool) {
	okKey, has := originOf(inc)
	if !has {
		return syncMatchPair[T]{}, false
	}
	if idx.ambiguous[okKey] {
		return syncMatchPair[T]{inc: inc, kind: syncMatchAmbiguous}, true
	}
	prevKey, found := idx.byOrigin[okKey]
	if !found {
		return syncMatchPair[T]{}, false
	}
	if idx.matched[prevKey] {
		return syncMatchPair[T]{inc: inc, kind: syncMatchDuplicate, prev: idx.byID[prevKey]}, true
	}
	idx.matched[prevKey] = true
	return syncMatchPair[T]{inc: inc, kind: syncMatchOrigin, prev: idx.byID[prevKey]}, true
}

func (idx *syncIndex[T, K]) matchPassTwo(inc T, k K, hasSourceFn func(T) bool) syncMatchPair[T] {
	prev, exists := idx.byID[k]
	if !exists {
		return syncMatchPair[T]{inc: inc, kind: syncMatchAdd}
	}
	if idx.inScope[k] {
		return syncMatchPair[T]{inc: inc, kind: syncMatchExternalIDMismatch, prev: prev}
	}
	if hasSourceFn(prev) {
		return syncMatchPair[T]{inc: inc, kind: syncMatchForeignConflict, prev: prev}
	}
	return syncMatchPair[T]{inc: inc, kind: syncMatchManualConflict, prev: prev}
}

func (idx *syncIndex[T, K]) matchedMap() map[K]bool { return idx.matched }

func (idx *syncIndex[T, K]) inScopeMap() map[K]bool { return idx.inScope }

func checkSyncedAliasConflict(id string, aliases []string, selfID string, idSet map[string]bool, aliasOwner map[string]string, idPrefix, aliasPrefix string) string {
	if owner, taken := aliasOwner[id]; taken && owner != selfID {
		return idPrefix + "_collides_with_alias:" + owner
	}
	for _, a := range aliases {
		if idSet[a] && a != selfID {
			return aliasPrefix + "_collides_with_" + idPrefix + ":" + a
		}
		if owner, taken := aliasOwner[a]; taken && owner != selfID {
			return aliasPrefix + "_collision:" + owner
		}
	}
	return ""
}

type syncEntityOps[T any, K comparable] struct {
	assetKind      string
	keyOf          func(T) K
	strOf          func(K) string
	originOf       func(T) (syncOriginKey, bool)
	hasSource      func(T) bool
	deferAliases   bool
	equal          func(T, T) bool
	merge          func(prev, inc T) (T, error)
	isManualShared func(K) bool
	dropsVault     func(prev, next T) bool
	emit           func(ImportEntry)
}

func runEntitySync[T any, K comparable](
	incoming []T,
	idx *syncIndex[T, K],
	live map[K]T,
	ops syncEntityOps[T, K],
) (map[K]K, map[K]bool, []pendingSyncOp[T, K]) {
	pairs := idx.matchBatch(incoming, ops.keyOf, ops.originOf, ops.hasSource)
	remap, updated := make(map[K]K), make(map[K]bool)
	var pending []pendingSyncOp[T, K]
	for _, p := range pairs {
		applyEntitySyncMatch(p, live, remap, updated, &pending, ops)
	}
	return remap, updated, pending
}

func applyEntitySyncMatch[T any, K comparable](
	p syncMatchPair[T], live map[K]T, remap map[K]K, updated map[K]bool,
	pending *[]pendingSyncOp[T, K], ops syncEntityOps[T, K],
) {
	incID := ops.strOf(ops.keyOf(p.inc))
	switch p.kind {
	case syncMatchOrigin:
		prevKey := ops.keyOf(p.prev)
		remap[ops.keyOf(p.inc)] = prevKey
		updateSyncedEntity(p.prev, prevKey, p.inc, live, updated, pending, ops)
	case syncMatchAdd:
		k := ops.keyOf(p.inc)
		live[k] = p.inc
		if ops.deferAliases {
			*pending = append(*pending, pendingSyncOp[T, K]{key: k, isAdd: true, next: p.inc})
		} else {
			ops.emit(ImportEntry{AssetKind: ops.assetKind, AssetID: incID, Action: ImportActionAdd})
		}
	default:
		ops.emit(ImportEntry{AssetKind: ops.assetKind, AssetID: incID, Action: ImportActionConflict, Reason: syncConflictReason(p.kind)})
	}
}

func updateSyncedEntity[T any, K comparable](
	prev T, prevKey K, inc T,
	live map[K]T, updated map[K]bool, pending *[]pendingSyncOp[T, K],
	ops syncEntityOps[T, K],
) {
	prevID := ops.strOf(prevKey)
	merged, err := ops.merge(prev, inc)
	if err != nil {
		ops.emit(ImportEntry{AssetKind: ops.assetKind, AssetID: prevID, Action: ImportActionConflict, Reason: err.Error()})
		return
	}
	if ops.equal(merged, prev) {
		ops.emit(ImportEntry{AssetKind: ops.assetKind, AssetID: prevID, Action: ImportActionUnchanged})
		return
	}
	if ops.isManualShared != nil && ops.isManualShared(prevKey) {
		ops.emit(ImportEntry{AssetKind: ops.assetKind, AssetID: prevID, Action: ImportActionConflict, Reason: "shared_with_manual_node"})
		return
	}
	if ops.dropsVault != nil && ops.dropsVault(prev, merged) {
		ops.emit(ImportEntry{AssetKind: ops.assetKind, AssetID: prevID, Action: ImportActionConflict, Reason: "entity_has_vault_secrets"})
		return
	}
	live[prevKey] = merged
	updated[prevKey] = true
	if ops.deferAliases {
		*pending = append(*pending, pendingSyncOp[T, K]{key: prevKey, prev: prev, next: merged})
	} else {
		ops.emit(ImportEntry{AssetKind: ops.assetKind, AssetID: prevID, Action: ImportActionUpdate})
	}
}

func resolveFinalAliasesExcluding[T any, K comparable](
	live map[K]T,
	excluded map[K]bool,
	pending []pendingSyncOp[T, K],
	updated map[K]bool,
	strOf func(K) string,
	aliasesOf func(T) []string,
	idPrefix, aliasPrefix string,
) bool {
	if len(pending) == 0 {
		return false
	}
	rolledAny := false
	for aliasResolvePass(live, excluded, pending, updated, strOf, aliasesOf, idPrefix, aliasPrefix) {
		rolledAny = true
	}
	return rolledAny
}

func seedAnchoredAliases[T any, K comparable](
	live map[K]T,
	excluded map[K]bool,
	pending []pendingSyncOp[T, K],
	strOf func(K) string,
	aliasesOf func(T) []string,
) (map[string]bool, map[string]string) {
	active := make(map[K]bool, len(pending))
	for i := range pending {
		if !pending[i].rolled {
			active[pending[i].key] = true
		}
	}
	idSet, aliasOwner := make(map[string]bool, len(live)), make(map[string]string, len(live))
	for k, item := range live {
		if !active[k] && !excluded[k] {
			registerEntityAliases(strOf(k), aliasesOf(item), idSet, aliasOwner)
		}
	}
	return idSet, aliasOwner
}

func aliasResolvePass[T any, K comparable](
	live map[K]T, excluded map[K]bool, pending []pendingSyncOp[T, K], updated map[K]bool,
	strOf func(K) string, aliasesOf func(T) []string, idPrefix, aliasPrefix string,
) bool {
	idSet, aliasOwner := seedAnchoredAliases(live, excluded, pending, strOf, aliasesOf)
	for _, wantAdd := range [2]bool{false, true} {
		for i := range pending {
			op := &pending[i]
			if op.rolled || op.isAdd != wantAdd {
				continue
			}
			id := strOf(op.key)
			if reason := checkSyncedAliasConflict(id, aliasesOf(op.next), "", idSet, aliasOwner, idPrefix, aliasPrefix); reason != "" {
				rollbackPendingOp(live, updated, op, reason)
				return true
			}
			registerEntityAliases(id, aliasesOf(op.next), idSet, aliasOwner)
		}
	}
	return false
}

func rollbackPendingOp[T any, K comparable](live map[K]T, updated map[K]bool, op *pendingSyncOp[T, K], reason string) {
	op.rolled = true
	op.conflict = reason
	if op.isAdd {
		delete(live, op.key)
	} else {
		live[op.key] = op.prev
		delete(updated, op.key)
	}
}

func emitPendingSyncOps[T any, K comparable](kind string, pending []pendingSyncOp[T, K], strOf func(K) string, emit func(ImportEntry)) {
	for i := range pending {
		op := &pending[i]
		id := strOf(op.key)
		switch {
		case op.rolled:
			emit(ImportEntry{AssetKind: kind, AssetID: id, Action: ImportActionConflict, Reason: op.conflict})
		case op.isAdd:
			emit(ImportEntry{AssetKind: kind, AssetID: id, Action: ImportActionAdd})
		default:
			emit(ImportEntry{AssetKind: kind, AssetID: id, Action: ImportActionUpdate})
		}
	}
}

func mapValuesSorted[K comparable, V any](m map[K]V, cmpFn func(V, V) int) []V {
	if len(m) == 0 {
		return nil
	}
	out := make([]V, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	slices.SortFunc(out, cmpFn)
	return out
}
