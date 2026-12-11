package inventory

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func classifyAssetSlice[T any, K comparable](
	kind string,
	existing, incoming []T,
	keyOf func(T) K,
	strOf func(K) string,
	eq func(T, T) bool,
	emit func(ImportEntry),
) map[K]bool {
	byID, avail := make(map[K]T, len(existing)), make(map[K]bool, len(existing)+len(incoming))
	for _, item := range existing {
		k := keyOf(item)
		byID[k], avail[k] = item, true
	}
	for _, item := range incoming {
		k := keyOf(item)
		avail[k] = true
		prev, exists := byID[k]
		switch {
		case !exists:
			emit(ImportEntry{AssetKind: kind, AssetID: strOf(k), Action: ImportActionAdd})
		case eq(prev, item):
			emit(ImportEntry{AssetKind: kind, AssetID: strOf(k), Action: ImportActionUnchanged})
		default:
			emit(ImportEntry{AssetKind: kind, AssetID: strOf(k), Action: ImportActionConflict, Reason: "asset_id_mismatch"})
		}
	}
	return avail
}

func classifyHostImport[T any, K comparable](
	existing, incoming []T,
	keyOf func(T) K,
	strOf func(K) string,
	aliasesOf func(T) []string,
	eq func(T, T) bool,
	emit func(ImportEntry),
) map[K]bool {
	hostMap, idStrSet := make(map[K]T, len(existing)), make(map[string]bool, len(existing))
	aliasOwner := make(map[string]string, len(existing))
	avail := make(map[K]bool, len(existing)+len(incoming))
	for _, h := range existing {
		k := keyOf(h)
		s := strOf(k)
		hostMap[k], idStrSet[s], avail[k] = h, true, true
		for _, a := range aliasesOf(h) {
			aliasOwner[a] = s
		}
	}
	for _, h := range incoming {
		k := keyOf(h)
		entry := classifyOneHost(h, keyOf, strOf, aliasesOf, eq, hostMap, idStrSet, aliasOwner)
		emit(entry)
		if entry.Action == ImportActionAdd {
			avail[k] = true
			registerEntityAliases(strOf(k), aliasesOf(h), idStrSet, aliasOwner)
		}
	}
	return avail
}

func registerEntityAliases(id string, aliases []string, idStrSet map[string]bool, aliasOwner map[string]string) {
	idStrSet[id] = true
	for _, a := range aliases {
		aliasOwner[a] = id
	}
}

func classifyOneHost[T any, K comparable](
	h T,
	keyOf func(T) K,
	strOf func(K) string,
	aliasesOf func(T) []string,
	eq func(T, T) bool,
	hostMap map[K]T,
	idStrSet map[string]bool,
	aliasOwner map[string]string,
) ImportEntry {
	k := keyOf(h)
	id := strOf(k)
	if prev, exists := hostMap[k]; exists {
		if eq(prev, h) {
			return ImportEntry{AssetKind: "host", AssetID: id, Action: ImportActionUnchanged}
		}
		return ImportEntry{AssetKind: "host", AssetID: id, Action: ImportActionConflict, Reason: "asset_id_mismatch"}
	}
	if owner, taken := aliasOwner[id]; taken {
		return ImportEntry{AssetKind: "host", AssetID: id, Action: ImportActionConflict, Reason: "host_id_collides_with_alias:" + owner}
	}
	for _, a := range aliasesOf(h) {
		if idStrSet[a] {
			return ImportEntry{AssetKind: "host", AssetID: id, Action: ImportActionConflict, Reason: "host_alias_collides_with_host_id:" + a}
		}
		if owner, taken := aliasOwner[a]; taken {
			return ImportEntry{AssetKind: "host", AssetID: id, Action: ImportActionConflict, Reason: "host_alias_collision:" + owner}
		}
	}
	return ImportEntry{AssetKind: "host", AssetID: id, Action: ImportActionAdd}
}

func classifyNodeImport[T any, K comparable](
	existing, incoming []T,
	keyOf func(T) K,
	strOf func(K) string,
	aliasesOf func(T) []string,
	refsAvail func(T) bool,
	eq func(T, T) bool,
	emit func(ImportEntry),
) []T {
	nodeMap, idStrSet := make(map[K]T, len(existing)), make(map[string]bool, len(existing))
	aliasOwner := make(map[string]string, len(existing))
	for _, n := range existing {
		k := keyOf(n)
		s := strOf(k)
		nodeMap[k], idStrSet[s] = n, true
		for _, a := range aliasesOf(n) {
			aliasOwner[a] = s
		}
	}
	merged := slices.Clone(existing)
	for _, n := range incoming {
		entry := classifyOneNode(n, keyOf, strOf, aliasesOf, refsAvail, eq, nodeMap, idStrSet, aliasOwner)
		emit(entry)
		if entry.Action == ImportActionAdd {
			registerEntityAliases(strOf(keyOf(n)), aliasesOf(n), idStrSet, aliasOwner)
			merged = append(merged, n)
		}
	}
	return merged
}

func classifyOneNode[T any, K comparable](
	n T,
	keyOf func(T) K,
	strOf func(K) string,
	aliasesOf func(T) []string,
	refsAvail func(T) bool,
	eq func(T, T) bool,
	nodeMap map[K]T,
	idStrSet map[string]bool,
	aliasOwner map[string]string,
) ImportEntry {
	k := keyOf(n)
	id := strOf(k)
	if !refsAvail(n) {
		return ImportEntry{AssetKind: "node", AssetID: id, Action: ImportActionConflict, Reason: "dangling_host_or_identity_ref"}
	}
	if prev, exists := nodeMap[k]; exists {
		if eq(prev, n) {
			return ImportEntry{AssetKind: "node", AssetID: id, Action: ImportActionUnchanged}
		}
		return ImportEntry{AssetKind: "node", AssetID: id, Action: ImportActionConflict, Reason: "node_id_mismatch"}
	}
	if owner, occupied := aliasOwner[id]; occupied {
		return ImportEntry{AssetKind: "node", AssetID: id, Action: ImportActionConflict, Reason: "node_id_collides_with_alias:" + owner}
	}
	for _, a := range aliasesOf(n) {
		if idStrSet[a] {
			return ImportEntry{AssetKind: "node", AssetID: id, Action: ImportActionConflict, Reason: "alias_collides_with_node_id:" + a}
		}
		if owner, taken := aliasOwner[a]; taken {
			return ImportEntry{AssetKind: "node", AssetID: id, Action: ImportActionConflict, Reason: "alias_collision:" + owner}
		}
	}
	return ImportEntry{AssetKind: "node", AssetID: id, Action: ImportActionAdd}
}

func appendAddedSorted[T any](existing, incoming []T, keep func(T) bool, cmpFn func(T, T) int) []T {
	out := slices.Clone(existing)
	for _, x := range incoming {
		if keep(x) {
			out = append(out, x)
		}
	}
	slices.SortFunc(out, cmpFn)
	return out
}

func validateUniqueOrdered[T comparable](
	raw []T, maxLen int, field, kind string,
	valid func(T) bool, strOf func(T) string, baseErr error,
) ([]T, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxLen {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonCountLimit, domi18n.Str("kind", kind), domi18n.Int("count", len(raw)), domi18n.Int("limit", maxLen))
	}
	seen := make(map[T]bool, len(raw))
	out := make([]T, len(raw))
	for i, item := range raw {
		if !valid(item) {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", field), domi18n.Int("index", i))
		}
		if seen[item] {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", kind), domi18n.BoundStr("value", strOf(item)))
		}
		seen[item], out[i] = true, item
	}
	return out, nil
}
