package inventory

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func validateGraphProfiles[P any, PK, IK comparable](
	raw []P,
	idents map[IK]bool,
	valid func(P) bool,
	keyOf func(P) PK,
	identOf func(P) (IK, bool),
	identStr func(IK) string,
	cmpFn func(PK, PK) int,
	invalidProfErr, dupErr, missingRefErr error,
) ([]P, map[PK]int, error) {
	profiles, _, err := indexUniqueWithDup(raw, valid, keyOf, cmpFn, invalidProfErr, dupErr)
	if err != nil {
		return nil, nil, err
	}
	idx := make(map[PK]int, len(profiles))
	for i, p := range profiles {
		if iid, ok := identOf(p); ok && !idents[iid] {
			return nil, nil, domi18n.EF(missingRefErr, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "identity"), domi18n.BoundStr("value", identStr(iid)))
		}
		idx[keyOf(p)] = i
	}
	return profiles, idx, nil
}

func validateDefaultIdentity[IK comparable](hasDef, defValid bool, defID IK, defStr string, idents map[IK]bool, invalidGraphErr, missingRefErr error) error {
	if !hasDef {
		return nil
	}
	if !defValid {
		return domi18n.EF(invalidGraphErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "default_identity"))
	}
	if !idents[defID] {
		return domi18n.EF(missingRefErr, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "identity"), domi18n.BoundStr("value", defStr))
	}
	return nil
}

func validateAdHocParentRefs[N any, K comparable](
	nodes []N,
	keyOf func(N) K,
	strOf func(K) string,
	parentOf func(N) (K, bool),
	invalidOriginErr, missingRefErr error,
) error {
	set := make(map[K]bool, len(nodes))
	for _, n := range nodes {
		set[keyOf(n)] = true
	}
	for _, n := range nodes {
		pid, has := parentOf(n)
		if !has {
			continue
		}
		id := keyOf(n)
		if pid == id {
			return domi18n.EF(invalidOriginErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "parent_node"))
		}
		if !set[pid] {
			return domi18n.EF(missingRefErr, domi18n.KeyInvNodeMissingAssetRef, domi18n.BoundStr("node", strOf(id)))
		}
	}
	return nil
}

func validateAndSortGraphNodes(
	raw []Node,
	hosts map[HostID]bool,
	idents map[IdentityID]bool,
	profileIdx map[ProfileID]int,
	effIdentOf func(Node) (IdentityID, bool),
) ([]Node, error) {
	for i, n := range raw {
		if err := validateSingleGraphNode(i, n, hosts, idents, profileIdx, effIdentOf); err != nil {
			return nil, err
		}
	}
	out := slices.Clone(raw)
	slices.SortFunc(out, func(a, b Node) int { return a.id.Compare(b.id) })
	return out, nil
}

func validateSingleGraphNode(
	idx int,
	n Node,
	hosts map[HostID]bool,
	idents map[IdentityID]bool,
	profileIdx map[ProfileID]int,
	effIdentOf func(Node) (IdentityID, bool),
) error {
	if !n.IsValid() {
		return domi18n.EF(ErrInvalidNode, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "nodes"), domi18n.Int("index", idx))
	}
	name := n.id.String()
	if !hosts[n.hostRef] {
		return domi18n.EF(ErrMissingAssetRef, domi18n.KeyInvNodeMissingAssetRef, domi18n.BoundStr("node", name))
	}
	if iid, ok := n.identityRef.Get(); ok && !idents[iid] {
		return domi18n.EF(ErrMissingAssetRef, domi18n.KeyInvNodeMissingAssetRef, domi18n.BoundStr("node", name))
	}
	for _, pid := range n.profiles {
		if _, ok := profileIdx[pid]; !ok {
			return domi18n.EF(ErrMissingAssetRef, domi18n.KeyInventoryNodeMissingProfile, domi18n.BoundStr("node", name), domi18n.BoundStr("profile", pid.String()))
		}
	}
	if effID, ok := effIdentOf(n); !ok || !idents[effID] {
		return domi18n.EF(ErrMissingAssetRef, domi18n.KeyInventoryNodeNoEffectiveIdentity, domi18n.BoundStr("node", name))
	}
	return nil
}

func collectManualSharedRefs[N, P any, H, I comparable](
	nodes []N,
	profiles []P,
	defIdent I, hasDef bool,
	inScopeFn func(N) bool,
	hostOf func(N) H,
	directIdentOf func(N) (I, bool),
	effIdentOf func(N) (I, bool),
	profIdentOf func(P) (I, bool),
) (map[H]bool, map[I]bool) {
	mh, mi := make(map[H]bool), make(map[I]bool)
	for _, n := range nodes {
		if inScopeFn(n) {
			continue
		}
		mh[hostOf(n)] = true
		if iid, ok := directIdentOf(n); ok {
			mi[iid] = true
		}
		if effID, ok := effIdentOf(n); ok {
			mi[effID] = true
		}
	}
	for _, p := range profiles {
		if iid, ok := profIdentOf(p); ok {
			mi[iid] = true
		}
	}
	if hasDef {
		mi[defIdent] = true
	}
	return mh, mi
}

func collectSurvivingHostAndIdentRefs[N, P any, NK, H, I comparable](
	nodes map[NK]N,
	profiles []P,
	hostOf func(N) H,
	directIdentOf func(N) (I, bool),
	profIdentOf func(P) (I, bool),
) (map[H]bool, map[I]bool, map[I]bool) {
	usedH, usedI, profI := make(map[H]bool, len(nodes)), make(map[I]bool, len(nodes)), make(map[I]bool, len(profiles))
	for _, n := range nodes {
		usedH[hostOf(n)] = true
		if iid, ok := directIdentOf(n); ok {
			usedI[iid] = true
		}
	}
	for _, p := range profiles {
		if iid, ok := profIdentOf(p); ok {
			profI[iid] = true
		}
	}
	return usedH, usedI, profI
}
