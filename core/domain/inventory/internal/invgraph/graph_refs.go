package invgraph

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// ValidateGraphProfiles 校验模板唯一性、合法性与可选 Identity 引用，并构建 ProfileID -> 下标索引。
func ValidateGraphProfiles[P any, PK, IK comparable](
	raw []P,
	idents map[IK]bool,
	valid func(P) bool,
	keyOf func(P) PK,
	identOf func(P) (IK, bool),
	identStr func(IK) string,
	cmpFn func(PK, PK) int,
	invalidProfErr, dupErr, missingRefErr error,
) ([]P, map[PK]int, error) {
	profiles, _, err := IndexUnique(raw, valid, keyOf, cmpFn, invalidProfErr, dupErr)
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

// ValidateDefaultIdentity 校验可选默认兜底身份的合法性与全图存在性。
func ValidateDefaultIdentity[IK comparable](hasDef, defValid bool, defID IK, defStr string, idents map[IK]bool, invalidGraphErr, missingRefErr error) error {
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

// ValidateAdHocParentRefs 校验全部带 ParentNode 的节点既不自指、其父节点也必须存在于节点集中。
func ValidateAdHocParentRefs[N any, K comparable](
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

// ValidateAndSortGraphNodes 校验全部节点合法性、Host/Identity/Profile 引用及静态有效身份，并按 cmpFn 确定性排序。
func ValidateAndSortGraphNodes[N any, H, I, P comparable](
	raw []N,
	hosts map[H]bool,
	idents map[I]bool,
	profileIdx map[P]int,
	valid func(N) bool,
	idStr func(N) string,
	hostOf func(N) H,
	directIdentOf func(N) (I, bool),
	profilesOf func(N) []P,
	profileStr func(P) string,
	effIdentOf func(N) (I, bool),
	cmpFn func(N, N) int,
	invalidNodeErr, missingRefErr error,
) ([]N, error) {
	for i, n := range raw {
		if err := validateSingleGraphNode(i, n, hosts, idents, profileIdx, valid, idStr, hostOf, directIdentOf, profilesOf, profileStr, effIdentOf, invalidNodeErr, missingRefErr); err != nil {
			return nil, err
		}
	}
	out := slices.Clone(raw)
	slices.SortFunc(out, cmpFn)
	return out, nil
}

func validateSingleGraphNode[N any, H, I, P comparable](
	idx int, n N,
	hosts map[H]bool, idents map[I]bool, profileIdx map[P]int,
	valid func(N) bool, idStr func(N) string, hostOf func(N) H,
	directIdentOf func(N) (I, bool), profilesOf func(N) []P, profileStr func(P) string,
	effIdentOf func(N) (I, bool), invalidNodeErr, missingRefErr error,
) error {
	if !valid(n) {
		return domi18n.EF(invalidNodeErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "nodes"), domi18n.Int("index", idx))
	}
	name := idStr(n)
	if !hosts[hostOf(n)] {
		return domi18n.EF(missingRefErr, domi18n.KeyInvNodeMissingAssetRef, domi18n.BoundStr("node", name))
	}
	if iid, ok := directIdentOf(n); ok && !idents[iid] {
		return domi18n.EF(missingRefErr, domi18n.KeyInvNodeMissingAssetRef, domi18n.BoundStr("node", name))
	}
	for _, pid := range profilesOf(n) {
		if _, ok := profileIdx[pid]; !ok {
			return domi18n.EF(missingRefErr, domi18n.KeyInventoryNodeMissingProfile, domi18n.BoundStr("node", name), domi18n.BoundStr("profile", profileStr(pid)))
		}
	}
	if effID, ok := effIdentOf(n); !ok || !idents[effID] {
		return domi18n.EF(missingRefErr, domi18n.KeyInventoryNodeNoEffectiveIdentity, domi18n.BoundStr("node", name))
	}
	return nil
}

// CollectManualSharedRefs 收集被人工/非本作用域节点、全部模板及默认身份引用的 Host 与 Identity 键集（防止同步更新串改）。
func CollectManualSharedRefs[N, P any, H, I comparable](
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

// CollectSurvivingHostAndIdentRefs 在阶段 1 剪后节点映射上收集仍被引用的 Host 与 Identity 键集。
func CollectSurvivingHostAndIdentRefs[N, P any, NK, H, I comparable](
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
