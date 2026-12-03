package invgraph

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// SyncNodeOps 描述泛型节点同步更新算子的投影与校验钩子（支持两遍同源匹配重命名表与引用/凭据检查）。
type SyncNodeOps[N any, K comparable] struct {
	KeyOf      func(N) K
	StrOf      func(K) string
	OriginOf   func(N) (SyncOriginKey, bool)
	HasSource  func(N) bool
	Equal      func(N, N) bool
	RemapNew   func(inc N, nodeRemap map[string]string) (N, error)
	Merge      func(prev, inc N, nodeRemap map[string]string) (N, error)
	RefsAvail  func(N) bool
	DropsVault func(prev, next N) bool
	Emit       func(ImportEntryData)
}

// RunNodeSync 执行节点的两遍同源匹配与暂态更新：
// 先用 MatchBatch 精确匹配全部同源节点构建 nodeRemap（保障重命名跳板与 ParentNode 稳定对账），
// 再校验引用完整性、手工保留合并与 Vault 降级保护；别名碰撞延后至裁剪完成后的 ResolveFinalAliases 统一裁决。
func RunNodeSync[N any, K comparable](
	incoming []N,
	idx *SyncIndex[N, K],
	live map[K]N,
	ops SyncNodeOps[N, K],
) (map[K]bool, []PendingSyncOp[N, K]) {
	pairs := idx.MatchBatch(incoming, ops.KeyOf, ops.OriginOf, ops.HasSource)
	nodeRemap := make(map[string]string)
	for _, p := range pairs {
		if p.Kind == SyncMatchOrigin && ops.KeyOf(p.Inc) != ops.KeyOf(p.Prev) {
			nodeRemap[ops.StrOf(ops.KeyOf(p.Inc))] = ops.StrOf(ops.KeyOf(p.Prev))
		}
	}
	updated := make(map[K]bool)
	var pending []PendingSyncOp[N, K]
	for _, p := range pairs {
		applyNodeSyncMatch(p, live, updated, &pending, nodeRemap, ops)
	}
	return updated, pending
}

func applyNodeSyncMatch[N any, K comparable](
	p SyncMatchPair[N], live map[K]N, updated map[K]bool,
	pending *[]PendingSyncOp[N, K], nodeRemap map[string]string, ops SyncNodeOps[N, K],
) {
	incID := ops.StrOf(ops.KeyOf(p.Inc))
	switch p.Kind {
	case SyncMatchOrigin:
		updateSyncedNode(p.Prev, p.Inc, live, updated, pending, nodeRemap, ops)
	case SyncMatchAdd:
		addSyncedNode(p.Inc, live, pending, nodeRemap, ops)
	default:
		ops.Emit(ImportEntryData{"node", incID, ActionConflict, SyncConflictReason(p.Kind)})
	}
}

func addSyncedNode[N any, K comparable](
	inc N, live map[K]N, pending *[]PendingSyncOp[N, K], nodeRemap map[string]string, ops SyncNodeOps[N, K],
) {
	incID := ops.StrOf(ops.KeyOf(inc))
	remapped, err := ops.RemapNew(inc, nodeRemap)
	if err != nil {
		ops.Emit(ImportEntryData{"node", incID, ActionConflict, err.Error()})
		return
	}
	k := ops.KeyOf(remapped)
	if !ops.RefsAvail(remapped) {
		ops.Emit(ImportEntryData{"node", ops.StrOf(k), ActionConflict, "dangling_host_or_identity_ref"})
		return
	}
	live[k] = remapped
	*pending = append(*pending, PendingSyncOp[N, K]{Key: k, IsAdd: true, Next: remapped})
}

func updateSyncedNode[N any, K comparable](
	prev, inc N, live map[K]N, updated map[K]bool,
	pending *[]PendingSyncOp[N, K], nodeRemap map[string]string, ops SyncNodeOps[N, K],
) {
	prevKey := ops.KeyOf(prev)
	prevID := ops.StrOf(prevKey)
	merged, err := ops.Merge(prev, inc, nodeRemap)
	if err != nil {
		ops.Emit(ImportEntryData{"node", prevID, ActionConflict, err.Error()})
		return
	}
	if !ops.RefsAvail(merged) {
		ops.Emit(ImportEntryData{"node", prevID, ActionConflict, "dangling_host_or_identity_ref"})
		return
	}
	if ops.Equal(merged, prev) {
		ops.Emit(ImportEntryData{"node", prevID, ActionUnchanged, ""})
		return
	}
	if ops.DropsVault(prev, merged) {
		ops.Emit(ImportEntryData{"node", prevID, ActionConflict, "entity_has_vault_secrets"})
		return
	}
	live[prevKey] = merged
	updated[prevKey] = true
	*pending = append(*pending, PendingSyncOp[N, K]{Key: prevKey, Prev: prev, Next: merged})
}

// RollbackPendingIfMissingHost 在 Host 终态别名裁决后，将引用已被回滚主机的待决节点同步回滚为悬空引用冲突；返回是否发生回滚。
func RollbackPendingIfMissingHost[N any, NK, HK comparable](
	live map[NK]N,
	pending []PendingSyncOp[N, NK],
	updated map[NK]bool,
	hostOf func(N) HK,
	hasHost func(HK) bool,
) bool {
	rolled := false
	for i := range pending {
		op := &pending[i]
		if !op.Rolled && !hasHost(hostOf(op.Next)) {
			rollbackPendingOp(live, updated, op, "dangling_host_or_identity_ref")
			rolled = true
		}
	}
	return rolled
}

// PruneNodeInfo 描述两阶段安全裁剪第一阶段（Nodes）单节点的依赖拓扑投影。
type PruneNodeInfo[K comparable] struct {
	ID              K
	Name            string
	Aliases         []string
	JumpHops        []string
	ParentNode      K
	HasParent       bool
	PruneCandidate  bool
	IntrinsicReason string
}

// ResolvePruneNodesFixedPoint 执行第一阶段节点裁剪的确定性不动点求解：
//   - 首先因固有守卫（Vault 凭据、活跃首连租约、GlobalProxy、Profile.Proxy）剔除不可裁剪候选；
//   - 随后迭代检查所有存活节点的 ProxyJump 与 OriginAdHoc.ParentNode 反向引用直至不动点收敛。
func ResolvePruneNodesFixedPoint[K comparable](nodes []PruneNodeInfo[K]) (map[K]bool, map[K]string) {
	tentative := make(map[K]bool)
	blocked := make(map[K]string)
	for _, n := range nodes {
		if !n.PruneCandidate {
			continue
		}
		if n.IntrinsicReason != "" {
			blocked[n.ID] = n.IntrinsicReason
			continue
		}
		tentative[n.ID] = true
	}
	for {
		usedHops, usedParents := collectSurvivingNodeRefs(nodes, tentative)
		if !pruneBlockPass(nodes, tentative, blocked, usedHops, usedParents) {
			return tentative, blocked
		}
	}
}

func collectSurvivingNodeRefs[K comparable](nodes []PruneNodeInfo[K], tentative map[K]bool) (map[string]bool, map[K]bool) {
	hops := make(map[string]bool)
	parents := make(map[K]bool)
	for _, n := range nodes {
		if tentative[n.ID] {
			continue
		}
		for _, h := range n.JumpHops {
			hops[h] = true
		}
		if n.HasParent {
			parents[n.ParentNode] = true
		}
	}
	return hops, parents
}

func pruneBlockPass[K comparable](nodes []PruneNodeInfo[K], tentative map[K]bool, blocked map[K]string, usedHops map[string]bool, usedParents map[K]bool) bool {
	changed := false
	for _, n := range nodes {
		if !tentative[n.ID] {
			continue
		}
		if reason := nodeSurvivingBlocker(n, usedHops, usedParents); reason != "" {
			delete(tentative, n.ID)
			blocked[n.ID] = reason
			changed = true
		}
	}
	return changed
}

func nodeSurvivingBlocker[K comparable](n PruneNodeInfo[K], usedHops map[string]bool, usedParents map[K]bool) string {
	if usedHops[n.Name] || slices.ContainsFunc(n.Aliases, func(a string) bool { return usedHops[a] }) {
		return "referenced_by_node_proxy"
	}
	if usedParents[n.ID] {
		return "referenced_by_adhoc_parent"
	}
	return ""
}

// PruneUnmatchedEntities 执行第二阶段（Hosts/Identities）裁剪：仅扫描同作用域未匹配实体，
// 命中 blockerFn 标 Conflict 保留，否则标 Prune 并从 live 移除。
func PruneUnmatchedEntities[T any, K comparable](
	kind string, existing []T, idx *SyncIndex[T, K], live map[K]T,
	keyOf func(T) K, strOf func(K) string, blockerFn func(T) string, emit func(ImportEntryData),
) {
	for _, item := range existing {
		k := keyOf(item)
		if !idx.InScope()[k] || idx.Matched()[k] {
			continue
		}
		if reason := blockerFn(item); reason != "" {
			emit(ImportEntryData{kind, strOf(k), ActionConflict, reason})
			continue
		}
		delete(live, k)
		emit(ImportEntryData{kind, strOf(k), ActionPrune, ""})
	}
}

// ExecutePhaseOneNodePrune 对所有节点按排序切片执行阶段 1 不动点裁剪、原地删除已裁节点并发射 Prune/Conflict 报告条目。
func ExecutePhaseOneNodePrune[N any, K comparable](
	allNodes []N, infos []PruneNodeInfo[K], live map[K]N,
	keyOf func(N) K, strOf func(K) string, emit func(ImportEntryData),
) map[K]bool {
	pruned, blocked := ResolvePruneNodesFixedPoint(infos)
	for _, n := range allNodes {
		k := keyOf(n)
		if pruned[k] {
			delete(live, k)
			emit(ImportEntryData{"node", strOf(k), ActionPrune, ""})
		} else if reason, ok := blocked[k]; ok {
			emit(ImportEntryData{"node", strOf(k), ActionConflict, reason})
		}
	}
	return pruned
}

// CollectCommittedAddKeys 从终态待决同步操作切片中收集全部未回滚的新增实体主键集合。
func CollectCommittedAddKeys[T any, K comparable](pending []PendingSyncOp[T, K]) map[K]bool {
	var out map[K]bool
	for i := range pending {
		if pending[i].IsAdd && !pending[i].Rolled {
			if out == nil {
				out = make(map[K]bool)
			}
			out[pending[i].Key] = true
		}
	}
	return out
}

// CollectMatchingKeys 从 items 中收集所有满足 match 的实体主键，严格去重并按 cmpKey 排序；无命中时返回 nil。
func CollectMatchingKeys[T any, K comparable](items []T, keyOf func(T) K, match func(T) bool, cmpKey func(K, K) int) []K {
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

// CollectAffectedNodeKeys 汇总全部新增、直接更新/裁剪及间接引用已更新 Host/Identity 的受影响节点主键，严格去重并按 cmpKey 排序。
func CollectAffectedNodeKeys[N any, NK, HK, IK comparable](
	existingNodes []N, keyOf func(N) NK, hostOf func(N) HK,
	directIdentOf func(N) (IK, bool), effIdentOf func(N) (IK, bool), cmpKey func(NK, NK) int,
	updH map[HK]bool, updI map[IK]bool, addedN, updN, prunedN map[NK]bool,
) []NK {
	aff := make(map[NK]bool, len(addedN)+len(updN)+len(prunedN))
	addTrueKeys(aff, addedN, updN, prunedN)
	for _, n := range existingNodes {
		nk := keyOf(n)
		if updH[hostOf(n)] {
			aff[nk] = true
		}
		if iid, ok := directIdentOf(n); ok && updI[iid] {
			aff[nk] = true
		} else if effID, ok := effIdentOf(n); ok && updI[effID] {
			aff[nk] = true
		}
	}
	if len(aff) == 0 {
		return nil
	}
	out := make([]NK, 0, len(aff))
	for id := range aff {
		out = append(out, id)
	}
	slices.SortFunc(out, cmpKey)
	return out
}

// IndexByKey 将实体切片按主键装入预分配容量映射（附加 extraCap 预留）。
func IndexByKey[T any, K comparable](items []T, extraCap int, keyOf func(T) K) map[K]T {
	out := make(map[K]T, len(items)+extraCap)
	for _, item := range items {
		out[keyOf(item)] = item
	}
	return out
}

// ValidateSyncScopeBase 校验声明式同步作用域格式一致性与非空源约束（纯通用校验，无具体领域类型耦合）。
func ValidateSyncScopeBase(
	isAddOnly, hasScope, scopeValid bool, scopeFmt, bundleFmt, modeName string,
	bundleEmpty, allSourcesMatch bool, invalidSyncErr, invalidBundleErr error,
) error {
	if hasScope {
		if !scopeValid {
			return invalidSyncErr
		}
		if scopeFmt != bundleFmt {
			return domi18n.EF(invalidSyncErr, domi18n.KeyCommonMismatch,
				domi18n.Str("field", "sync_scope.format"), domi18n.BoundStr("actual", scopeFmt), domi18n.BoundStr("expected", bundleFmt))
		}
	}
	if isAddOnly {
		return nil
	}
	if !hasScope {
		return domi18n.EF(invalidBundleErr, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "sync_scope"))
	}
	if bundleEmpty {
		return domi18n.EF(invalidBundleErr, domi18n.KeyInventoryEmptyImportSyncSource, domi18n.Str("mode", modeName))
	}
	if !allSourcesMatch {
		return invalidSyncErr
	}
	return nil
}

// DropsAnyKey 报告 prevSet 中是否存在任一键在 nextSet 中消失（供 Vault 凭据降级保护使用）。
func DropsAnyKey[K comparable](prevSet, nextSet map[K]bool) bool {
	for k := range prevSet {
		if !nextSet[k] {
			return true
		}
	}
	return false
}

// NodeIntrinsicPruneBlocker 计算第一阶段节点裁剪的固有阻断原因（Vault 凭据、活跃首连租约、GlobalProxy、Profile.Proxy）。
func NodeIntrinsicPruneBlocker(hasVaultPriv, isActiveEnroll bool, id string, aliases []string, gHops, pHops map[string]bool) string {
	switch {
	case hasVaultPriv:
		return "entity_has_vault_secrets"
	case isActiveEnroll:
		return "active_enroll_lease"
	case MatchesNameSet(id, aliases, gHops):
		return "referenced_by_global_proxy"
	case MatchesNameSet(id, aliases, pHops):
		return "referenced_by_profile_proxy"
	default:
		return ""
	}
}

// IdentPruneBlocker 计算第二阶段身份裁剪的阻断原因（Vault 凭据、存活节点、模板、默认身份）。
func IdentPruneBlocker(hasVault, usedByNode, usedByProfile, isDefault bool) string {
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

// MatchesNameSet 报告实体主键或任一别名是否命中目标名称集合。
func MatchesNameSet(id string, aliases []string, names map[string]bool) bool {
	return len(names) > 0 && (names[id] || slices.ContainsFunc(aliases, func(a string) bool { return names[a] }))
}

// FindMissingGlobalProxyHops 校验最终节点集合（含 ID 与全部别名）能否解析 globalHops 中每一跳，返回缺失跳板列表。
func FindMissingGlobalProxyHops[N any](globalHops []string, nodes []N, idOf func(N) string, aliasesOf func(N) []string) []string {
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
