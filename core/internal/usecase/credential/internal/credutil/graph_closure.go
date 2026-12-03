package credutil

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/internal/gate"
)

// DiffGraphAffectedNodeIDs 以零反射纯内存差分计算资产图从 before 演进至 after 的完整物理效应节点闭包：
//   - 直接新增、删除或任意字段变更的节点（Node.Equal）；
//   - 变更既有 Host（Host.Equal）在 before/after 双向关联的全部节点；
//   - 变更既有 Identity（Identity.Equal）经 EffectiveNodeIdentity 与直连 IdentityRef 在 before/after 双向关联的全部节点；
//   - 变更既有 Profile（Profile.Equal）在 before/after 双向关联的全部节点；
//   - DefaultIdentity 变更时在 before/after 双向依赖默认身份兜底的全部节点；
//   - 调用方显式附带的额外节点（如重命名端点 extraNodes）。
//
// 返回按 inventory.NodeID.Compare 规范排序去重后的节点 ID 切片；若任一图无效返回 nil。
func DiffGraphAffectedNodeIDs(before, after inventory.Graph, extraNodes ...inventory.NodeID) []inventory.NodeID {
	if !before.IsValid() || !after.IsValid() {
		return nil
	}
	affected := diffChangedEntities(before.Nodes(), after.Nodes(), inventory.Node.ID, inventory.Node.Equal)
	chHosts := diffChangedEntities(before.Hosts(), after.Hosts(), inventory.Host.ID, inventory.Host.Equal)
	chIdents := diffChangedEntities(before.Identities(), after.Identities(), inventory.Identity.ID, inventory.Identity.Equal)
	chProfiles := diffChangedEntities(before.Profiles(), after.Profiles(), inventory.Profile.ID, inventory.Profile.Equal)
	defChanged := !algebraic.EqualOption(before.DefaultIdentity(), after.DefaultIdentity())

	if len(chHosts) > 0 || len(chIdents) > 0 || len(chProfiles) > 0 || defChanged {
		affected = collectIndirectNodesInGraph(before, chHosts, chIdents, chProfiles, defChanged, affected)
		affected = collectIndirectNodesInGraph(after, chHosts, chIdents, chProfiles, defChanged, affected)
	}
	for _, id := range extraNodes {
		if id.IsValid() {
			if affected == nil {
				affected = make(map[inventory.NodeID]bool, len(extraNodes))
			}
			affected[id] = true
		}
	}
	return sortedNodeIDKeys(affected)
}

// CheckGraphMutationBaseline 在任意 InventoryStore.CommitCAS 落盘前机械执行全图差分效应闭包与外层授权基线守恒复核：
//   - 无效前后图或无效 extraNodes 均严格失败关闭返错；
//   - 计算 before -> after 完整受影响节点集合并委托 baseline.CheckEffectNodes 校验，
//     阻断任何跨节点越权、共享兄弟节点绕过与未声明衍生节点提交。
func CheckGraphMutationBaseline(
	before, after inventory.Graph,
	extraNodes []inventory.NodeID,
	baseline gate.AuthorizedBaseline,
) error {
	if !before.IsValid() || !after.IsValid() {
		return inventory.ErrInvalidGraph
	}
	for _, id := range extraNodes {
		if !id.IsValid() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "NodeID"))
		}
	}
	affected := DiffGraphAffectedNodeIDs(before, after, extraNodes...)
	if len(affected) == 0 {
		return baseline.CheckEffectNodes()
	}
	ids := make([]string, len(affected))
	for i, id := range affected {
		ids[i] = id.String()
	}
	return baseline.CheckEffectNodes(ids...)
}

func diffChangedEntities[K comparable, V any](before, after []V, keyOf func(V) K, eq func(V, V) bool) map[K]bool {
	bMap := make(map[K]V, len(before))
	for _, item := range before {
		bMap[keyOf(item)] = item
	}
	aMap := make(map[K]V, len(after))
	for _, item := range after {
		aMap[keyOf(item)] = item
	}
	var changed map[K]bool
	mark := func(k K) {
		if changed == nil {
			changed = make(map[K]bool)
		}
		changed[k] = true
	}
	for k, bv := range bMap {
		if av, ok := aMap[k]; !ok || !eq(bv, av) {
			mark(k)
		}
	}
	for k := range aMap {
		if _, ok := bMap[k]; !ok {
			mark(k)
		}
	}
	return changed
}

func collectIndirectNodesInGraph(
	g inventory.Graph,
	chHosts map[inventory.HostID]bool,
	chIdents map[inventory.IdentityID]bool,
	chProfiles map[inventory.ProfileID]bool,
	defChanged bool,
	dst map[inventory.NodeID]bool,
) map[inventory.NodeID]bool {
	for _, n := range g.Nodes() {
		id := n.ID()
		if dst != nil && dst[id] {
			continue
		}
		if nodeAffectedIndirectly(g, n, chHosts, chIdents, chProfiles, defChanged) {
			if dst == nil {
				dst = make(map[inventory.NodeID]bool)
			}
			dst[id] = true
		}
	}
	return dst
}

func nodeAffectedIndirectly(
	g inventory.Graph,
	n inventory.Node,
	chHosts map[inventory.HostID]bool,
	chIdents map[inventory.IdentityID]bool,
	chProfiles map[inventory.ProfileID]bool,
	defChanged bool,
) bool {
	if chHosts[n.HostRef()] {
		return true
	}
	if len(chIdents) > 0 && nodeUsesChangedIdentity(g, n, chIdents) {
		return true
	}
	if len(chProfiles) > 0 && slices.ContainsFunc(n.Profiles(), func(pid inventory.ProfileID) bool { return chProfiles[pid] }) {
		return true
	}
	return defChanged && nodeReliesOnDefaultIdentity(g, n)
}

func nodeUsesChangedIdentity(g inventory.Graph, n inventory.Node, chIdents map[inventory.IdentityID]bool) bool {
	if directID, ok := n.IdentityRef().Get(); ok && chIdents[directID] {
		return true
	}
	if effID, ok := g.EffectiveNodeIdentity(n); ok && chIdents[effID] {
		return true
	}
	return false
}

func nodeReliesOnDefaultIdentity(g inventory.Graph, n inventory.Node) bool {
	if n.IdentityRef().IsSome() {
		return false
	}
	for _, pid := range n.Profiles() {
		if p, ok := g.LookupProfile(pid); ok && p.IdentityRef().IsSome() {
			return false
		}
	}
	return true
}

func sortedNodeIDKeys(m map[inventory.NodeID]bool) []inventory.NodeID {
	if len(m) == 0 {
		return nil
	}
	out := make([]inventory.NodeID, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	slices.SortFunc(out, inventory.NodeID.Compare)
	return out
}
