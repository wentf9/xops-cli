package invgraph

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// 导入预检决策编码与有效边界，由父包 inventory.ImportActionKind 单源派生。
const (
	ActionInvalid uint8 = iota
	ActionAdd
	ActionUnchanged
	ActionConflict

	ActionMinValid = ActionAdd
	ActionMaxValid = ActionConflict
)

// ImportActionName 返回导入预检决策底层编码对应的规范小写文本；越界值回退 "invalid"。
func ImportActionName(action uint8) string {
	names := [ActionMaxValid + 1]string{
		ActionInvalid:   "invalid",
		ActionAdd:       "add",
		ActionUnchanged: "unchanged",
		ActionConflict:  "conflict",
	}
	if int(action) < len(names) {
		return names[action]
	}
	return names[ActionInvalid]
}

// ImportEntryData 表示无状态导入分类算子产出的单条分类结果。
type ImportEntryData struct {
	AssetKind string
	AssetID   string
	Action    uint8
	Reason    string
}

// CheckAliasCollisions 校验一组待注册别名既不与已存在实体 ID 冲突、彼此之间也无重复。
func CheckAliasCollisions(idSet map[string]bool, aliases []string, kind string, dupErr error) error {
	seenAlias := make(map[string]bool, len(aliases))
	for _, s := range aliases {
		if idSet[s] || seenAlias[s] {
			return domi18n.EF(dupErr, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", kind), domi18n.BoundStr("value", s))
		}
		seenAlias[s] = true
	}
	return nil
}

// ClassifyAssetSlice 按主键对同类资产执行无状态导入分类（新增/一致跳过/冲突），返回合并后可用主键集。
func ClassifyAssetSlice[T any, K comparable](
	kind string,
	existing, incoming []T,
	keyOf func(T) K,
	strOf func(K) string,
	eq func(T, T) bool,
	emit func(ImportEntryData),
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
			emit(ImportEntryData{kind, strOf(k), ActionAdd, ""})
		case eq(prev, item):
			emit(ImportEntryData{kind, strOf(k), ActionUnchanged, ""})
		default:
			emit(ImportEntryData{kind, strOf(k), ActionConflict, "asset_id_mismatch"})
		}
	}
	return avail
}

// ClassifyHostImport 对主机实体执行含 Host.Aliases 双向碰撞检测的无状态导入分类，返回合并后可用主机键集。
func ClassifyHostImport[T any, K comparable](
	existing, incoming []T,
	keyOf func(T) K,
	strOf func(K) string,
	aliasesOf func(T) []string,
	eq func(T, T) bool,
	emit func(ImportEntryData),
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
		avail[k] = true
		entry := classifyOneHost(h, keyOf, strOf, aliasesOf, eq, hostMap, idStrSet, aliasOwner)
		emit(entry)
		if entry.Action == ActionAdd {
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
) ImportEntryData {
	k := keyOf(h)
	id := strOf(k)
	if prev, exists := hostMap[k]; exists {
		if eq(prev, h) {
			return ImportEntryData{"host", id, ActionUnchanged, ""}
		}
		return ImportEntryData{"host", id, ActionConflict, "asset_id_mismatch"}
	}
	if owner, taken := aliasOwner[id]; taken {
		return ImportEntryData{"host", id, ActionConflict, "host_id_collides_with_alias:" + owner}
	}
	for _, a := range aliasesOf(h) {
		if idStrSet[a] {
			return ImportEntryData{"host", id, ActionConflict, "host_alias_collides_with_host_id:" + a}
		}
		if owner, taken := aliasOwner[a]; taken {
			return ImportEntryData{"host", id, ActionConflict, "host_alias_collision:" + owner}
		}
	}
	return ImportEntryData{"host", id, ActionAdd, ""}
}

// ClassifyNodeImport 对节点实体执行引用完整性与双向别名碰撞检测的无状态导入分类，返回待 DAG 校验的合并节点切片。
func ClassifyNodeImport[T any, K comparable](
	existing, incoming []T,
	keyOf func(T) K,
	strOf func(K) string,
	aliasesOf func(T) []string,
	refsAvail func(T) bool,
	eq func(T, T) bool,
	emit func(ImportEntryData),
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
		if entry.Action == ActionAdd {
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
) ImportEntryData {
	k := keyOf(n)
	id := strOf(k)
	if !refsAvail(n) {
		return ImportEntryData{"node", id, ActionConflict, "dangling_host_or_identity_ref"}
	}
	if prev, exists := nodeMap[k]; exists {
		if eq(prev, n) {
			return ImportEntryData{"node", id, ActionUnchanged, ""}
		}
		return ImportEntryData{"node", id, ActionConflict, "node_id_mismatch"}
	}
	if owner, occupied := aliasOwner[id]; occupied {
		return ImportEntryData{"node", id, ActionConflict, "node_id_collides_with_alias:" + owner}
	}
	for _, a := range aliasesOf(n) {
		if idStrSet[a] {
			return ImportEntryData{"node", id, ActionConflict, "alias_collides_with_node_id:" + a}
		}
		if owner, taken := aliasOwner[a]; taken {
			return ImportEntryData{"node", id, ActionConflict, "alias_collision:" + owner}
		}
	}
	return ImportEntryData{"node", id, ActionAdd, ""}
}
