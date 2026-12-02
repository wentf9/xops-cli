package invgraph

import "slices"

// SyncOriginKey 表示同源匹配三元组 (Format, SourceKey, ExternalID)，用于稳定对账重命名或裸 IP 重映射实体。
type SyncOriginKey struct {
	Format     string
	SourceKey  string
	ExternalID string
}

// SyncMatchKind 描述入站实体与现有集合两遍匹配的裁决类别。
type SyncMatchKind uint8

const (
	SyncMatchAdd                SyncMatchKind = iota // 未匹配现有实体且主键空闲，按新增处理
	SyncMatchOrigin                                  // Pass 1 命中精确同源三元组 (Format, SourceKey, ExternalID)
	SyncMatchAmbiguous                               // 现有集合中同一同源三元组对应多条实体，失败关闭冲突
	SyncMatchDuplicate                               // 入站集合中多条实体命中同一现有同源实体，失败关闭冲突
	SyncMatchExternalIDMismatch                      // Pass 2 主键撞同作用域旧实体（ExternalID 互异或已被占坑），严禁跨实体继承凭据/人工字段
	SyncMatchManualConflict                          // Pass 2 主键撞人工实体
	SyncMatchForeignConflict                         // Pass 2 主键撞其他同步作用域实体
)

// SyncMatchPair 记录单个入站实体经两遍匹配后的结果。
type SyncMatchPair[T any] struct {
	Inc  T
	Kind SyncMatchKind
	Prev T
}

// PendingSyncOp 记录尚待终态别名冲突裁决的同步新增或更新操作（碰撞时可精确回滚至 Prev）。
type PendingSyncOp[T any, K comparable] struct {
	Key      K
	IsAdd    bool
	Prev     T
	Next     T
	Rolled   bool
	Conflict string
}

// SyncConflictReason 返回非成功匹配状态对应的规范冲突原因码。
func SyncConflictReason(kind SyncMatchKind) string {
	switch kind {
	case SyncMatchAmbiguous:
		return "ambiguous_sync_source"
	case SyncMatchDuplicate:
		return "duplicate_sync_match"
	case SyncMatchExternalIDMismatch:
		return "external_id_mismatch"
	case SyncMatchForeignConflict:
		return "foreign_sync_source_conflict"
	default:
		return "manual_entity_conflict"
	}
}

// SyncIndex 为同类型现有实体建立 (Format, SourceKey, ExternalID) 与主键双索引，提供 O(1) 两遍确定性匹配。
type SyncIndex[T any, K comparable] struct {
	byID      map[K]T
	byOrigin  map[SyncOriginKey]K
	ambiguous map[SyncOriginKey]bool
	inScope   map[K]bool
	matched   map[K]bool
}

// NewSyncIndex 构建现有实体双索引，仅将满足 inScopeFn 的实体纳入同源三元组查找表。
func NewSyncIndex[T any, K comparable](
	existing []T,
	keyOf func(T) K,
	originOf func(T) (SyncOriginKey, bool),
	inScopeFn func(T) bool,
) *SyncIndex[T, K] {
	idx := &SyncIndex[T, K]{
		byID:      make(map[K]T, len(existing)),
		byOrigin:  make(map[SyncOriginKey]K, len(existing)),
		ambiguous: make(map[SyncOriginKey]bool),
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

// MatchBatch 执行严格两遍匹配（ADR-021 R-B8）：
//   - Pass 1：仅按精确三元组 (Format, SourceKey, ExternalID) 匹配并登记 matched，杜绝字典序依赖劫持；
//   - Pass 2：对未命中项按主键 ID 检碰撞；凡命中同作用域旧实体一律 fail-closed 判 SyncMatchExternalIDMismatch，
//     绝不跨 ExternalID 继承人工字段与 Vault 提权凭据。
func (idx *SyncIndex[T, K]) MatchBatch(
	incoming []T,
	keyOf func(T) K,
	originOf func(T) (SyncOriginKey, bool),
	hasSourceFn func(T) bool,
) []SyncMatchPair[T] {
	pairs := make([]SyncMatchPair[T], len(incoming))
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

func (idx *SyncIndex[T, K]) matchPassOne(inc T, originOf func(T) (SyncOriginKey, bool)) (SyncMatchPair[T], bool) {
	okKey, has := originOf(inc)
	if !has {
		return SyncMatchPair[T]{}, false
	}
	if idx.ambiguous[okKey] {
		return SyncMatchPair[T]{Inc: inc, Kind: SyncMatchAmbiguous}, true
	}
	prevKey, found := idx.byOrigin[okKey]
	if !found {
		return SyncMatchPair[T]{}, false
	}
	if idx.matched[prevKey] {
		return SyncMatchPair[T]{Inc: inc, Kind: SyncMatchDuplicate, Prev: idx.byID[prevKey]}, true
	}
	idx.matched[prevKey] = true
	return SyncMatchPair[T]{Inc: inc, Kind: SyncMatchOrigin, Prev: idx.byID[prevKey]}, true
}

func (idx *SyncIndex[T, K]) matchPassTwo(inc T, k K, hasSourceFn func(T) bool) SyncMatchPair[T] {
	prev, exists := idx.byID[k]
	if !exists {
		return SyncMatchPair[T]{Inc: inc, Kind: SyncMatchAdd}
	}
	if idx.inScope[k] {
		return SyncMatchPair[T]{Inc: inc, Kind: SyncMatchExternalIDMismatch, Prev: prev}
	}
	if hasSourceFn(prev) {
		return SyncMatchPair[T]{Inc: inc, Kind: SyncMatchForeignConflict, Prev: prev}
	}
	return SyncMatchPair[T]{Inc: inc, Kind: SyncMatchManualConflict, Prev: prev}
}

// Matched 返回已被入站集合命中的现有主键集合（只读引用）。
func (idx *SyncIndex[T, K]) Matched() map[K]bool { return idx.matched }

// InScope 返回归属当前同步作用域的现有主键集合（只读引用）。
func (idx *SyncIndex[T, K]) InScope() map[K]bool { return idx.inScope }

// CheckSyncedAliasConflict 检查实体主键与别名集合是否与其他实体碰撞（排除 selfID 自身旧占坑）。
func CheckSyncedAliasConflict(id string, aliases []string, selfID string, idSet map[string]bool, aliasOwner map[string]string, idPrefix, aliasPrefix string) string {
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

// SyncEntityOps 描述泛型实体同步更新算子的投影与校验钩子（适用于 Host/Identity）。
type SyncEntityOps[T any, K comparable] struct {
	AssetKind      string
	KeyOf          func(T) K
	StrOf          func(K) string
	OriginOf       func(T) (SyncOriginKey, bool)
	HasSource      func(T) bool
	DeferAliases   bool // 为 true 时暂缓别名碰撞与报告发射，交由终态 ResolveFinalAliases 裁决
	Equal          func(T, T) bool
	Merge          func(prev, inc T) (T, error)
	IsManualShared func(K) bool
	DropsVault     func(prev, next T) bool
	Emit           func(ImportEntryData)
}

// RunEntitySync 执行 Host 或 Identity 的两遍同源匹配、合并、共享冲突与 Vault 降级保护，
// 返回 (incID->prevID 重映射表, 已更新主键集, 尚待终态别名裁决的操作列表)。
func RunEntitySync[T any, K comparable](
	incoming []T,
	idx *SyncIndex[T, K],
	live map[K]T,
	ops SyncEntityOps[T, K],
) (map[K]K, map[K]bool, []PendingSyncOp[T, K]) {
	pairs := idx.MatchBatch(incoming, ops.KeyOf, ops.OriginOf, ops.HasSource)
	remap, updated := make(map[K]K), make(map[K]bool)
	var pending []PendingSyncOp[T, K]
	for _, p := range pairs {
		applyEntitySyncMatch(p, live, remap, updated, &pending, ops)
	}
	return remap, updated, pending
}

func applyEntitySyncMatch[T any, K comparable](
	p SyncMatchPair[T], live map[K]T, remap map[K]K, updated map[K]bool,
	pending *[]PendingSyncOp[T, K], ops SyncEntityOps[T, K],
) {
	incID := ops.StrOf(ops.KeyOf(p.Inc))
	switch p.Kind {
	case SyncMatchOrigin:
		prevKey := ops.KeyOf(p.Prev)
		remap[ops.KeyOf(p.Inc)] = prevKey
		updateSyncedEntity(p.Prev, prevKey, p.Inc, live, updated, pending, ops)
	case SyncMatchAdd:
		k := ops.KeyOf(p.Inc)
		live[k] = p.Inc
		if ops.DeferAliases {
			*pending = append(*pending, PendingSyncOp[T, K]{Key: k, IsAdd: true, Next: p.Inc})
		} else {
			ops.Emit(ImportEntryData{ops.AssetKind, incID, ActionAdd, ""})
		}
	default:
		ops.Emit(ImportEntryData{ops.AssetKind, incID, ActionConflict, SyncConflictReason(p.Kind)})
	}
}

func updateSyncedEntity[T any, K comparable](
	prev T, prevKey K, inc T,
	live map[K]T, updated map[K]bool, pending *[]PendingSyncOp[T, K],
	ops SyncEntityOps[T, K],
) {
	prevID := ops.StrOf(prevKey)
	merged, err := ops.Merge(prev, inc)
	if err != nil {
		ops.Emit(ImportEntryData{ops.AssetKind, prevID, ActionConflict, err.Error()})
		return
	}
	if ops.Equal(merged, prev) {
		ops.Emit(ImportEntryData{ops.AssetKind, prevID, ActionUnchanged, ""})
		return
	}
	if ops.IsManualShared != nil && ops.IsManualShared(prevKey) {
		ops.Emit(ImportEntryData{ops.AssetKind, prevID, ActionConflict, "shared_with_manual_node"})
		return
	}
	if ops.DropsVault != nil && ops.DropsVault(prev, merged) {
		ops.Emit(ImportEntryData{ops.AssetKind, prevID, ActionConflict, "entity_has_vault_secrets"})
		return
	}
	live[prevKey] = merged
	updated[prevKey] = true
	if ops.DeferAliases {
		*pending = append(*pending, PendingSyncOp[T, K]{Key: prevKey, Prev: prev, Next: merged})
	} else {
		ops.Emit(ImportEntryData{ops.AssetKind, prevID, ActionUpdate, ""})
	}
}

// ResolveFinalAliases 在更新与裁剪后的最终集合上执行不动点主键/别名碰撞裁决：
// 未修改存活实体作为不可动摇锚点；待决更新优先于新增检验；碰撞项精确回滚至 Prev（或撤销新增）并重验直至收敛。
func ResolveFinalAliases[T any, K comparable](
	live map[K]T,
	pending []PendingSyncOp[T, K],
	updated map[K]bool,
	strOf func(K) string,
	aliasesOf func(T) []string,
	idPrefix, aliasPrefix string,
) {
	if len(pending) == 0 {
		return
	}
	for aliasResolvePass(live, pending, updated, strOf, aliasesOf, idPrefix, aliasPrefix) {
	}
}

func seedAnchoredAliases[T any, K comparable](live map[K]T, pending []PendingSyncOp[T, K], strOf func(K) string, aliasesOf func(T) []string) (map[string]bool, map[string]string) {
	active := make(map[K]bool, len(pending))
	for i := range pending {
		if !pending[i].Rolled {
			active[pending[i].Key] = true
		}
	}
	idSet, aliasOwner := make(map[string]bool, len(live)), make(map[string]string, len(live))
	for k, item := range live {
		if !active[k] {
			registerEntityAliases(strOf(k), aliasesOf(item), idSet, aliasOwner)
		}
	}
	return idSet, aliasOwner
}

func aliasResolvePass[T any, K comparable](
	live map[K]T, pending []PendingSyncOp[T, K], updated map[K]bool,
	strOf func(K) string, aliasesOf func(T) []string, idPrefix, aliasPrefix string,
) bool {
	idSet, aliasOwner := seedAnchoredAliases(live, pending, strOf, aliasesOf)
	for _, wantAdd := range [2]bool{false, true} {
		for i := range pending {
			op := &pending[i]
			if op.Rolled || op.IsAdd != wantAdd {
				continue
			}
			id := strOf(op.Key)
			if reason := CheckSyncedAliasConflict(id, aliasesOf(op.Next), "", idSet, aliasOwner, idPrefix, aliasPrefix); reason != "" {
				rollbackPendingOp(live, updated, op, reason)
				return true
			}
			registerEntityAliases(id, aliasesOf(op.Next), idSet, aliasOwner)
		}
	}
	return false
}

func rollbackPendingOp[T any, K comparable](live map[K]T, updated map[K]bool, op *PendingSyncOp[T, K], reason string) {
	op.Rolled = true
	op.Conflict = reason
	if op.IsAdd {
		delete(live, op.Key)
	} else {
		live[op.Key] = op.Prev
		delete(updated, op.Key)
	}
}

// EmitPendingSyncOps 按确定性顺序发射终态别名裁决后的 Add/Update/Conflict 报告条目。
func EmitPendingSyncOps[T any, K comparable](kind string, pending []PendingSyncOp[T, K], strOf func(K) string, emit func(ImportEntryData)) {
	for i := range pending {
		op := &pending[i]
		id := strOf(op.Key)
		switch {
		case op.Rolled:
			emit(ImportEntryData{kind, id, ActionConflict, op.Conflict})
		case op.IsAdd:
			emit(ImportEntryData{kind, id, ActionAdd, ""})
		default:
			emit(ImportEntryData{kind, id, ActionUpdate, ""})
		}
	}
}

// MapValuesSorted 将映射全部值拷贝到切片并按 cmpFn 确定性排序；空映射返回 nil。
func MapValuesSorted[K comparable, V any](m map[K]V, cmpFn func(V, V) int) []V {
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
