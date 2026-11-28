package xformutil

import (
	"cmp"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RemapEvent 描述一次确定性标识符重映射或显式覆盖结果，供 transform 写入报告与重映射对照表。
type RemapEvent struct {
	Path             string
	OldValue         string
	NewValue         string
	ExplicitOverride bool
}

// PreallocatedSecretItem 记录两阶段预留为单条旧凭据引用分配的确定性目标条目名与覆盖来源。
type PreallocatedSecretItem struct {
	TargetItem       string
	ExplicitOverride bool
}

// SecretItemCandidate 描述参与目标仓两阶段预留的单条旧凭据条目候选。
type SecretItemCandidate struct {
	LegacyStore string
	LegacyItem  string
	TargetStore string
	NativeSame  bool
	OwnerPath   string
	CacheKey    string
}

type scopedAliasEntry struct {
	oldOwnerID string
	rawAlias   string
	path       string
}

// SecretItemCacheKey 构造 (legacyStore, legacyItem, targetStore) 的唯一无冲突复合缓存键。
func SecretItemCacheKey(legacyStore, legacyItem, targetStore string) string {
	return legacyStore + "\x00" + legacyItem + "\x00" + targetStore
}

// ValidateAndReserveOverride 校验显式 IDOverride 取值合法性与目标槽位唯一性并执行预留。
func ValidateAndReserveOverride(
	sentinel error,
	kind, path, override string,
	validate func(string) error,
	used map[string]bool,
) error {
	if err := validate(override); err != nil {
		return i18n.WrapS(sentinel, err, i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", override), i18n.Str("field", "id_override"), i18n.BoundStr("section", path))
	}
	if used[override] {
		return i18n.EF(sentinel, domi18n.KeyCommonDuplicateItem,
			i18n.Str("kind", kind), i18n.BoundStr("value", override))
	}
	used[override] = true
	return nil
}

// AllocateNamespaceTable 执行两阶段确定性命名空间分配：
// 阶段 1 预留全部显式覆盖与已合法原名，阶段 2 对非法旧名生成合规 ASCII 名称并消歧。
func AllocateNamespaceTable(
	sentinel error,
	kind, pathPrefix, fallbackPrefix string,
	forSecretRef bool,
	sortedOld []string,
	overrides map[string]string,
	validate func(string) error,
	used map[string]bool,
) (map[string]string, []RemapEvent, error) {
	dst := make(map[string]string, len(sortedOld))
	var events []RemapEvent
	var pending []string

	for _, oldVal := range sortedOld {
		path := pathPrefix + "." + oldVal
		if ov, hasOv := LookupOverride(overrides, kind, oldVal); hasOv {
			if err := ValidateAndReserveOverride(sentinel, kind, path, ov, validate, used); err != nil {
				return nil, nil, err
			}
			dst[oldVal] = ov
			if ov != oldVal {
				events = append(events, RemapEvent{Path: path, OldValue: oldVal, NewValue: ov, ExplicitOverride: true})
			}
			continue
		}
		if validate(oldVal) == nil && !used[oldVal] {
			used[oldVal] = true
			dst[oldVal] = oldVal
			continue
		}
		pending = append(pending, oldVal)
	}
	for _, oldVal := range pending {
		newVal, err := AllocateUniqueIdent(oldVal, fallbackPrefix, forSecretRef, validate, used)
		if err != nil {
			return nil, nil, domi18n.WrapSentinel(sentinel, err)
		}
		dst[oldVal] = newVal
		events = append(events, RemapEvent{Path: pathPrefix + "." + oldVal, OldValue: oldVal, NewValue: newVal})
	}
	return dst, events, nil
}

// AllocateScopedAliasTable 按 (oldOwnerID, rawAlias) 实体作用域对 Host/Node 别名执行两阶段预留：
//   - 与实体自身旧/新 ID 重复的冗余别名仅针对该实体剔除，绝不影响其他实体；
//   - 阶段 1a 预留显式覆盖，阶段 1b 预留唯一合规原别名；
//   - 阶段 2 对跨实体同名旧别名或非法字符分配确定性消歧名并产出 RemapEvent。
func AllocateScopedAliasTable(
	sentinel error,
	kind, sectionPrefix string,
	sortedOwners []string,
	ownerMap map[string]string,
	overrides map[string]string,
	used map[string]bool,
	aliasesOf func(string) []string,
) (owners map[string][]string, mapped map[ScopedAliasKey]string, events []RemapEvent, err error) {
	owners = make(map[string][]string)
	mapped = make(map[ScopedAliasKey]string)
	entries := collectScopedAliasEntries(sectionPrefix, sortedOwners, ownerMap, owners, mapped, aliasesOf)

	remaining, ovEvents, err := reserveScopedAliasOverrides(sentinel, kind, entries, overrides, used, mapped)
	if err != nil {
		return nil, nil, nil, err
	}
	events = append(events, ovEvents...)

	var pending []scopedAliasEntry
	for _, e := range remaining {
		if ValidateAlias(e.rawAlias) == nil && !used[e.rawAlias] {
			used[e.rawAlias] = true
			mapped[ScopedAliasKey{OwnerID: e.oldOwnerID, RawAlias: e.rawAlias}] = e.rawAlias
			continue
		}
		pending = append(pending, e)
	}
	for _, e := range pending {
		newAlias, aErr := AllocateUniqueIdent(e.rawAlias, "alias", false, ValidateAlias, used)
		if aErr != nil {
			return nil, nil, nil, domi18n.WrapSentinel(sentinel, aErr)
		}
		mapped[ScopedAliasKey{OwnerID: e.oldOwnerID, RawAlias: e.rawAlias}] = newAlias
		events = append(events, RemapEvent{Path: e.path, OldValue: e.rawAlias, NewValue: newAlias})
	}
	return owners, mapped, events, nil
}

func collectScopedAliasEntries(
	sectionPrefix string,
	sortedOwners []string,
	ownerMap map[string]string,
	owners map[string][]string,
	mapped map[ScopedAliasKey]string,
	aliasesOf func(string) []string,
) []scopedAliasEntry {
	var entries []scopedAliasEntry
	for _, oldID := range sortedOwners {
		newID := ownerMap[oldID]
		seen := make(map[string]bool)
		for _, rawAlias := range aliasesOf(oldID) {
			if rawAlias == "" || seen[rawAlias] {
				continue
			}
			seen[rawAlias] = true
			owners[rawAlias] = append(owners[rawAlias], oldID)
			key := ScopedAliasKey{OwnerID: oldID, RawAlias: rawAlias}
			if rawAlias == oldID || rawAlias == newID {
				mapped[key] = ""
				continue
			}
			entries = append(entries, scopedAliasEntry{
				oldOwnerID: oldID,
				rawAlias:   rawAlias,
				path:       sectionPrefix + "." + oldID + ".alias",
			})
		}
	}
	return entries
}

func reserveScopedAliasOverrides(
	sentinel error,
	kind string,
	entries []scopedAliasEntry,
	overrides map[string]string,
	used map[string]bool,
	mapped map[ScopedAliasKey]string,
) ([]scopedAliasEntry, []RemapEvent, error) {
	rest := make([]scopedAliasEntry, 0, len(entries))
	var events []RemapEvent
	for _, e := range entries {
		ov, hasOv := LookupScopedOverride(overrides, kind, e.oldOwnerID, e.rawAlias)
		if !hasOv {
			rest = append(rest, e)
			continue
		}
		if err := ValidateAndReserveOverride(sentinel, kind, e.path, ov, ValidateAlias, used); err != nil {
			return nil, nil, err
		}
		mapped[ScopedAliasKey{OwnerID: e.oldOwnerID, RawAlias: e.rawAlias}] = ov
		if ov != e.rawAlias {
			events = append(events, RemapEvent{Path: e.path, OldValue: e.rawAlias, NewValue: ov, ExplicitOverride: true})
		}
	}
	return rest, events, nil
}

// PreallocateSecretItems 对目标凭据仓内的全部活跃条目执行确定性两阶段预留：
// 阶段 1a 显式 IDOverrides -> 阶段 1b 原生同仓已合规条目（护卫 macOS 同槽位不被挤占） ->
// 阶段 2a 跨仓重入已合规条目 -> 阶段 2b 非法或冲突条目的确定性消歧分配。
func PreallocateSecretItems(
	sentinel error,
	kind string,
	cands []SecretItemCandidate,
	overrides map[string]string,
	itemUsed map[string]map[string]bool,
) (map[string]PreallocatedSecretItem, error) {
	out := make(map[string]PreallocatedSecretItem, len(cands))
	if len(cands) == 0 {
		return out, nil
	}
	sorted := sortDedupSecretCandidates(cands)

	afterOv, err := reserveSecretOverrides(sentinel, kind, sorted, overrides, itemUsed, out)
	if err != nil {
		return nil, err
	}
	afterNative := reserveValidSecretCandidates(afterOv, true, itemUsed, out)
	pending := reserveValidSecretCandidates(afterNative, false, itemUsed, out)

	for _, c := range pending {
		used := ensureNestedUsed(itemUsed, c.TargetStore)
		newItem, aErr := AllocateUniqueIdent(c.LegacyItem, "item", true, ValidateSecretSegment, used)
		if aErr != nil {
			return nil, domi18n.WrapSentinel(sentinel, aErr)
		}
		out[c.CacheKey] = PreallocatedSecretItem{TargetItem: newItem}
	}
	return out, nil
}

// AllocateFallbackSecretItem 为未出现在预扫描列表中的凭据引用执行单条兜底分配。
func AllocateFallbackSecretItem(
	sentinel error,
	kind, legacyStore, legacyItem, targetStore, ownerPath string,
	overrides map[string]string,
	itemUsed map[string]map[string]bool,
) (PreallocatedSecretItem, error) {
	used := ensureNestedUsed(itemUsed, targetStore)
	if ov, hasOv := LookupOverride(overrides, kind, legacyStore+"/"+legacyItem); hasOv {
		if err := ValidateAndReserveOverride(sentinel, kind, ownerPath, ov, ValidateSecretSegment, used); err != nil {
			return PreallocatedSecretItem{}, err
		}
		return PreallocatedSecretItem{TargetItem: ov, ExplicitOverride: true}, nil
	}
	if ValidateSecretSegment(legacyItem) == nil && !used[legacyItem] {
		used[legacyItem] = true
		return PreallocatedSecretItem{TargetItem: legacyItem}, nil
	}
	newItem, err := AllocateUniqueIdent(legacyItem, "item", true, ValidateSecretSegment, used)
	if err != nil {
		return PreallocatedSecretItem{}, domi18n.WrapSentinel(sentinel, err)
	}
	return PreallocatedSecretItem{TargetItem: newItem}, nil
}

func sortDedupSecretCandidates(cands []SecretItemCandidate) []SecretItemCandidate {
	sorted := slices.Clone(cands)
	slices.SortFunc(sorted, func(a, b SecretItemCandidate) int {
		return cmp.Or(
			cmp.Compare(a.TargetStore, b.TargetStore),
			cmp.Compare(a.LegacyStore, b.LegacyStore),
			cmp.Compare(a.LegacyItem, b.LegacyItem),
			cmp.Compare(a.OwnerPath, b.OwnerPath),
		)
	})
	return slices.CompactFunc(sorted, func(a, b SecretItemCandidate) bool {
		return a.CacheKey == b.CacheKey
	})
}

func reserveSecretOverrides(
	sentinel error,
	kind string,
	cands []SecretItemCandidate,
	overrides map[string]string,
	itemUsed map[string]map[string]bool,
	dst map[string]PreallocatedSecretItem,
) ([]SecretItemCandidate, error) {
	rest := make([]SecretItemCandidate, 0, len(cands))
	for _, c := range cands {
		ov, hasOv := LookupOverride(overrides, kind, c.LegacyStore+"/"+c.LegacyItem)
		if !hasOv {
			rest = append(rest, c)
			continue
		}
		used := ensureNestedUsed(itemUsed, c.TargetStore)
		if err := ValidateAndReserveOverride(sentinel, kind, c.OwnerPath, ov, ValidateSecretSegment, used); err != nil {
			return nil, err
		}
		dst[c.CacheKey] = PreallocatedSecretItem{TargetItem: ov, ExplicitOverride: true}
	}
	return rest, nil
}

func reserveValidSecretCandidates(
	cands []SecretItemCandidate,
	wantNative bool,
	itemUsed map[string]map[string]bool,
	dst map[string]PreallocatedSecretItem,
) []SecretItemCandidate {
	rest := make([]SecretItemCandidate, 0, len(cands))
	for _, c := range cands {
		used := ensureNestedUsed(itemUsed, c.TargetStore)
		if c.NativeSame == wantNative && ValidateSecretSegment(c.LegacyItem) == nil && !used[c.LegacyItem] {
			used[c.LegacyItem] = true
			dst[c.CacheKey] = PreallocatedSecretItem{TargetItem: c.LegacyItem}
			continue
		}
		rest = append(rest, c)
	}
	return rest
}

func ensureNestedUsed(m map[string]map[string]bool, key string) map[string]bool {
	used := m[key]
	if used == nil {
		used = make(map[string]bool)
		m[key] = used
	}
	return used
}
