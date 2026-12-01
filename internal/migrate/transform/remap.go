package transform

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

// remapState 维护一次配置转换中全部实体的确定性两阶段重映射表（保留已合法原名、按实体作用域隔离别名并联动更新引用）。
type remapState struct {
	opts ConfigTransformOptions
	rep  *reportBuilder

	storeMap        map[string]string
	hostMap         map[string]string
	identMap        map[string]string
	nodeMap         map[string]string
	tagMap          map[string]string
	hostUsed        map[string]bool
	nodeUsed        map[string]bool
	storeUsed       map[string]bool
	hostAliasOwners map[string][]string
	hostAliasMap    map[xformutil.ScopedAliasKey]string
	nodeAliasOwners map[string][]string
	nodeAliasMap    map[xformutil.ScopedAliasKey]string
	nodeEndpoints   []xformutil.LegacyNodeEndpoint
	itemUsed        map[string]map[string]bool
	itemRemap       map[string]xformutil.PreallocatedSecretItem
	itemRecorded    map[string]bool
	remaps          []IDRemapRecord
}

func buildRemapState(legacy legacyschema.LegacyConfig, opts ConfigTransformOptions, rep *reportBuilder) (*remapState, error) {
	st := &remapState{
		opts:         opts,
		rep:          rep,
		hostUsed:     make(map[string]bool),
		nodeUsed:     make(map[string]bool),
		storeUsed:    make(map[string]bool),
		itemUsed:     make(map[string]map[string]bool),
		itemRemap:    make(map[string]xformutil.PreallocatedSecretItem),
		itemRecorded: make(map[string]bool),
	}
	var err error
	st.storeMap, err = st.allocNS(RemapKindStore, "credential.stores", "store", true,
		slices.Sorted(maps.Keys(legacy.Credential.Stores)), xformutil.ValidateSecretSegment, st.storeUsed)
	if err != nil {
		return nil, err
	}
	if err := st.allocateHosts(legacy.Hosts); err != nil {
		return nil, err
	}
	identKeys := slices.Sorted(maps.Keys(legacy.Identities))
	st.identMap, err = st.allocNS(RemapKindIdentity, "identities", "id", false,
		identKeys, xformutil.ValidateIdentityID, make(map[string]bool, len(identKeys)))
	if err != nil {
		return nil, err
	}
	if err := st.allocateNodes(legacy.Nodes); err != nil {
		return nil, err
	}
	st.nodeEndpoints = xformutil.BuildLegacyNodeEndpoints(legacy, st.nodeMap, st.hostAliasOwners)
	allTags := xformutil.CollectUniqueSortedTags(legacy.Nodes)
	st.tagMap, err = st.allocNS(RemapKindTag, "nodes.tags", "tag", false,
		allTags, xformutil.ValidateTag, make(map[string]bool, len(allTags)))
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (s *remapState) allocNS(
	kind RemapKind,
	pathPrefix, fallbackPrefix string,
	forSecretRef bool,
	sortedOld []string,
	validate func(string) error,
	used map[string]bool,
) (map[string]string, error) {
	mapped, events, err := xformutil.AllocateNamespaceTable(
		ErrTransformFailed, string(kind), pathPrefix, fallbackPrefix, forSecretRef,
		sortedOld, s.opts.IDOverrides, validate, used,
	)
	if err != nil {
		return nil, err
	}
	s.recordEvents(kind, events)
	return mapped, nil
}

func (s *remapState) allocateHosts(hosts map[string]legacyschema.LegacyHost) error {
	keys := slices.Sorted(maps.Keys(hosts))
	var err error
	s.hostMap, err = s.allocNS(RemapKindHost, "hosts", "host", false, keys, xformutil.ValidateHostID, s.hostUsed)
	if err != nil {
		return err
	}
	owners, mapped, events, err := xformutil.AllocateScopedAliasTable(
		ErrTransformFailed, string(RemapKindHostAlias), "hosts", keys, s.hostMap, s.opts.IDOverrides, s.hostUsed,
		func(oldID string) []string { return hosts[oldID].Alias },
	)
	if err != nil {
		return err
	}
	s.hostAliasOwners, s.hostAliasMap = owners, mapped
	s.recordEvents(RemapKindHostAlias, events)
	return nil
}

func (s *remapState) allocateNodes(nodes map[string]legacyschema.LegacyNode) error {
	keys := slices.Sorted(maps.Keys(nodes))
	var err error
	s.nodeMap, err = s.allocNS(RemapKindNode, "nodes", "node", false, keys, xformutil.ValidateNodeID, s.nodeUsed)
	if err != nil {
		return err
	}
	owners, mapped, events, err := xformutil.AllocateScopedAliasTable(
		ErrTransformFailed, string(RemapKindNodeAlias), "nodes", keys, s.nodeMap, s.opts.IDOverrides, s.nodeUsed,
		func(oldID string) []string { return nodes[oldID].Alias },
	)
	if err != nil {
		return err
	}
	s.nodeAliasOwners, s.nodeAliasMap = owners, mapped
	s.recordEvents(RemapKindNodeAlias, events)
	return nil
}

func (s *remapState) recordEvents(kind RemapKind, events []xformutil.RemapEvent) {
	for _, ev := range events {
		s.recordRemap(kind, ev.Path, ev.OldValue, ev.NewValue, ev.ExplicitOverride)
	}
}

func (s *remapState) recordRemap(kind RemapKind, path, oldVal, newVal string, explicitOverride bool) {
	s.remaps = append(s.remaps, IDRemapRecord{Kind: kind, OldValue: oldVal, NewValue: newVal})
	sev := consentSeverity(s.opts.AllowLossy || s.opts.AcceptIDRemap)
	if explicitOverride {
		sev = SeverityInfo
	}
	s.rep.add(sev, IncompatIdentifierRemap, path, i18n.NewMessage(
		i18n.KeyMigrateTransformIDRemapped,
		i18n.Str("kind", string(kind)),
		i18n.BoundStr("old_id", oldVal),
		i18n.BoundStr("new_id", newVal),
	))
}

// preallocateSecretItems 在凭据引用解析前按目标仓完成两阶段确定性预留（保障原生合规条目与 macOS 同槽位绝不被挤占）。
func (s *remapState) preallocateSecretItems(legacy legacyschema.LegacyConfig, vaultState *vaultTransformState) error {
	rawRefs := xformutil.CollectActiveLegacySecretRefs(legacy)
	if len(rawRefs) == 0 {
		return nil
	}
	cands := make([]xformutil.SecretItemCandidate, 0, len(rawRefs))
	for _, r := range rawRefs {
		targetStore, nativeSame, ok := vaultState.resolvePreallocTargetStore(r.StoreID)
		if !ok {
			continue
		}
		cands = append(cands, xformutil.SecretItemCandidate{
			LegacyStore: r.StoreID,
			LegacyItem:  r.ItemID,
			TargetStore: targetStore,
			NativeSame:  nativeSame,
			OwnerPath:   r.OwnerPath,
			CacheKey:    xformutil.SecretItemCacheKey(r.StoreID, r.ItemID, targetStore),
		})
	}
	preMap, err := xformutil.PreallocateSecretItems(ErrTransformFailed, string(RemapKindSecretItem), cands, s.opts.IDOverrides, s.itemUsed)
	if err != nil {
		return err
	}
	s.itemRemap = preMap
	return nil
}

// remapSecretItem 返回两阶段预留的确定性目标凭据条目名，并在发生改名时向报告发射一次重映射诊断。
func (s *remapState) remapSecretItem(legacyStore, legacyItem, targetStore, ownerPath string) (string, error) {
	cacheKey := xformutil.SecretItemCacheKey(legacyStore, legacyItem, targetStore)
	pre, ok := s.itemRemap[cacheKey]
	if !ok {
		var err error
		pre, err = xformutil.AllocateFallbackSecretItem(
			ErrTransformFailed, string(RemapKindSecretItem), legacyStore, legacyItem, targetStore, ownerPath,
			s.opts.IDOverrides, s.itemUsed,
		)
		if err != nil {
			return "", err
		}
		s.itemRemap[cacheKey] = pre
	}
	if pre.TargetItem != legacyItem && !s.itemRecorded[cacheKey] {
		s.itemRecorded[cacheKey] = true
		s.recordSecretItemRemap(ownerPath, legacyStore+"/"+legacyItem, targetStore+"/"+pre.TargetItem, pre.ExplicitOverride)
	}
	return pre.TargetItem, nil
}

func (s *remapState) recordSecretItemRemap(path, oldRef, newRef string, explicitOverride bool) {
	s.remaps = append(s.remaps, IDRemapRecord{Kind: RemapKindSecretItem, OldValue: oldRef, NewValue: newRef})
	sev := consentSeverity(s.opts.AllowLossy || s.opts.AcceptIDRemap)
	if explicitOverride {
		sev = SeverityInfo
	}
	s.rep.add(sev, IncompatIdentifierRemap, path, i18n.NewMessage(
		i18n.KeyMigrateTransformSecretRefRemapped,
		i18n.BoundStr("old_ref", oldRef),
		i18n.BoundStr("new_ref", newRef),
	))
}

// remapRuleName 校验并规范化单条 keyboard-interactive 规则名称（不跨身份共享命名空间）。
func (s *remapState) remapRuleName(identityPath, rawName string, used map[string]bool) (string, error) {
	trimmed := strings.TrimSpace(rawName)
	if trimmed == "" {
		return "", nil
	}
	if xformutil.ValidateTag(trimmed) == nil && !used[trimmed] {
		used[trimmed] = true
		return trimmed, nil
	}
	newName, err := xformutil.AllocateUniqueIdent(trimmed, "rule", false, xformutil.ValidateTag, used)
	if err != nil {
		return "", domi18n.WrapSentinel(ErrTransformFailed, err)
	}
	s.recordRemap(RemapKindRuleName, identityPath, trimmed, newName, false)
	return newName, nil
}

// resolveGuardrailNodeAlias 解析非通配符 guardrail.nodes 键对旧节点别名的引用（多节点共享别名时标记 ambiguous=true）。
func (s *remapState) resolveGuardrailNodeAlias(raw string) (target string, ambiguous bool) {
	owners := s.nodeAliasOwners[raw]
	if len(owners) > 1 {
		return "", true
	}
	if len(owners) == 0 {
		return "", false
	}
	oldOwner := owners[0]
	if mapped := s.nodeAliasMap[xformutil.ScopedAliasKey{OwnerID: oldOwner, RawAlias: raw}]; mapped != "" {
		return mapped, false
	}
	return s.nodeMap[oldOwner], false
}

func (s *remapState) proxyJumpLookup() xformutil.ProxyJumpLookup {
	return xformutil.ProxyJumpLookup{
		NodeMap:         s.nodeMap,
		NodeAliasMap:    s.nodeAliasMap,
		NodeAliasOwners: s.nodeAliasOwners,
		Endpoints:       s.nodeEndpoints,
	}
}

func (s *remapState) sortedRemaps() []IDRemapRecord {
	if len(s.remaps) == 0 {
		return nil
	}
	out := slices.Clone(s.remaps)
	slices.SortFunc(out, func(a, b IDRemapRecord) int {
		return cmp.Or(
			cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.OldValue, b.OldValue),
			cmp.Compare(a.NewValue, b.NewValue),
		)
	})
	return slices.Compact(out)
}
