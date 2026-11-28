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

// remapState 维护一次配置转换中全部实体的确定性两阶段重映射表（保留已合法原名、冲突自动消歧并联动更新引用）。
type remapState struct {
	opts ConfigTransformOptions
	rep  *reportBuilder

	storeMap       map[string]string
	hostMap        map[string]string
	identMap       map[string]string
	nodeMap        map[string]string
	tagMap         map[string]string
	hostUsed       map[string]bool
	nodeUsed       map[string]bool
	storeUsed      map[string]bool
	hostAliasToID  map[string]string
	hostAliasMap   map[string]string
	nodeAliasMap   map[string]string
	nodeAliasOwner map[string]string
	itemUsed       map[string]map[string]bool
	itemRemap      map[string]string
	remaps         []IDRemapRecord
}

func buildRemapState(legacy legacyschema.LegacyConfig, opts ConfigTransformOptions, rep *reportBuilder) (*remapState, error) {
	st := &remapState{
		opts:           opts,
		rep:            rep,
		storeMap:       make(map[string]string, len(legacy.Credential.Stores)),
		hostMap:        make(map[string]string, len(legacy.Hosts)),
		identMap:       make(map[string]string, len(legacy.Identities)),
		nodeMap:        make(map[string]string, len(legacy.Nodes)),
		tagMap:         make(map[string]string),
		hostUsed:       make(map[string]bool),
		nodeUsed:       make(map[string]bool),
		storeUsed:      make(map[string]bool),
		hostAliasToID:  make(map[string]string),
		hostAliasMap:   make(map[string]string),
		nodeAliasMap:   make(map[string]string),
		nodeAliasOwner: make(map[string]string),
		itemUsed:       make(map[string]map[string]bool),
		itemRemap:      make(map[string]string),
	}
	if err := st.allocateNamespace(RemapKindStore, "credential.stores", "store", true,
		slices.Sorted(maps.Keys(legacy.Credential.Stores)), xformutil.ValidateSecretSegment, st.storeUsed, st.storeMap); err != nil {
		return nil, err
	}
	if err := st.allocateHosts(legacy.Hosts); err != nil {
		return nil, err
	}
	identKeys := slices.Sorted(maps.Keys(legacy.Identities))
	if err := st.allocateNamespace(RemapKindIdentity, "identities", "id", false,
		identKeys, xformutil.ValidateIdentityID, make(map[string]bool, len(identKeys)), st.identMap); err != nil {
		return nil, err
	}
	if err := st.allocateNodes(legacy.Nodes); err != nil {
		return nil, err
	}
	allTags := xformutil.CollectUniqueSortedTags(legacy.Nodes)
	if err := st.allocateNamespace(RemapKindTag, "nodes.tags", "tag", false,
		allTags, xformutil.ValidateTag, make(map[string]bool, len(allTags)), st.tagMap); err != nil {
		return nil, err
	}
	return st, nil
}

func (s *remapState) allocateHosts(hosts map[string]legacyschema.LegacyHost) error {
	keys := slices.Sorted(maps.Keys(hosts))
	if err := s.allocateNamespace(RemapKindHost, "hosts", "host", false, keys, xformutil.ValidateHostID, s.hostUsed, s.hostMap); err != nil {
		return err
	}
	for _, oldID := range keys {
		newHostID := s.hostMap[oldID]
		for _, rawAlias := range hosts[oldID].Alias {
			if rawAlias == "" {
				continue
			}
			if _, exists := s.hostAliasToID[rawAlias]; !exists {
				s.hostAliasToID[rawAlias] = newHostID
			}
			if err := s.allocateAlias(RemapKindHostAlias, "hosts."+oldID+".alias", "alias", rawAlias, newHostID, s.hostUsed, s.hostAliasMap); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *remapState) allocateNodes(nodes map[string]legacyschema.LegacyNode) error {
	keys := slices.Sorted(maps.Keys(nodes))
	if err := s.allocateNamespace(RemapKindNode, "nodes", "node", false, keys, xformutil.ValidateNodeID, s.nodeUsed, s.nodeMap); err != nil {
		return err
	}
	for _, oldID := range keys {
		newNodeID := s.nodeMap[oldID]
		for _, rawAlias := range nodes[oldID].Alias {
			if rawAlias == "" {
				continue
			}
			if _, exists := s.nodeAliasOwner[rawAlias]; !exists {
				s.nodeAliasOwner[rawAlias] = newNodeID
			}
			if err := s.allocateAlias(RemapKindNodeAlias, "nodes."+oldID+".alias", "alias", rawAlias, newNodeID, s.nodeUsed, s.nodeAliasMap); err != nil {
				return err
			}
		}
	}
	return nil
}

// allocateNamespace 采用两阶段确定性分配：阶段 1 预留全部显式覆盖与已合法原名，阶段 2 对非法旧名生成 ASCII 规范名并消歧。
func (s *remapState) allocateNamespace(
	kind RemapKind,
	pathPrefix, fallbackPrefix string,
	forSecretRef bool,
	sortedOld []string,
	validate func(string) error,
	used map[string]bool,
	dst map[string]string,
) error {
	pending := make([]string, 0)
	for _, oldVal := range sortedOld {
		if ov, hasOv := xformutil.LookupOverride(s.opts.IDOverrides, string(kind), oldVal); hasOv {
			if err := s.applyOverride(kind, pathPrefix+"."+oldVal, oldVal, ov, validate, used, dst); err != nil {
				return err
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
		newVal, err := xformutil.AllocateUniqueIdent(oldVal, fallbackPrefix, forSecretRef, validate, used)
		if err != nil {
			return domi18n.WrapSentinel(ErrTransformFailed, err)
		}
		dst[oldVal] = newVal
		s.recordRemap(kind, pathPrefix+"."+oldVal, oldVal, newVal, false)
	}
	return nil
}

func (s *remapState) allocateAlias(
	kind RemapKind,
	path, fallbackPrefix, rawAlias, ownerID string,
	used map[string]bool,
	dst map[string]string,
) error {
	if _, done := dst[rawAlias]; done {
		return nil
	}
	if rawAlias == ownerID {
		dst[rawAlias] = ""
		return nil
	}
	if ov, hasOv := xformutil.LookupOverride(s.opts.IDOverrides, string(kind), rawAlias); hasOv {
		return s.applyOverride(kind, path, rawAlias, ov, xformutil.ValidateAlias, used, dst)
	}
	if xformutil.ValidateAlias(rawAlias) == nil && !used[rawAlias] {
		used[rawAlias] = true
		dst[rawAlias] = rawAlias
		return nil
	}
	newAlias, err := xformutil.AllocateUniqueIdent(rawAlias, fallbackPrefix, false, xformutil.ValidateAlias, used)
	if err != nil {
		return domi18n.WrapSentinel(ErrTransformFailed, err)
	}
	dst[rawAlias] = newAlias
	s.recordRemap(kind, path, rawAlias, newAlias, false)
	return nil
}

func (s *remapState) applyOverride(
	kind RemapKind,
	path, oldVal, override string,
	validate func(string) error,
	used map[string]bool,
	dst map[string]string,
) error {
	if err := validate(override); err != nil {
		return i18n.WrapS(ErrTransformFailed, err, i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", override), i18n.Str("field", "id_override"), i18n.BoundStr("section", path))
	}
	if used[override] {
		return i18n.EF(ErrTransformFailed, domi18n.KeyCommonDuplicateItem,
			i18n.Str("kind", string(kind)), i18n.BoundStr("value", override))
	}
	used[override] = true
	dst[oldVal] = override
	if override != oldVal {
		s.recordRemap(kind, path, oldVal, override, true)
	}
	return nil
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

// remapSecretItem 为目标凭据库内的条目名执行确定性 ASCII 规范化与跨源重入库冲突消歧。
func (s *remapState) remapSecretItem(legacyStore, legacyItem, targetStore, ownerPath string) (string, error) {
	cacheKey := legacyStore + "\x00" + legacyItem + "\x00" + targetStore
	if mapped, ok := s.itemRemap[cacheKey]; ok {
		return mapped, nil
	}
	used := s.itemUsed[targetStore]
	if used == nil {
		used = make(map[string]bool)
		s.itemUsed[targetStore] = used
	}

	overrideKey := legacyStore + "/" + legacyItem
	if ov, hasOv := xformutil.LookupOverride(s.opts.IDOverrides, string(RemapKindSecretItem), overrideKey); hasOv {
		if err := xformutil.ValidateSecretSegment(ov); err != nil {
			return "", i18n.WrapS(ErrTransformFailed, err, i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", ov), i18n.Str("field", "id_override"), i18n.BoundStr("section", ownerPath))
		}
		if used[ov] {
			return "", i18n.EF(ErrTransformFailed, domi18n.KeyCommonDuplicateItem,
				i18n.Str("kind", string(RemapKindSecretItem)), i18n.BoundStr("value", ov))
		}
		used[ov] = true
		s.itemRemap[cacheKey] = ov
		if ov != legacyItem {
			s.recordSecretItemRemap(ownerPath, overrideKey, targetStore+"/"+ov, true)
		}
		return ov, nil
	}

	if xformutil.ValidateSecretSegment(legacyItem) == nil && !used[legacyItem] {
		used[legacyItem] = true
		s.itemRemap[cacheKey] = legacyItem
		return legacyItem, nil
	}
	newItem, err := xformutil.AllocateUniqueIdent(legacyItem, "item", true, xformutil.ValidateSecretSegment, used)
	if err != nil {
		return "", domi18n.WrapSentinel(ErrTransformFailed, err)
	}
	s.itemRemap[cacheKey] = newItem
	s.recordSecretItemRemap(ownerPath, overrideKey, targetStore+"/"+newItem, false)
	return newItem, nil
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

func (s *remapState) remapProxyJumpHost(host string) string {
	return xformutil.RemapProxyJumpHost(host, s.nodeMap, s.nodeAliasMap, s.nodeAliasOwner)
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
