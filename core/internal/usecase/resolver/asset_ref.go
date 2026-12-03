package resolver

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
)

// ResolveAssetRef 在指定资产命名空间（Node / Host / Identity / Profile）内将原始 ID 或别名归约为规范实体，
// 严格隔离四大资产命名空间（绝不跨命名空间误命中）且严禁静默裁剪首尾空白（空白不对称即 Fail-Closed 拒载）。
func ResolveAssetRef(g inventory.Graph, kind AssetKind, raw string) (ResolvedAsset, error) {
	if !kind.IsValid() {
		return ResolvedAsset{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "asset_kind"))
	}
	if raw == "" {
		return ResolvedAsset{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "id"))
	}
	if strings.TrimSpace(raw) != raw {
		return ResolvedAsset{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "id"))
	}
	switch kind {
	case AssetKindNode:
		return resolveNodeAssetRef(g, raw)
	case AssetKindHost:
		return resolveHostAssetRef(g, raw)
	case AssetKindIdentity:
		return resolveIdentityAssetRef(g, raw)
	case AssetKindProfile:
		return resolveProfileAssetRef(g, raw)
	default:
		return ResolvedAsset{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "asset_kind"))
	}
}

func resolveNodeAssetRef(g inventory.Graph, key string) (ResolvedAsset, error) {
	if nid, err := inventory.ParseNodeID(key); err == nil {
		if n, ok := findNodeByID(g, nid); ok {
			return ResolvedAsset{
				kind: AssetKindNode, canonicalID: n.ID().String(), matchKind: domdns.MatchNodeID,
				node: algebraic.Some(n), valid: true,
			}, nil
		}
	}
	for _, n := range g.Nodes() {
		if slices.ContainsFunc(n.Aliases(), func(a inventory.Alias) bool { return a.String() == key }) {
			return ResolvedAsset{
				kind: AssetKindNode, canonicalID: n.ID().String(), matchKind: domdns.MatchNodeAlias,
				node: algebraic.Some(n), valid: true,
			}, nil
		}
	}
	return ResolvedAsset{}, domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, "node "+key)
}

func resolveHostAssetRef(g inventory.Graph, key string) (ResolvedAsset, error) {
	if hid, err := inventory.ParseHostID(key); err == nil {
		if h, ok := findHostByID(g, hid); ok {
			return ResolvedAsset{
				kind: AssetKindHost, canonicalID: h.ID().String(), matchKind: domdns.MatchHostID,
				host: algebraic.Some(h), valid: true,
			}, nil
		}
	}
	if h, ok := g.LookupHost(key); ok {
		return ResolvedAsset{
			kind: AssetKindHost, canonicalID: h.ID().String(), matchKind: domdns.MatchHostAlias,
			host: algebraic.Some(h), valid: true,
		}, nil
	}
	return ResolvedAsset{}, domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, "host "+key)
}

func resolveIdentityAssetRef(g inventory.Graph, key string) (ResolvedAsset, error) {
	if iid, err := inventory.ParseIdentityID(key); err == nil {
		if id, ok := findIdentityByID(g, iid); ok {
			return ResolvedAsset{
				kind: AssetKindIdentity, canonicalID: id.ID().String(), matchKind: domdns.MatchNodeID,
				identity: algebraic.Some(id), valid: true,
			}, nil
		}
	}
	return ResolvedAsset{}, domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, "identity "+key)
}

func resolveProfileAssetRef(g inventory.Graph, key string) (ResolvedAsset, error) {
	if pid, err := inventory.ParseProfileID(key); err == nil {
		if p, ok := g.LookupProfile(pid); ok {
			return ResolvedAsset{
				kind: AssetKindProfile, canonicalID: p.ID().String(), matchKind: domdns.MatchNodeID,
				profile: algebraic.Some(p), valid: true,
			}, nil
		}
	}
	return ResolvedAsset{}, domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, "profile "+key)
}

// EffectiveNodeTags 返回托管节点聚合有效标签集合（Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags），去重后按字典序排序。
func EffectiveNodeTags(g inventory.Graph, n inventory.Node) []inventory.Tag {
	return g.EffectiveNodeTags(n)
}

func findNodeByID(g inventory.Graph, id inventory.NodeID) (z inventory.Node, ok bool) {
	for _, n := range g.Nodes() {
		if n.ID().Equal(id) {
			return n, true
		}
	}
	return z, false
}

func findHostByID(g inventory.Graph, id inventory.HostID) (z inventory.Host, ok bool) {
	for _, h := range g.Hosts() {
		if h.ID().Equal(id) {
			return h, true
		}
	}
	return z, false
}

func findIdentityByID(g inventory.Graph, id inventory.IdentityID) (z inventory.Identity, ok bool) {
	for _, item := range g.Identities() {
		if item.ID().Equal(id) {
			return item, true
		}
	}
	return z, false
}

// MergeSortedUniqueTags 合并两组标签并按字典序去重。
func MergeSortedUniqueTags(a, b []inventory.Tag) []inventory.Tag {
	return mergeSortedUniqueTagSlices(a, b)
}

func mergeSortedUniqueTagSlices(groups ...[]inventory.Tag) []inventory.Tag {
	total := 0
	for _, grp := range groups {
		total += len(grp)
	}
	if total == 0 {
		return nil
	}
	merged := make([]inventory.Tag, 0, total)
	for _, grp := range groups {
		merged = append(merged, grp...)
	}
	slices.SortFunc(merged, func(x, y inventory.Tag) int { return strings.Compare(x.String(), y.String()) })
	return slices.CompactFunc(merged, func(x, y inventory.Tag) bool { return x.Equal(y) })
}

// FilterNodesByTags 返回在 Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags 中命中任一目标标签的托管节点。
func FilterNodesByTags(g inventory.Graph, want []inventory.Tag) []inventory.Node {
	if len(want) == 0 {
		return g.Nodes()
	}
	wantSet := make(map[string]bool, len(want))
	for _, t := range want {
		wantSet[t.String()] = true
	}
	var out []inventory.Node
	for _, n := range g.Nodes() {
		if hasAnyTag(EffectiveNodeTags(g, n), wantSet) {
			out = append(out, n)
		}
	}
	return out
}

// FilterHostsByTags 返回命中任一标签的主机资产切片。
func FilterHostsByTags(g inventory.Graph, want []inventory.Tag) []inventory.Host {
	if len(want) == 0 {
		return g.Hosts()
	}
	wantSet := make(map[string]bool, len(want))
	for _, t := range want {
		wantSet[t.String()] = true
	}
	var out []inventory.Host
	for _, h := range g.Hosts() {
		if hasAnyTag(h.Tags(), wantSet) {
			out = append(out, h)
		}
	}
	return out
}

// FilterIdentitiesByTags 返回命中任一标签的身份资产切片。
func FilterIdentitiesByTags(g inventory.Graph, want []inventory.Tag) []inventory.Identity {
	if len(want) == 0 {
		return g.Identities()
	}
	wantSet := make(map[string]bool, len(want))
	for _, t := range want {
		wantSet[t.String()] = true
	}
	var out []inventory.Identity
	for _, id := range g.Identities() {
		if hasAnyTag(id.Tags(), wantSet) {
			out = append(out, id)
		}
	}
	return out
}

// FilterProfilesByTags 返回命中任一标签的复用模板资产切片。
func FilterProfilesByTags(g inventory.Graph, want []inventory.Tag) []inventory.Profile {
	if len(want) == 0 {
		return g.Profiles()
	}
	wantSet := make(map[string]bool, len(want))
	for _, t := range want {
		wantSet[t.String()] = true
	}
	var out []inventory.Profile
	for _, p := range g.Profiles() {
		if hasAnyTag(p.Tags(), wantSet) {
			out = append(out, p)
		}
	}
	return out
}

func hasAnyTag(tags []inventory.Tag, want map[string]bool) bool {
	for _, t := range tags {
		if want[t.String()] {
			return true
		}
	}
	return false
}
