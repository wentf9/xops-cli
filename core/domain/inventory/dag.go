package inventory

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
	"github.com/wentf9/xops-cli/core/domain/option"
)

// HostIndex 提供基于主机 ID 与全部 Host.Aliases() 的不可变 O(1) 主机查找索引；
// 构造期强制校验所有主机合法、HostID 唯一且全部主机别名不与主机 ID 或其他主机别名碰撞；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type HostIndex struct {
	hosts  []Host
	lookup map[string]int
	valid  bool
}

// NewHostIndex 校验主机集合唯一性与多别名无碰撞并构造不可变 HostIndex（与 Node 命名空间严格隔离）。
func NewHostIndex(hosts []Host) (HostIndex, error) {
	sorted, _, lookup, err := validateUniqueHosts(hosts)
	if err != nil {
		return HostIndex{}, err
	}
	return HostIndex{hosts: sorted, lookup: lookup, valid: true}, nil
}

func (idx HostIndex) IsValid() bool { return idx.valid }
func (idx HostIndex) IsZero() bool  { return !idx.valid }
func (idx HostIndex) Hosts() []Host { return pickIf(idx.valid, slices.Clone(idx.hosts), nil) }

// Lookup 按 Host.ID() 或任意 Host.Aliases() 在 O(1) 内查找目标主机；零值索引或未命中返回 (Host{}, false)。
func (idx HostIndex) Lookup(idOrAlias string) (Host, bool) {
	if !idx.valid || idOrAlias == "" {
		return Host{}, false
	}
	pos, ok := idx.lookup[idOrAlias]
	if !ok || pos < 0 || pos >= len(idx.hosts) {
		return Host{}, false
	}
	return idx.hosts[pos], true
}

// LookupByID 仅按强类型 HostID 精确查找主机（排除仅命中别名的情况）。
func (idx HostIndex) LookupByID(id HostID) (Host, bool) {
	if !id.IsValid() {
		return Host{}, false
	}
	h, ok := idx.Lookup(id.String())
	if !ok || !h.id.Equal(id) {
		return Host{}, false
	}
	return h, true
}

// LookupByAlias 仅按强类型 Alias 查找声明该别名的主机（排除仅命中主键 ID 的情况）。
func (idx HostIndex) LookupByAlias(alias Alias) (Host, bool) {
	if !alias.IsValid() {
		return Host{}, false
	}
	h, ok := idx.Lookup(alias.String())
	if !ok || !h.HasAlias(alias) {
		return Host{}, false
	}
	return h, true
}

// ValidateProxyDAG 对托管节点（按组合后的 EffectiveNodeProxy 构边）与带 ProxyJumpChain 的 Profile（作为无入边虚拟顶点）
// 执行确定性 Tarjan SCC 环路检测、跳板存在性校验与最大跳板深度检查（ADR-021 R-M1）。
func ValidateProxyDAG(nodes []Node, profiles []Profile, maxDepth int) (DAGReport, error) {
	_, report, err := buildAndValidateProxyGraph(nodes, profiles, maxDepth)
	return report, err
}

// ResolveJumpDAG 校验全图无环且深度合规后，按拓扑去重顺序解析 start 的上游到目标跳板链 [bastion..., start]（O(V+E)）。
func ResolveJumpDAG(nodes []Node, profiles []Profile, start TargetKey, maxDepth int) ([]TargetKey, error) {
	if !start.IsValid() {
		return nil, domi18n.EF(ErrInvalidGraph, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "start"))
	}
	g, _, err := buildAndValidateProxyGraph(nodes, profiles, maxDepth)
	if err != nil {
		return nil, err
	}
	rawChain, err := g.ResolveChain(invgraph.VertexKey{NS: uint8(start.Namespace()), Name: start.Name()})
	if err != nil {
		return nil, err
	}
	return toTargetKeys(rawChain), nil
}

func buildAndValidateProxyGraph(nodes []Node, profiles []Profile, maxDepth int) (*invgraph.ProxyGraph, DAGReport, error) {
	sortedProfs, _, err := indexUnique(profiles, Profile.IsValid, Profile.ID, ProfileID.Compare, ErrInvalidProfile)
	if err != nil {
		return nil, DAGReport{}, err
	}
	profMap := make(map[ProfileID]Profile, len(sortedProfs))
	for _, p := range sortedProfs {
		profMap[p.ID()] = p
	}
	managed, err := buildManagedVertices(nodes, profMap)
	if err != nil {
		return nil, DAGReport{}, err
	}
	g, res, err := invgraph.BuildAndValidateProxyGraph(managed, buildProfileVertices(sortedProfs), maxDepth, ErrInvalidNode, ErrInvalidProfile, invgraph.GraphErrors{
		InvalidGraph: ErrInvalidGraph, DuplicateID: ErrDuplicateAssetID,
		MissingHop: ErrMissingProxyHop, Cycle: ErrProxyJumpCycle, DepthExceeded: ErrProxyJumpDepthExceeded,
	})
	return g, DAGReport{MaxObservedDepth: res.MaxObservedDepth, TopoOrder: toTargetKeys(res.TopoOrder), Cycles: toDAGCycles(res.Cycles)}, err
}

func buildManagedVertices(nodes []Node, profMap map[ProfileID]Profile) ([]invgraph.ManagedVertexSpec, error) {
	managed := make([]invgraph.ManagedVertexSpec, len(nodes))
	for i, n := range nodes {
		if !n.IsValid() {
			managed[i] = invgraph.ManagedVertexSpec{Valid: false}
			continue
		}
		effProxy, err := composeNodeProxyWithMap(n, profMap)
		if err != nil {
			return nil, err
		}
		id := n.ID().String()
		hops, rErr := extractRouteHopHosts("managed:"+id, effProxy)
		managed[i] = invgraph.ManagedVertexSpec{Valid: true, ID: id, Aliases: aliasStrings(n.Aliases()), HopHosts: hops, RouteErr: rErr}
	}
	return managed, nil
}

func buildProfileVertices(profiles []Profile) []invgraph.ProfileVertexSpec {
	var out []invgraph.ProfileVertexSpec
	for _, p := range profiles {
		id := p.ID().String()
		hops, rErr := extractRouteHopHosts("profile:"+id, p.Proxy())
		if len(hops) > 0 || rErr != nil {
			out = append(out, invgraph.ProfileVertexSpec{Valid: p.IsValid(), ID: id, HopHosts: hops, RouteErr: rErr})
		}
	}
	return out
}

func composeNodeProxyWithMap(n Node, profMap map[ProfileID]Profile) (option.ProxyRoute, error) {
	if len(n.profiles) == 0 {
		return n.Proxy(), nil
	}
	layers := make([]option.ProxyRoute, 0, len(n.profiles)+1)
	layers = append(layers, n.Proxy())
	for _, pid := range n.profiles {
		p, ok := profMap[pid]
		if !ok {
			return nil, domi18n.EF(ErrMissingAssetRef, domi18n.KeyInventoryNodeMissingProfile, domi18n.BoundStr("node", n.id.String()), domi18n.BoundStr("profile", pid.String()))
		}
		layers = append(layers, p.Proxy())
	}
	return option.FoldProxyRoutes(layers...), nil
}

func extractRouteHopHosts(srcLabel string, route option.ProxyRoute) ([]string, error) {
	switch v := route.(type) {
	case nil, *option.ProxyUnset, *option.ProxyDisabled, *option.ProxyCommandSpec:
		return nil, nil
	case *option.ProxyJumpChain:
		if !v.IsValid() {
			return nil, domi18n.EF(ErrInvalidGraph, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "proxy_jump"), domi18n.BoundStr("value", srcLabel))
		}
		hops := v.Hops().Slice()
		out := make([]string, len(hops))
		for i, h := range hops {
			out[i] = h.Host()
		}
		return out, nil
	default:
		return nil, domi18n.EF(ErrInvalidGraph, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "proxy_route"), domi18n.BoundStr("value", srcLabel))
	}
}

func aliasStrings(aliases []Alias) []string {
	return invgraph.MapSlice(aliases, Alias.String)
}
func toTargetKeys(in []invgraph.VertexKey) []TargetKey {
	var zeroTK TargetKey
	return invgraph.MapSlice(in, func(k invgraph.VertexKey) TargetKey {
		ns := pickIf(k.NS == invgraph.NSManaged, NamespaceManaged, NamespaceInvalid)
		tk, err := NewTargetKey(ns, k.Name)
		return pickIf(err == nil, tk, zeroTK)
	})
}
func toDAGCycles(in [][]invgraph.VertexKey) []DAGCycle {
	return invgraph.MapSlice(in, func(comp []invgraph.VertexKey) DAGCycle { return DAGCycle{Nodes: toTargetKeys(comp)} })
}
