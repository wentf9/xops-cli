package inventory

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
)

//xops:opaque
//xops:failclosed
type HostIndex struct {
	hosts  []Host
	lookup map[string]int
	valid  bool
}

func NewHostIndex(hosts []Host) (HostIndex, error) {
	sorted, _, lookup, err := validateUniqueHosts(hosts)
	if err != nil {
		return HostIndex{}, err
	}
	return HostIndex{hosts: sorted, lookup: lookup, valid: true}, nil
}

func (idx HostIndex) IsValid() bool { return idx.valid }
func (idx HostIndex) IsZero() bool  { return !idx.valid }
func (idx HostIndex) Hosts() []Host {
	if idx.valid {
		return slices.Clone(idx.hosts)
	}
	return nil
}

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

func ValidateProxyDAG(nodes []Node, profiles []Profile, maxDepth int) (DAGReport, error) {
	_, report, err := buildAndValidateProxyGraph(nodes, profiles, maxDepth)
	return report, err
}

func ResolveJumpDAG(nodes []Node, profiles []Profile, start TargetKey, maxDepth int) ([]TargetKey, error) {
	if !start.IsValid() {
		return nil, domi18n.EF(ErrInvalidGraph, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "start"))
	}
	g, _, err := buildAndValidateProxyGraph(nodes, profiles, maxDepth)
	if err != nil {
		return nil, err
	}
	rawChain, err := g.resolveChain(vertexKey{ns: uint8(start.Namespace()), name: start.Name()})
	if err != nil {
		return nil, err
	}
	return toTargetKeys(rawChain), nil
}

func buildAndValidateProxyGraph(nodes []Node, profiles []Profile, maxDepth int) (*proxyGraph, DAGReport, error) {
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
	g, res, err := buildAndValidateProxyGraphRaw(managed, buildProfileVertices(sortedProfs), maxDepth, ErrInvalidNode, ErrInvalidProfile, graphErrors{
		invalidGraph: ErrInvalidGraph, duplicateID: ErrDuplicateAssetID,
		missingHop: ErrMissingProxyHop, cycle: ErrProxyJumpCycle, depthExceeded: ErrProxyJumpDepthExceeded,
	})
	return g, DAGReport{MaxObservedDepth: res.maxObservedDepth, TopoOrder: toTargetKeys(res.topoOrder), Cycles: toDAGCycles(res.cycles)}, err
}

func buildManagedVertices(nodes []Node, profMap map[ProfileID]Profile) ([]managedVertexSpec, error) {
	managed := make([]managedVertexSpec, len(nodes))
	for i, n := range nodes {
		if !n.IsValid() {
			managed[i] = managedVertexSpec{valid: false}
			continue
		}
		effProxy, err := composeNodeProxyWithMap(n, profMap)
		if err != nil {
			return nil, err
		}
		id := n.ID().String()
		hops, rErr := extractRouteHopHosts("managed:"+id, effProxy)
		managed[i] = managedVertexSpec{valid: true, id: id, aliases: aliasStrings(n.Aliases()), hopHosts: hops, routeErr: rErr}
	}
	return managed, nil
}

func buildProfileVertices(profiles []Profile) []profileVertexSpec {
	var out []profileVertexSpec
	for _, p := range profiles {
		id := p.ID().String()
		hops, rErr := extractRouteHopHosts("profile:"+id, p.Proxy())
		if len(hops) > 0 || rErr != nil {
			out = append(out, profileVertexSpec{valid: p.IsValid(), id: id, hopHosts: hops, routeErr: rErr})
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
	return mapSlice(aliases, Alias.String)
}
func toTargetKeys(in []vertexKey) []TargetKey {
	var zeroTK TargetKey
	return mapSlice(in, func(k vertexKey) TargetKey {
		ns := NamespaceInvalid
		if k.ns == nsManaged {
			ns = NamespaceManaged
		}
		tk, err := NewTargetKey(ns, k.name)
		if err != nil {
			return zeroTK
		}
		return tk
	})
}
func toDAGCycles(in [][]vertexKey) []DAGCycle {
	return mapSlice(in, func(comp []vertexKey) DAGCycle { return DAGCycle{Nodes: toTargetKeys(comp)} })
}
