package inventory

import (
	"cmp"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	nsInvalid uint8 = iota
	nsManaged
	nsProfile

	nsMinValid = nsManaged
	nsMaxValid = nsManaged
)

func namespaceName(ns uint8) string {
	switch ns {
	case nsManaged:
		return "managed"
	case nsProfile:
		return "profile"
	default:
		return "invalid"
	}
}

type vertexKey struct {
	ns   uint8
	name string
}

func (k vertexKey) compare(o vertexKey) int {
	return cmp.Or(cmp.Compare(k.ns, o.ns), cmp.Compare(k.name, o.name))
}

func (k vertexKey) String() string {
	if k.ns != nsManaged && k.ns != nsProfile {
		return ""
	}
	return namespaceName(k.ns) + ":" + k.name
}

type graphErrors struct {
	invalidGraph  error
	duplicateID   error
	missingHop    error
	cycle         error
	depthExceeded error
}

type dagResult struct {
	maxObservedDepth int
	topoOrder        []vertexKey
	cycles           [][]vertexKey
}

type proxyGraph struct {
	vertices    []vertexKey
	adj         map[vertexKey][]vertexKey
	managedByID map[string]vertexKey
	aliasToKey  map[string]vertexKey
	profileKeys map[string]vertexKey
	errs        graphErrors
}

func newProxyGraph(managedCap, profileCap int, errs graphErrors) *proxyGraph {
	return &proxyGraph{
		adj:         make(map[vertexKey][]vertexKey, managedCap+profileCap),
		managedByID: make(map[string]vertexKey, managedCap),
		aliasToKey:  make(map[string]vertexKey, managedCap),
		profileKeys: make(map[string]vertexKey, profileCap),
		errs:        errs,
	}
}

func (g *proxyGraph) addManagedVertex(id string) error {
	return g.addVertex(g.managedByID, nsManaged, id)
}

func (g *proxyGraph) addProfileVertex(id string) error {
	return g.addVertex(g.profileKeys, nsProfile, id)
}

func (g *proxyGraph) addVertex(index map[string]vertexKey, ns uint8, name string) error {
	if _, dup := index[name]; dup {
		return domi18n.EF(g.errs.duplicateID, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "target"), domi18n.BoundStr("value", name))
	}
	key := vertexKey{ns: ns, name: name}
	index[name], g.adj[key] = key, nil
	g.vertices = append(g.vertices, key)
	return nil
}

func (g *proxyGraph) addManagedAliases(nodeID string, aliases []string) error {
	key := g.managedByID[nodeID]
	for _, name := range aliases {
		if _, col := g.managedByID[name]; col {
			return domi18n.EF(g.errs.duplicateID, domi18n.KeyInventoryAliasConflict, domi18n.BoundStr("alias", name), domi18n.BoundStr("first", name), domi18n.BoundStr("second", key.name))
		}
		if prev, dup := g.aliasToKey[name]; dup {
			return domi18n.EF(g.errs.duplicateID, domi18n.KeyInventoryAliasConflict, domi18n.BoundStr("alias", name), domi18n.BoundStr("first", prev.name), domi18n.BoundStr("second", key.name))
		}
		g.aliasToKey[name] = key
	}
	return nil
}

func (g *proxyGraph) setEdges(src vertexKey, hopHosts []string) error {
	if len(hopHosts) == 0 {
		g.adj[src] = nil
		return nil
	}
	edges := make([]vertexKey, len(hopHosts))
	for i, host := range hopHosts {
		dst, ok := g.lookupHop(host)
		if !ok {
			return domi18n.EF(g.errs.missingHop, domi18n.KeyInventoryHopUnknown, domi18n.BoundStr("node", src.String()), domi18n.BoundStr("hop", host))
		}
		edges[i] = dst
	}
	g.adj[src] = edges
	return nil
}

func (g *proxyGraph) lookupHop(host string) (vertexKey, bool) {
	if k, ok := g.managedByID[host]; ok {
		return k, true
	}
	if k, ok := g.aliasToKey[host]; ok {
		return k, true
	}
	return vertexKey{}, false
}

func (g *proxyGraph) validate(maxDepth int) (dagResult, error) {
	slices.SortFunc(g.vertices, vertexKey.compare)
	if cycles := g.findTarjanCycles(); len(cycles) > 0 {
		return dagResult{cycles: cycles}, domi18n.EF(g.errs.cycle, domi18n.KeyInventoryCycleDetected, domi18n.Int("count", len(cycles)), domi18n.BoundStr("first", formatCycle(cycles[0])))
	}
	maxObs, err := g.computeMaxHopCount(maxDepth)
	if err != nil {
		return dagResult{}, err
	}
	return dagResult{maxObservedDepth: maxObs, topoOrder: g.collectTopoPostOrder()}, nil
}

func (g *proxyGraph) resolveChain(start vertexKey) ([]vertexKey, error) {
	if start.ns != nsManaged {
		return nil, domi18n.EF(g.errs.missingHop, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "target"), domi18n.BoundStr("value", start.String()))
	}
	if _, ok := g.adj[start]; !ok {
		return nil, domi18n.EF(g.errs.missingHop, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "target"), domi18n.BoundStr("value", start.String()))
	}
	var chain []vertexKey
	g.collectJumpChain(start, make(map[vertexKey]bool), &chain)
	return chain, nil
}

type tarjanState struct {
	g              *proxyGraph
	nextIdx        int
	index, lowlink map[vertexKey]int
	onStack        map[vertexKey]bool
	stack          []vertexKey
	cycles         [][]vertexKey
}

func (g *proxyGraph) findTarjanCycles() [][]vertexKey {
	n := len(g.vertices)
	st := &tarjanState{
		g:       g,
		index:   make(map[vertexKey]int, n),
		lowlink: make(map[vertexKey]int, n),
		onStack: make(map[vertexKey]bool, n),
	}
	for _, v := range g.vertices {
		if _, visited := st.index[v]; !visited {
			st.strongConnect(v)
		}
	}
	slices.SortFunc(st.cycles, func(a, b []vertexKey) int { return slices.CompareFunc(a, b, vertexKey.compare) })
	return st.cycles
}

func (st *tarjanState) strongConnect(v vertexKey) {
	st.nextIdx++
	st.index[v], st.lowlink[v], st.onStack[v] = st.nextIdx, st.nextIdx, true
	st.stack = append(st.stack, v)
	for _, w := range st.g.adj[v] {
		if _, visited := st.index[w]; !visited {
			st.strongConnect(w)
			st.lowlink[v] = min(st.lowlink[v], st.lowlink[w])
		} else if st.onStack[w] {
			st.lowlink[v] = min(st.lowlink[v], st.index[w])
		}
	}
	if st.lowlink[v] == st.index[v] {
		st.popComponent(v)
	}
}

func (st *tarjanState) popComponent(root vertexKey) {
	var comp []vertexKey
	for {
		w := st.stack[len(st.stack)-1]
		st.stack, st.onStack[w] = st.stack[:len(st.stack)-1], false
		comp = append(comp, w)
		if w == root {
			break
		}
	}
	if len(comp) > 1 || (len(comp) == 1 && slices.Contains(st.g.adj[root], root)) {
		slices.SortFunc(comp, vertexKey.compare)
		st.cycles = append(st.cycles, comp)
	}
}

func (g *proxyGraph) computeMaxHopCount(maxDepth int) (int, error) {
	maxObs := 0
	for _, v := range g.vertices {
		seen := make(map[vertexKey]bool)
		if err := g.countAncestorsBounded(v, maxDepth, seen); err != nil {
			return 0, domi18n.EF(g.errs.depthExceeded, domi18n.KeyCommonFieldMaxExceeded, domi18n.BoundStr("field", v.String()), domi18n.Int("value", len(seen)), domi18n.Int("max", maxDepth))
		}
		maxObs = max(maxObs, len(seen))
	}
	return maxObs, nil
}

func (g *proxyGraph) countAncestorsBounded(cur vertexKey, maxDepth int, seen map[vertexKey]bool) error {
	for _, hop := range g.adj[cur] {
		if seen[hop] {
			continue
		}
		seen[hop] = true
		if len(seen) > maxDepth {
			return g.errs.depthExceeded
		}
		if err := g.countAncestorsBounded(hop, maxDepth, seen); err != nil {
			return err
		}
	}
	return nil
}

func (g *proxyGraph) collectTopoPostOrder() []vertexKey {
	emitted := make(map[vertexKey]bool, len(g.managedByID))
	topo := make([]vertexKey, 0, len(g.managedByID))
	for _, v := range g.vertices {
		if v.ns == nsManaged {
			g.collectJumpChain(v, emitted, &topo)
		}
	}
	return topo
}

func (g *proxyGraph) collectJumpChain(cur vertexKey, emitted map[vertexKey]bool, out *[]vertexKey) {
	if emitted[cur] {
		return
	}
	for _, hop := range g.adj[cur] {
		g.collectJumpChain(hop, emitted, out)
	}
	emitted[cur] = true
	*out = append(*out, cur)
}

func formatCycle(nodes []vertexKey) string {
	parts := make([]string, len(nodes))
	for i, k := range nodes {
		parts[i] = k.String()
	}
	return strings.Join(parts, " -> ")
}
