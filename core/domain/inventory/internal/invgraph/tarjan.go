package invgraph

import (
	"cmp"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// 代理图顶点命名空间编码与有效边界：
//   - NSManaged 对应父包 inventory.NamespaceManaged（唯一公开命名空间）；
//   - NSProfile 为内部无入边虚拟顶点命名空间，仅用于校验孤立 Profile.Proxy 跳板存在性与最大深度（R-M1）。
const (
	NSInvalid uint8 = iota
	NSManaged
	NSProfile

	NSMinValid = NSManaged
	NSMaxValid = NSManaged
)

// NamespaceName 返回命名空间底层编码对应的规范小写文本；越界值回退 "invalid"。
func NamespaceName(ns uint8) string {
	switch ns {
	case NSManaged:
		return "managed"
	case NSProfile:
		return "profile"
	default:
		return "invalid"
	}
}

// VertexKey 表示纯图算子中的强类型顶点键（命名空间编码 + 规范名称）。
type VertexKey struct {
	NS   uint8
	Name string
}

// Compare 定义 VertexKey 上的确定性字典全序。
func (k VertexKey) Compare(o VertexKey) int {
	return cmp.Or(cmp.Compare(k.NS, o.NS), cmp.Compare(k.Name, o.Name))
}

// String 返回规范文本 "<namespace>:<name>"。
func (k VertexKey) String() string {
	if k.NS != NSManaged && k.NS != NSProfile {
		return ""
	}
	return NamespaceName(k.NS) + ":" + k.Name
}

// GraphErrors 注入父包哨兵错误，确保纯图算子返回与父包完全一致的错误链与 errors.Is 语义。
type GraphErrors struct {
	InvalidGraph  error
	DuplicateID   error
	MissingHop    error
	Cycle         error
	DepthExceeded error
}

// DAGResult 承载无状态 Tarjan SCC、深度检查与拓扑后序计算结果。
type DAGResult struct {
	MaxObservedDepth int
	TopoOrder        []VertexKey
	Cycles           [][]VertexKey
}

// ProxyGraph 维护托管节点与无入边 Profile 虚拟顶点的别名索引与有向邻接表，提供纯图 Tarjan/深度/拓扑算子。
type ProxyGraph struct {
	vertices    []VertexKey
	adj         map[VertexKey][]VertexKey
	managedByID map[string]VertexKey
	aliasToKey  map[string]VertexKey
	profileKeys map[string]VertexKey
	errs        GraphErrors
}

// NewProxyGraph 构造具有预分配容量的空代理图。
func NewProxyGraph(managedCap, profileCap int, errs GraphErrors) *ProxyGraph {
	return &ProxyGraph{
		adj:         make(map[VertexKey][]VertexKey, managedCap+profileCap),
		managedByID: make(map[string]VertexKey, managedCap),
		aliasToKey:  make(map[string]VertexKey, managedCap),
		profileKeys: make(map[string]VertexKey, profileCap),
		errs:        errs,
	}
}

// AddManagedVertex 注册托管节点顶点，重复 ID 返回 DuplicateID。
func (g *ProxyGraph) AddManagedVertex(id string) error {
	return g.addVertex(g.managedByID, NSManaged, id)
}

// AddProfileVertex 注册无入边 Profile 虚拟顶点（仅出边指向托管节点/别名），重复 ID 返回 DuplicateID。
func (g *ProxyGraph) AddProfileVertex(id string) error {
	return g.addVertex(g.profileKeys, NSProfile, id)
}

func (g *ProxyGraph) addVertex(index map[string]VertexKey, ns uint8, name string) error {
	if _, dup := index[name]; dup {
		return domi18n.EF(g.errs.DuplicateID, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "target"), domi18n.BoundStr("value", name))
	}
	key := VertexKey{NS: ns, Name: name}
	index[name], g.adj[key] = key, nil
	g.vertices = append(g.vertices, key)
	return nil
}

// AddManagedAliases 为已注册的托管节点登记全部别名，并检测与托管 ID 或其他别名的碰撞。
func (g *ProxyGraph) AddManagedAliases(nodeID string, aliases []string) error {
	key := g.managedByID[nodeID]
	for _, name := range aliases {
		if _, col := g.managedByID[name]; col {
			return domi18n.EF(g.errs.DuplicateID, domi18n.KeyInventoryAliasConflict, domi18n.BoundStr("alias", name), domi18n.BoundStr("first", name), domi18n.BoundStr("second", key.Name))
		}
		if prev, dup := g.aliasToKey[name]; dup {
			return domi18n.EF(g.errs.DuplicateID, domi18n.KeyInventoryAliasConflict, domi18n.BoundStr("alias", name), domi18n.BoundStr("first", prev.Name), domi18n.BoundStr("second", key.Name))
		}
		g.aliasToKey[name] = key
	}
	return nil
}

// SetEdges 解析 hopHosts 对应的托管节点或别名顶点并写入 src 的有向边；未知跳板返回 MissingHop。
func (g *ProxyGraph) SetEdges(src VertexKey, hopHosts []string) error {
	if len(hopHosts) == 0 {
		g.adj[src] = nil
		return nil
	}
	edges := make([]VertexKey, len(hopHosts))
	for i, host := range hopHosts {
		dst, ok := g.lookupHop(host)
		if !ok {
			return domi18n.EF(g.errs.MissingHop, domi18n.KeyInventoryHopUnknown, domi18n.BoundStr("node", src.String()), domi18n.BoundStr("hop", host))
		}
		edges[i] = dst
	}
	g.adj[src] = edges
	return nil
}

func (g *ProxyGraph) lookupHop(host string) (VertexKey, bool) {
	if k, ok := g.managedByID[host]; ok {
		return k, true
	}
	if k, ok := g.aliasToKey[host]; ok {
		return k, true
	}
	return VertexKey{}, false
}

// Validate 对已装配完成的代理图执行确定性顶点排序、Tarjan SCC 环路检测、最大去重上游跳数检查与拓扑后序收集。
func (g *ProxyGraph) Validate(maxDepth int) (DAGResult, error) {
	slices.SortFunc(g.vertices, VertexKey.Compare)
	if cycles := g.findTarjanCycles(); len(cycles) > 0 {
		return DAGResult{Cycles: cycles}, domi18n.EF(g.errs.Cycle, domi18n.KeyInventoryCycleDetected, domi18n.Int("count", len(cycles)), domi18n.BoundStr("first", formatCycle(cycles[0])))
	}
	maxObs, err := g.computeMaxHopCount(maxDepth)
	if err != nil {
		return DAGResult{}, err
	}
	return DAGResult{MaxObservedDepth: maxObs, TopoOrder: g.collectTopoPostOrder()}, nil
}

// ResolveChain 在已验证无环的图中按拓扑去重后序解析托管节点 start 的跳板链 [bastion..., start]。
func (g *ProxyGraph) ResolveChain(start VertexKey) ([]VertexKey, error) {
	if start.NS != NSManaged {
		return nil, domi18n.EF(g.errs.MissingHop, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "target"), domi18n.BoundStr("value", start.String()))
	}
	if _, ok := g.adj[start]; !ok {
		return nil, domi18n.EF(g.errs.MissingHop, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "target"), domi18n.BoundStr("value", start.String()))
	}
	var chain []VertexKey
	g.collectJumpChain(start, make(map[VertexKey]bool), &chain)
	return chain, nil
}

type tarjanState struct {
	g              *ProxyGraph
	nextIdx        int
	index, lowlink map[VertexKey]int
	onStack        map[VertexKey]bool
	stack          []VertexKey
	cycles         [][]VertexKey
}

func (g *ProxyGraph) findTarjanCycles() [][]VertexKey {
	n := len(g.vertices)
	st := &tarjanState{
		g:       g,
		index:   make(map[VertexKey]int, n),
		lowlink: make(map[VertexKey]int, n),
		onStack: make(map[VertexKey]bool, n),
	}
	for _, v := range g.vertices {
		if _, visited := st.index[v]; !visited {
			st.strongConnect(v)
		}
	}
	slices.SortFunc(st.cycles, func(a, b []VertexKey) int { return slices.CompareFunc(a, b, VertexKey.Compare) })
	return st.cycles
}

func (st *tarjanState) strongConnect(v VertexKey) {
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

func (st *tarjanState) popComponent(root VertexKey) {
	var comp []VertexKey
	for {
		w := st.stack[len(st.stack)-1]
		st.stack, st.onStack[w] = st.stack[:len(st.stack)-1], false
		comp = append(comp, w)
		if w == root {
			break
		}
	}
	if len(comp) > 1 || (len(comp) == 1 && slices.Contains(st.g.adj[root], root)) {
		slices.SortFunc(comp, VertexKey.Compare)
		st.cycles = append(st.cycles, comp)
	}
}

// computeMaxHopCount 统计每个顶点在无环图中的精确去重上游跳数 |Ancestors(v)| == len(ResolveChain(v))-1，
// 覆盖逗号串联 ProxyJump b1,b2,...,bN 与菱形 DAG，并在超过 maxDepth 时即时短路。
func (g *ProxyGraph) computeMaxHopCount(maxDepth int) (int, error) {
	maxObs := 0
	for _, v := range g.vertices {
		seen := make(map[VertexKey]bool)
		if err := g.countAncestorsBounded(v, maxDepth, seen); err != nil {
			return 0, domi18n.EF(g.errs.DepthExceeded, domi18n.KeyCommonFieldMaxExceeded, domi18n.BoundStr("field", v.String()), domi18n.Int("value", len(seen)), domi18n.Int("max", maxDepth))
		}
		maxObs = max(maxObs, len(seen))
	}
	return maxObs, nil
}

func (g *ProxyGraph) countAncestorsBounded(cur VertexKey, maxDepth int, seen map[VertexKey]bool) error {
	for _, hop := range g.adj[cur] {
		if seen[hop] {
			continue
		}
		seen[hop] = true
		if len(seen) > maxDepth {
			return g.errs.DepthExceeded
		}
		if err := g.countAncestorsBounded(hop, maxDepth, seen); err != nil {
			return err
		}
	}
	return nil
}

func (g *ProxyGraph) collectTopoPostOrder() []VertexKey {
	emitted := make(map[VertexKey]bool, len(g.managedByID))
	topo := make([]VertexKey, 0, len(g.managedByID))
	for _, v := range g.vertices {
		if v.NS == NSManaged {
			g.collectJumpChain(v, emitted, &topo)
		}
	}
	return topo
}

func (g *ProxyGraph) collectJumpChain(cur VertexKey, emitted map[VertexKey]bool, out *[]VertexKey) {
	if emitted[cur] {
		return
	}
	for _, hop := range g.adj[cur] {
		g.collectJumpChain(hop, emitted, out)
	}
	emitted[cur] = true
	*out = append(*out, cur)
}

func formatCycle(nodes []VertexKey) string {
	parts := make([]string, len(nodes))
	for i, k := range nodes {
		parts[i] = k.String()
	}
	return strings.Join(parts, " -> ")
}
