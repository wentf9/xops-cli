package inventory

import (
	"cmp"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
	"github.com/wentf9/xops-cli/core/domain/option"
)

// NamespaceKind 标识跨命名空间 ProxyJump 资产图中的命名空间类别；零值 NamespaceInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type NamespaceKind uint8

const (
	NamespaceInvalid NamespaceKind = NamespaceKind(invgraph.NSInvalid) // 无效命名空间（零值失败关闭）
	NamespaceManaged NamespaceKind = NamespaceKind(invgraph.NSManaged) // XOps 托管配置节点命名空间
	NamespaceOpenSSH NamespaceKind = NamespaceKind(invgraph.NSOpenSSH) // ~/.ssh/config 只读虚拟节点命名空间
)

// ParseNamespaceKind 严格解析命名空间文本（"managed" 或 "openssh"）。
func ParseNamespaceKind(raw string) (NamespaceKind, error) {
	return invgraph.ParseEnumByName(raw, NamespaceManaged, NamespaceOpenSSH, NamespaceInvalid, NamespaceKind.String, ErrInvalidID)
}
func (k NamespaceKind) IsValid() bool { return k == NamespaceManaged || k == NamespaceOpenSSH }
func (k NamespaceKind) IsZero() bool  { return k == NamespaceInvalid }
func (k NamespaceKind) String() string {
	return invgraph.EnumName(uint8(k), "invalid", "invalid", "managed", "openssh")
}
func (k NamespaceKind) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, k.IsValid(), k.String(), ErrInvalidID)
}
func (k NamespaceKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *NamespaceKind) UnmarshalText(text []byte) error {
	return unmarshalText(k, text, ParseNamespaceKind)
}

// TargetKey 是跨命名空间代理图中的强类型节点顶点键（杜绝依赖 "openssh:" 字符串前缀猜测）。
//
//xops:opaque
//xops:failclosed
type TargetKey struct {
	ns   NamespaceKind
	name string
}

// NewTargetKey 校验命名空间与目标名称并构造不可变 TargetKey。
func NewTargetKey(ns NamespaceKind, name string) (TargetKey, error) {
	t, err := invgraph.ValidateTargetKeyParts(uint8(ns), ns.String(), name, ErrInvalidID)
	if err != nil {
		return TargetKey{}, err
	}
	return TargetKey{ns, t}, nil
}

// ParseTargetKey 解析规范文本 "<namespace>:<name>"（如 "managed:web-01"、"openssh:prod_db"）为 TargetKey。
func ParseTargetKey(raw string) (TargetKey, error) {
	ns, name, err := invgraph.ParseTargetKeyRaw(raw, ErrInvalidID)
	if err != nil {
		return TargetKey{}, err
	}
	return TargetKey{NamespaceKind(ns), name}, nil
}
func (k TargetKey) IsValid() bool            { return k.ns.IsValid() && k.name != "" }
func (k TargetKey) IsZero() bool             { return !k.IsValid() }
func (k TargetKey) Namespace() NamespaceKind { return k.ns }
func (k TargetKey) Name() string             { return k.name }
func (k TargetKey) String() string           { return pickIf(k.IsValid(), k.ns.String()+":"+k.name, "") }
func (k TargetKey) Equal(o TargetKey) bool {
	return k.IsValid() && o.IsValid() && k.ns == o.ns && k.name == o.name
}
func (k TargetKey) Compare(o TargetKey) int {
	return cmp.Or(cmp.Compare(k.ns, o.ns), cmp.Compare(k.name, o.name))
}
func (k TargetKey) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, k.IsValid(), k.String(), ErrInvalidID)
}
func (k TargetKey) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *TargetKey) UnmarshalText(text []byte) error {
	return unmarshalText(k, text, ParseTargetKey)
}

// OpenSSHJumpNode 表示来自 ~/.ssh/config 只读视图的代理跳板图顶点（供跨命名空间环路检测使用）。
//
//xops:opaque
//xops:failclosed
type OpenSSHJumpNode struct {
	alias string
	proxy option.ProxyRoute
	valid bool
}

// NewOpenSSHJumpNode 校验 OpenSSH Host 别名与 ProxyRoute 并构造 OpenSSHJumpNode。
func NewOpenSSHJumpNode(alias string, proxy option.ProxyRoute) (OpenSSHJumpNode, error) {
	t, err := invgraph.ValidateOpenSSHJumpAlias(alias, ErrInvalidID)
	if err != nil {
		return OpenSSHJumpNode{}, err
	}
	if err := option.ValidateProxyRoute(proxy); err != nil {
		return OpenSSHJumpNode{}, domi18n.WrapSentinel(ErrInvalidGraph, err)
	}
	proxy = pickIf(proxy != nil, proxy, option.ProxyRoute(option.NewProxyUnset()))
	return OpenSSHJumpNode{t, option.ComposeProxyRoute(proxy, nil), true}, nil
}
func (n OpenSSHJumpNode) IsValid() bool            { return n.valid && n.alias != "" }
func (n OpenSSHJumpNode) Alias() string            { return n.alias }
func (n OpenSSHJumpNode) Proxy() option.ProxyRoute { return option.ComposeProxyRoute(n.proxy, nil) }

// DAGCycle 与 DAGReport 分别表示 Tarjan SCC 检测到的强连通环路与跨命名空间 ProxyJump 校验报告。
type (
	DAGCycle struct {
		Nodes []TargetKey `json:"nodes"`
	}
	DAGReport struct {
		MaxObservedDepth int         `json:"max_observed_depth"`
		TopoOrder        []TargetKey `json:"topo_order,omitzero"`
		Cycles           []DAGCycle  `json:"cycles,omitzero"`
	}
)

// ValidateProxyDAG 对托管节点与 OpenSSH 虚拟节点集合执行确定性跨命名空间 ProxyJump 校验：
// 检测重复 ID/别名碰撞、缺失跳板、Tarjan SCC 自环/多跳环以及最大跳板深度限制。
func ValidateProxyDAG(nodes []Node, openSSH []OpenSSHJumpNode, maxDepth int) (DAGReport, error) {
	_, report, err := buildAndValidateProxyGraph(nodes, openSSH, maxDepth)
	return report, err
}

// ResolveJumpDAG 校验全图无环且深度合规后，按拓扑去重顺序解析 start 的上游到目标跳板链 [bastion..., start]（O(V+E)）。
func ResolveJumpDAG(nodes []Node, openSSH []OpenSSHJumpNode, start TargetKey, maxDepth int) ([]TargetKey, error) {
	if !start.IsValid() {
		return nil, domi18n.EF(ErrInvalidGraph, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "start"))
	}
	g, _, err := buildAndValidateProxyGraph(nodes, openSSH, maxDepth)
	if err != nil {
		return nil, err
	}
	rawChain, err := g.ResolveChain(invgraph.VertexKey{NS: uint8(start.ns), Name: start.name})
	if err != nil {
		return nil, err
	}
	return toTargetKeys(rawChain), nil
}

func buildAndValidateProxyGraph(nodes []Node, openSSH []OpenSSHJumpNode, maxDepth int) (*invgraph.ProxyGraph, DAGReport, error) {
	managed := make([]invgraph.ManagedVertexSpec, len(nodes))
	for i, n := range nodes {
		id := n.ID().String()
		hops, rErr := extractRouteHopHosts("managed:"+id, n.EffectiveProxy())
		managed[i] = invgraph.ManagedVertexSpec{Valid: n.IsValid(), ID: id, Aliases: aliasStrings(n.Aliases()), HopHosts: hops, RouteErr: rErr}
	}
	sshSpecs := make([]invgraph.OpenSSHVertexSpec, len(openSSH))
	for i, on := range openSSH {
		hops, rErr := extractRouteHopHosts("openssh:"+on.alias, on.proxy)
		sshSpecs[i] = invgraph.OpenSSHVertexSpec{Valid: on.IsValid(), Alias: on.alias, HopHosts: hops, RouteErr: rErr}
	}
	g, res, err := invgraph.BuildAndValidateProxyGraph(managed, sshSpecs, maxDepth, ErrInvalidNode, invgraph.GraphErrors{
		InvalidGraph: ErrInvalidGraph, DuplicateID: ErrDuplicateAssetID,
		MissingHop: ErrMissingProxyHop, Cycle: ErrProxyJumpCycle, DepthExceeded: ErrProxyJumpDepthExceeded,
	})
	return g, DAGReport{res.MaxObservedDepth, toTargetKeys(res.TopoOrder), toDAGCycles(res.Cycles)}, err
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
	return invgraph.MapSlice(in, func(k invgraph.VertexKey) TargetKey { return TargetKey{ns: NamespaceKind(k.NS), name: k.Name} })
}
func toDAGCycles(in [][]invgraph.VertexKey) []DAGCycle {
	return invgraph.MapSlice(in, func(comp []invgraph.VertexKey) DAGCycle { return DAGCycle{Nodes: toTargetKeys(comp)} })
}
