package invval

import (
	"cmp"

	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
)

// NamespaceKind 标识代理图中的命名空间类别（ADR-021 收敛为纯托管命名空间）；零值 NamespaceInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type NamespaceKind uint8

const (
	NamespaceInvalid NamespaceKind = NamespaceKind(invgraph.NSInvalid) // 无效命名空间（零值失败关闭）
	NamespaceManaged NamespaceKind = NamespaceKind(invgraph.NSManaged) // XOps 托管配置节点命名空间
)

// ParseNamespaceKind 严格解析命名空间文本（仅 "managed"）。
func ParseNamespaceKind(raw string) (NamespaceKind, error) {
	return invgraph.ParseEnumByName(raw, NamespaceManaged, NamespaceManaged, NamespaceInvalid, NamespaceKind.String, ErrInvalidID)
}
func (k NamespaceKind) IsValid() bool  { return k == NamespaceManaged }
func (k NamespaceKind) IsZero() bool   { return k == NamespaceInvalid }
func (k NamespaceKind) String() string { return invgraph.NamespaceName(uint8(k)) }
func (k NamespaceKind) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, k.IsValid(), k.String(), ErrInvalidID)
}
func (k NamespaceKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *NamespaceKind) UnmarshalText(text []byte) error {
	return unmarshalText(k, text, ParseNamespaceKind)
}

// TargetKey 是代理图中的强类型托管节点顶点键。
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

// ParseTargetKey 解析规范文本 "managed:<name>" 为 TargetKey。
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
func (k TargetKey) MarshalText() ([]byte, error)     { return k.AppendText(nil) }
func (k *TargetKey) UnmarshalText(text []byte) error { return unmarshalText(k, text, ParseTargetKey) }

// DAGCycle 与 DAGReport 分别表示 Tarjan SCC 检测到的强连通环路与 ProxyJump 校验报告。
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
