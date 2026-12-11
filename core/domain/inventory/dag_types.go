package inventory

import (
	"cmp"
)

//xops:opaque
//xops:failclosed
type NamespaceKind uint8

const (
	NamespaceInvalid NamespaceKind = NamespaceKind(nsInvalid)
	NamespaceManaged NamespaceKind = NamespaceKind(nsManaged)
)

func ParseNamespaceKind(raw string) (NamespaceKind, error) {
	return parseEnumByName(raw, NamespaceManaged, NamespaceManaged, NamespaceInvalid, NamespaceKind.String, ErrInvalidID)
}
func (k NamespaceKind) IsValid() bool  { return k == NamespaceManaged }
func (k NamespaceKind) IsZero() bool   { return k == NamespaceInvalid }
func (k NamespaceKind) String() string { return namespaceName(uint8(k)) }
func (k NamespaceKind) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, k.IsValid(), k.String(), ErrInvalidID)
}
func (k NamespaceKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *NamespaceKind) UnmarshalText(text []byte) error {
	return unmarshalText(k, text, ParseNamespaceKind)
}

//xops:opaque
//xops:failclosed
type TargetKey struct {
	ns   NamespaceKind
	name string
}

func NewTargetKey(ns NamespaceKind, name string) (TargetKey, error) {
	t, err := validateTargetKeyParts(uint8(ns), ns.String(), name, ErrInvalidID)
	if err != nil {
		return TargetKey{}, err
	}
	return TargetKey{ns, t}, nil
}

func ParseTargetKey(raw string) (TargetKey, error) {
	ns, name, err := parseTargetKeyRaw(raw, ErrInvalidID)
	if err != nil {
		return TargetKey{}, err
	}
	return TargetKey{NamespaceKind(ns), name}, nil
}

func (k TargetKey) IsValid() bool            { return k.ns.IsValid() && k.name != "" }
func (k TargetKey) IsZero() bool             { return !k.IsValid() }
func (k TargetKey) Namespace() NamespaceKind { return k.ns }
func (k TargetKey) Name() string             { return k.name }
func (k TargetKey) String() string {
	if k.IsValid() {
		return k.ns.String() + ":" + k.name
	}
	return ""
}
func (k TargetKey) Equal(o TargetKey) bool {
	return k.IsValid() && o.IsValid() && k.ns == o.ns && k.name == o.name
}
func (k TargetKey) Compare(o TargetKey) int {
	return cmp.Or(cmp.Compare(k.ns, o.ns), cmp.Compare(k.name, o.name))
}
func (k TargetKey) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, k.IsValid(), k.String(), ErrInvalidID)
}
func (k TargetKey) MarshalText() ([]byte, error)     { return k.AppendText(nil) }
func (k *TargetKey) UnmarshalText(text []byte) error { return unmarshalText(k, text, ParseTargetKey) }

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
