package option

import (
	"slices"
	"strings"
)

//xops:failclosed
type AlgoOp uint8

const (
	AlgoOpUnset AlgoOp = iota
	AlgoOpExact
	AlgoOpAppend
	AlgoOpRemove
	AlgoOpPrepend
)

func (o AlgoOp) IsSet() bool { return o >= AlgoOpExact && o <= AlgoOpPrepend }
func (o AlgoOp) String() string {
	return enumNameOr(uint8(o)+1, "invalid", "unset", "exact", "append", "remove", "prepend")
}

//xops:opaque
//xops:failclosed
type AlgoPolicy struct {
	op     AlgoOp
	tokens []string
}

func UnsetAlgoPolicy() AlgoPolicy    { return AlgoPolicy{} }
func IdentityAlgoPolicy() AlgoPolicy { return AlgoPolicy{} }

func ParseAlgoPolicy(raw string) (AlgoPolicy, error) {
	op, tokens, err := parseAlgoRaw(raw, ErrInvalidAlgoPolicy)
	if err != nil {
		return AlgoPolicy{}, err
	}
	return AlgoPolicy{op: op, tokens: tokens}, nil
}

func (p AlgoPolicy) Op() AlgoOp              { return p.op }
func (p AlgoPolicy) Tokens() []string        { return slices.Clone(p.tokens) }
func (p AlgoPolicy) IsUnset() bool           { return p.op == AlgoOpUnset }
func (p AlgoPolicy) IsIdentity() bool        { return p.op == AlgoOpUnset }
func (p AlgoPolicy) IsZero() bool            { return p.op == AlgoOpUnset }
func (p AlgoPolicy) IsExact() bool           { return p.op == AlgoOpExact }
func (p AlgoPolicy) clone() AlgoPolicy       { return AlgoPolicy{p.op, slices.Clone(p.tokens)} }
func (p AlgoPolicy) Equal(o AlgoPolicy) bool { return p.op == o.op && slices.Equal(p.tokens, o.tokens) }
func FoldAlgoPolicies(layers ...AlgoPolicy) AlgoPolicy {
	return foldMonoid(UnsetAlgoPolicy(), AlgoPolicy.Compose, layers)
}
func (p AlgoPolicy) Compose(lower AlgoPolicy) AlgoPolicy {
	if p.op == AlgoOpUnset {
		return lower.clone()
	}
	return p.clone()
}
func (p AlgoPolicy) Transform(defaults []string) []string {
	return transformAlgo(p.op, p.tokens, defaults)
}
func (p AlgoPolicy) Apply(defaults []string) ([]string, error) {
	if resolved := p.Transform(defaults); len(resolved) > 0 {
		return resolved, nil
	}
	return nil, ErrEmptyAlgorithmList
}
func (p AlgoPolicy) String() string {
	if p.op.IsSet() {
		return [5]string{"", "", "+", "-", "^"}[p.op] + strings.Join(p.tokens, ",")
	}
	return ""
}
