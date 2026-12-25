package option

import (
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

//xops:opaque
//xops:failclosed
type HopTarget struct {
	user, host, raw string
	port            uint16
	valid           bool
}

func ParseHopTarget(raw string) (HopTarget, error) {
	u, h, c, p, err := parseHopTargetRaw(raw, ErrInvalidProxyRoute, ErrInvalidOption)
	if err != nil {
		return HopTarget{}, err
	}
	return HopTarget{u, h, c, p, true}, nil
}
func wrapProxyErr(err error) error {
	if err == nil {
		return nil
	}
	return domi18n.WrapSentinel(ErrInvalidProxyRoute, err)
}

func (h HopTarget) IsValid() bool          { return h.valid }
func (h HopTarget) IsZero() bool           { return !h.valid }
func (h HopTarget) User() string           { return h.user }
func (h HopTarget) Host() string           { return h.host }
func (h HopTarget) String() string         { return h.raw }
func (h HopTarget) Port() (uint16, bool)   { return h.port, h.valid && h.port != 0 }
func (h HopTarget) Equal(o HopTarget) bool { return h.valid && o.valid && h.raw == o.raw }
func (h HopTarget) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, h.raw, h.valid, ErrInvalidProxyRoute)
}
func (h HopTarget) MarshalText() ([]byte, error)  { return h.AppendText(nil) }
func (h *HopTarget) UnmarshalText(t []byte) error { return um(h, t, ParseHopTarget) }

func (h HopTarget) WithHost(newHost string) (HopTarget, error) {
	if !h.valid || newHost == "" || strings.ContainsRune(newHost, '@') || strings.ContainsFunc(newHost, unicode.IsSpace) {
		return HopTarget{}, ErrInvalidProxyRoute
	}
	var b strings.Builder
	if h.user != "" {
		b.WriteString(h.user)
		b.WriteByte('@')
	}
	if strings.ContainsRune(newHost, ':') && !strings.HasPrefix(newHost, "[") {
		b.WriteByte('[')
		b.WriteString(newHost)
		b.WriteByte(']')
	} else {
		b.WriteString(newHost)
	}
	if h.port != 0 {
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(int(h.port)))
	}
	rewritten, err := ParseHopTarget(b.String())
	if err != nil || rewritten.user != h.user || rewritten.port != h.port {
		return HopTarget{}, ErrInvalidProxyRoute
	}
	return rewritten, nil
}

func RewriteProxyJumpHops(route ProxyRoute, rewrite func(host string) (string, bool)) (ProxyRoute, bool, error) {
	if err := ValidateProxyRoute(route); err != nil {
		return nil, false, err
	}
	if rewrite == nil {
		return route, false, nil
	}
	switch v := route.(type) {
	case nil, *ProxyUnset, *ProxyDisabled, *ProxyCommandSpec:
		return route, false, nil
	case *ProxyJumpChain:
		return rewriteJumpChainHops(v, rewrite)
	default:
		return nil, false, ErrInvalidProxyRoute
	}
}

func rewriteJumpChainHops(v *ProxyJumpChain, rewrite func(host string) (string, bool)) (ProxyRoute, bool, error) {
	if !v.IsValid() {
		return nil, false, ErrInvalidProxyRoute
	}
	orig := v.hops.Slice()
	next := make([]HopTarget, len(orig))
	changed := false
	for i, hop := range orig {
		rewritten, hopChanged, err := rewriteSingleHopTarget(hop, rewrite)
		if err != nil {
			return nil, false, err
		}
		next[i] = rewritten
		changed = changed || hopChanged
	}
	if !changed {
		return v, false, nil
	}
	ne, err := algebraic.NonEmptyFromSlice(next)
	if err != nil {
		return nil, false, err
	}
	return &ProxyJumpChain{hops: ne, cmdSlot: v.cmdSlot, cmdValue: v.cmdValue}, true, nil
}

func rewriteSingleHopTarget(hop HopTarget, rewrite func(host string) (string, bool)) (HopTarget, bool, error) {
	target, ok := rewrite(hop.Host())
	if !ok || target == hop.Host() {
		return hop, false, nil
	}
	rewritten, err := hop.WithHost(target)
	if err != nil {
		return HopTarget{}, false, err
	}
	return rewritten, !rewritten.Equal(hop), nil
}

//xops:opaque
//xops:failclosed
type SanitizedCmd struct{ textToken }

func NewSanitizedCmd(raw string) (SanitizedCmd, error) {
	t, err := validateSanitizedCmd(raw, ErrInvalidProxyRoute, ErrInvalidPercentInput)
	if err != nil {
		return SanitizedCmd{}, err
	}
	return SanitizedCmd{textToken{t, true}}, nil
}
func NewProxySanitizedCmd(raw string) (SanitizedCmd, error) {
	cmd, err := NewSanitizedCmd(raw)
	if err == nil && !cmd.isValidProxyCmd() {
		return SanitizedCmd{}, domi18n.WrapSentinel(ErrInvalidProxyRoute, ErrInvalidPercentInput)
	}
	return cmd, err
}
func NewLocalSanitizedCmd(raw string) (SanitizedCmd, error) {
	t, err := validateLocalSanitizedCmd(raw, ErrInvalidOption, ErrInvalidPercentInput)
	if err != nil {
		return SanitizedCmd{}, err
	}
	return SanitizedCmd{textToken{t, true}}, nil
}
func (c SanitizedCmd) isValidProxyCmd() bool {
	return c.valid && hasValidTemplateTokens(c.raw, allowedProxyCmdPercentTokens, false)
}
func (c SanitizedCmd) Equal(o SanitizedCmd) bool           { return c.valid && o.valid && c.raw == o.raw }
func (c SanitizedCmd) AppendText(b []byte) ([]byte, error) { return c.app(b, ErrInvalidProxyRoute) }
func (c SanitizedCmd) MarshalText() ([]byte, error)        { return c.AppendText(nil) }
func (c *SanitizedCmd) UnmarshalText(t []byte) error       { return um(c, t, NewSanitizedCmd) }

//xops:failclosed
type ProxyRoute interface{ sealedProxyRoute() }

type (
	proxyDisableScope uint8
	proxyCmdSlot      uint8
	proxyJumpSlotKind uint8
)

const (
	proxyDisableAll proxyDisableScope = iota
	proxyDisableJumpOnly
)
const (
	proxyCmdSlotUnset proxyCmdSlot = iota
	proxyCmdSlotDisabled
	proxyCmdSlotActive
)
const (
	proxyJumpSlotUnset proxyJumpSlotKind = iota
	proxyJumpSlotBlocked
	proxyJumpSlotActive
)

//xops:opaque
//xops:failclosed
type ProxyUnset struct{}

//xops:opaque
//xops:failclosed
type ProxyDisabled struct{ scope proxyDisableScope }

//xops:opaque
//xops:failclosed
type ProxyJumpChain struct {
	hops     algebraic.NonEmpty[HopTarget]
	cmdSlot  proxyCmdSlot
	cmdValue SanitizedCmd
}

//xops:opaque
//xops:failclosed
type ProxyCommandSpec struct{ cmd SanitizedCmd }

func invalidProxyRoute() ProxyRoute          { return &ProxyCommandSpec{} }
func (*ProxyUnset) sealedProxyRoute()        {}
func (*ProxyDisabled) sealedProxyRoute()     {}
func (*ProxyJumpChain) sealedProxyRoute()    {}
func (*ProxyCommandSpec) sealedProxyRoute()  {}
func NewProxyUnset() *ProxyUnset             { return &ProxyUnset{} }
func NewProxyDisabled() *ProxyDisabled       { return &ProxyDisabled{proxyDisableAll} }
func NewProxyJumpDisabled() *ProxyDisabled   { return &ProxyDisabled{proxyDisableJumpOnly} }
func (d *ProxyDisabled) IsFullDisable() bool { return d == nil || d.scope == proxyDisableAll }
func (d *ProxyDisabled) IsJumpOnly() bool    { return d != nil && d.scope == proxyDisableJumpOnly }
func (j *ProxyJumpChain) IsValid() bool {
	if j == nil || !j.hops.IsValid() || slices.ContainsFunc(j.hops.Slice(), func(h HopTarget) bool { return !h.IsValid() }) {
		return false
	}
	return j.cmdSlot == proxyCmdSlotUnset || j.cmdSlot == proxyCmdSlotDisabled ||
		(j.cmdSlot == proxyCmdSlotActive && j.cmdValue.isValidProxyCmd())
}
func (c *ProxyCommandSpec) IsValid() bool { return c != nil && c.cmd.isValidProxyCmd() }
func (j *ProxyJumpChain) Hops() algebraic.NonEmpty[HopTarget] {
	if j == nil {
		return algebraic.Zero[algebraic.NonEmpty[HopTarget]]()
	}
	return j.hops
}
func (c *ProxyCommandSpec) Command() SanitizedCmd {
	if c == nil {
		return SanitizedCmd{}
	}
	return c.cmd
}
func NewProxyJumpChain(hops algebraic.NonEmpty[HopTarget]) (*ProxyJumpChain, error) {
	if !hops.IsValid() || slices.ContainsFunc(hops.Slice(), func(h HopTarget) bool { return !h.IsValid() }) {
		return nil, domi18n.EF(ErrInvalidProxyRoute, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "proxy_jump"))
	}
	return &ProxyJumpChain{hops: hops}, nil
}
func NewProxyCommandSpec(cmd SanitizedCmd) (*ProxyCommandSpec, error) {
	if !cmd.isValidProxyCmd() {
		return nil, domi18n.EF(ErrInvalidProxyRoute, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "proxy_command"))
	}
	return &ProxyCommandSpec{cmd}, nil
}

func ParseProxyJump(raw string) (ProxyRoute, error) {
	isNone, parts, err := parseProxyJumpDirective(raw, ErrInvalidProxyRoute, ErrInvalidOption)
	if err != nil || isNone {
		if isNone {
			return NewProxyJumpDisabled(), err
		}
		return nil, err
	}
	hops := make([]HopTarget, len(parts))
	for i, p := range parts {
		hops[i] = HopTarget{p.user, p.host, p.raw, p.port, true}
	}
	ne, err := algebraic.NonEmptyFromSlice(hops)
	if err != nil {
		return nil, wrapProxyErr(err)
	}
	return &ProxyJumpChain{hops: ne}, nil
}
func ParseProxyCommand(raw string) (ProxyRoute, error) {
	t, isNone, err := trimProxyDirective(raw, "ProxyCommand", ErrInvalidProxyRoute)
	if err != nil || isNone {
		if isNone {
			return NewProxyDisabled(), err
		}
		return nil, err
	}
	cmd, err := NewProxySanitizedCmd(t)
	if err != nil {
		return nil, err
	}
	return &ProxyCommandSpec{cmd}, nil
}

type proxyPair struct {
	jumpKind proxyJumpSlotKind
	hops     algebraic.NonEmpty[HopTarget]
	cmdSlot  proxyCmdSlot
	cmdVal   SanitizedCmd
}

func toProxyPair(route ProxyRoute) (proxyPair, bool) {
	failClosed := proxyPair{jumpKind: proxyJumpSlotBlocked, cmdSlot: proxyCmdSlotDisabled}
	switch v := route.(type) {
	case nil, *ProxyUnset:
		return proxyPair{}, true
	case *ProxyDisabled:
		if v == nil || (v.scope != proxyDisableAll && v.scope != proxyDisableJumpOnly) {
			return failClosed, false
		}
		if v.scope == proxyDisableJumpOnly {
			return proxyPair{jumpKind: proxyJumpSlotBlocked}, true
		}
		return failClosed, true
	case *ProxyJumpChain:
		if !v.IsValid() || (v.cmdSlot == proxyCmdSlotActive && !v.cmdValue.isValidProxyCmd()) {
			return failClosed, false
		}
		return proxyPair{proxyJumpSlotActive, v.hops, v.cmdSlot, v.cmdValue}, true
	case *ProxyCommandSpec:
		if !v.IsValid() {
			return failClosed, false
		}
		return proxyPair{jumpKind: proxyJumpSlotBlocked, cmdSlot: proxyCmdSlotActive, cmdVal: v.cmd}, true
	default:
		return failClosed, false
	}
}
func fromProxyPair(p proxyPair) ProxyRoute {
	switch {
	case p.jumpKind == proxyJumpSlotUnset:
		return NewProxyUnset()
	case p.jumpKind == proxyJumpSlotActive:
		return &ProxyJumpChain{p.hops, p.cmdSlot, p.cmdVal}
	case p.cmdSlot == proxyCmdSlotActive:
		return &ProxyCommandSpec{p.cmdVal}
	case p.cmdSlot == proxyCmdSlotDisabled:
		return NewProxyDisabled()
	default:
		return NewProxyJumpDisabled()
	}
}

func ValidateProxyRoute(route ProxyRoute) error {
	if _, ok := toProxyPair(route); !ok {
		return domi18n.EF(ErrInvalidProxyRoute, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "proxy_route"))
	}
	return nil
}
func ComposeProxyRoute(higher, lower ProxyRoute) ProxyRoute {
	a, okA := toProxyPair(higher)
	b, okB := toProxyPair(lower)
	if !okA || !okB {
		return invalidProxyRoute()
	}
	if a.jumpKind == proxyJumpSlotUnset {
		a.jumpKind, a.hops = b.jumpKind, b.hops
	}
	if a.cmdSlot == proxyCmdSlotUnset {
		a.cmdSlot, a.cmdVal = b.cmdSlot, b.cmdVal
	}
	return fromProxyPair(a)
}
func FoldProxyRoutes(layers ...ProxyRoute) ProxyRoute {
	return foldMonoid[ProxyRoute](NewProxyUnset(), ComposeProxyRoute, layers)
}
func EqualProxyRoute(a, b ProxyRoute) bool {
	pa, okA := toProxyPair(a)
	pb, okB := toProxyPair(b)
	return okA && okB && pa.jumpKind == pb.jumpKind && pa.cmdSlot == pb.cmdSlot &&
		(pa.jumpKind != proxyJumpSlotActive || slices.Equal(pa.hops.Slice(), pb.hops.Slice())) &&
		(pa.cmdSlot != proxyCmdSlotActive || pa.cmdVal.Equal(pb.cmdVal))
}
