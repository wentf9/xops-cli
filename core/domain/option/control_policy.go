package option

import (
	"cmp"
	"encoding/json/jsontext"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type (
	//xops:failclosed
	ControlMasterMode uint8
	//xops:failclosed
	ControlPathKind uint8
	//xops:failclosed
	ControlPersistKind uint8
)

const (
	ControlMasterUnset ControlMasterMode = iota
	ControlMasterNo
	ControlMasterYes
	ControlMasterAsk
	ControlMasterAuto
	ControlMasterAutoAsk
)

const (
	ControlPathUnset ControlPathKind = iota
	ControlPathDisabled
	ControlPathTemplate
	ControlPathLiteral
)

const (
	ControlPersistUnset ControlPersistKind = iota
	ControlPersistNo
	ControlPersistIndefinite
	ControlPersistTimeout
)

func ParseControlMasterMode(raw string) (ControlMasterMode, error) {
	return parseControlMasterCode(raw, ErrInvalidControlPolicy)
}
func (m ControlMasterMode) IsSet() bool { return m >= ControlMasterNo && m <= ControlMasterAutoAsk }
func (m ControlMasterMode) String() string {
	return enumName(uint8(m), "no", "yes", "ask", "auto", "autoask")
}
func (m ControlMasterMode) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, m.String(), m.IsSet(), ErrInvalidControlPolicy)
}
func (m ControlMasterMode) MarshalText() ([]byte, error)  { return m.AppendText(nil) }
func (m *ControlMasterMode) UnmarshalText(t []byte) error { return um(m, t, ParseControlMasterMode) }

//xops:opaque
//xops:failclosed
type ControlPathSpec struct {
	kind ControlPathKind
	raw  string
}

func UnsetControlPath() ControlPathSpec                  { return ControlPathSpec{} }
func DisabledControlPath() ControlPathSpec               { return ControlPathSpec{ControlPathDisabled, "none"} }
func ParseControlPath(s string) (ControlPathSpec, error) { return parseControlPathInternal(s, false) }
func NewLiteralControlPath(s string) (ControlPathSpec, error) {
	return parseControlPathInternal(s, true)
}
func (s ControlPathSpec) Kind() ControlPathKind { return s.kind }
func (s ControlPathSpec) IsUnset() bool         { return s.kind == ControlPathUnset }
func (s ControlPathSpec) IsDisabled() bool      { return s.kind == ControlPathDisabled }
func (s ControlPathSpec) IsEnabled() bool {
	return s.kind == ControlPathTemplate || s.kind == ControlPathLiteral
}
func (s ControlPathSpec) IsLiteral() bool              { return s.kind == ControlPathLiteral }
func (s ControlPathSpec) String() string               { return s.raw }
func (s ControlPathSpec) Equal(o ControlPathSpec) bool { return s.kind == o.kind && s.raw == o.raw }

func parseControlPathInternal(raw string, literal bool) (ControlPathSpec, error) {
	kind, val, err := parseControlPathRaw(raw, literal, ErrInvalidControlPolicy, ErrInvalidPercentInput)
	if err != nil {
		return ControlPathSpec{}, err
	}
	return ControlPathSpec{kind, val}, nil
}

//xops:opaque
//xops:failclosed
type ControlPersistSpec struct {
	kind    ControlPersistKind
	timeout algebraic.Duration
}

func UnsetControlPersist() ControlPersistSpec    { return ControlPersistSpec{} }
func DisabledControlPersist() ControlPersistSpec { return ControlPersistSpec{kind: ControlPersistNo} }
func IndefiniteControlPersist() ControlPersistSpec {
	return ControlPersistSpec{kind: ControlPersistIndefinite}
}
func TimeoutControlPersist(d algebraic.Duration) (ControlPersistSpec, error) {
	if !d.IsPositive() || d.Std()%time.Second != 0 {
		return ControlPersistSpec{}, domi18n.EF(ErrInvalidControlPolicy, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "control_persist"), domi18n.Str("value", d.String()))
	}
	return ControlPersistSpec{ControlPersistTimeout, d}, nil
}
func ParseControlPersist(raw string) (ControlPersistSpec, error) {
	kind, timeout, err := parseControlPersistRaw(raw, ErrInvalidControlPolicy)
	if err != nil {
		return ControlPersistSpec{}, err
	}
	return ControlPersistSpec{kind, timeout}, nil
}

func (p ControlPersistSpec) Kind() ControlPersistKind { return p.kind }
func (p ControlPersistSpec) IsUnset() bool            { return p.kind == ControlPersistUnset }
func (p ControlPersistSpec) IsIndefinite() bool       { return p.kind == ControlPersistIndefinite }
func (p ControlPersistSpec) IsEnabled() bool {
	return p.kind == ControlPersistIndefinite || p.kind == ControlPersistTimeout
}
func (p ControlPersistSpec) Timeout() (algebraic.Duration, bool) {
	return p.timeout, p.kind == ControlPersistTimeout
}
func (p ControlPersistSpec) Equal(o ControlPersistSpec) bool {
	return p.kind == o.kind && p.timeout.Equal(o.timeout)
}
func (p ControlPersistSpec) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, p.String(), !p.IsUnset(), ErrInvalidControlPolicy)
}
func (p ControlPersistSpec) MarshalText() ([]byte, error)  { return p.AppendText(nil) }
func (p *ControlPersistSpec) UnmarshalText(t []byte) error { return um(p, t, ParseControlPersist) }
func (p ControlPersistSpec) String() string {
	if p.kind == ControlPersistTimeout {
		return strconv.FormatInt(int64(p.timeout.Std()/time.Second), 10) + "s"
	}
	return enumName(uint8(p.kind), "no", "yes")
}

// Compose keeps raw slots for associativity and ssh -G parity; EffectiveMaster/EffectivePersist zero out when !IsEnabled().
//
//xops:opaque
//xops:failclosed
type ControlPolicy struct {
	master  algebraic.FirstWins[ControlMasterMode]
	path    ControlPathSpec
	persist ControlPersistSpec
}

func UnsetControlPolicy() ControlPolicy { return ControlPolicy{} }
func (c ControlPolicy) WithMaster(m ControlMasterMode) ControlPolicy {
	setFW(&c.master, m, m.IsSet())
	return c
}
func (c ControlPolicy) WithPath(p ControlPathSpec) ControlPolicy {
	return ControlPolicy{path: p}.Compose(c)
}
func (c ControlPolicy) WithPersist(p ControlPersistSpec) ControlPolicy {
	return ControlPolicy{persist: p}.Compose(c)
}
func (c ControlPolicy) Master() ControlMasterMode   { return c.master.OrElse(ControlMasterUnset) }
func (c ControlPolicy) Path() ControlPathSpec       { return c.path }
func (c ControlPolicy) Persist() ControlPersistSpec { return c.persist }
func (c ControlPolicy) IsUnset() bool {
	return c.master.IsUnset() && c.path.IsUnset() && c.persist.IsUnset()
}
func (c ControlPolicy) IsZero() bool     { return c.IsUnset() }
func (c ControlPolicy) IsEnabled() bool  { return c.path.IsEnabled() }
func (c ControlPolicy) IsDisabled() bool { return c.path.IsDisabled() }
func (c ControlPolicy) Equal(o ControlPolicy) bool {
	return algebraic.EqualFirstWins(c.master, o.master) && c.path.Equal(o.path) && c.persist.Equal(o.persist)
}
func FoldControlPolicies(ls ...ControlPolicy) ControlPolicy {
	return foldMonoid(UnsetControlPolicy(), ControlPolicy.Compose, ls)
}
func (c ControlPolicy) EffectiveMaster() ControlMasterMode {
	if c.IsEnabled() {
		return c.master.OrElse(ControlMasterNo)
	}
	return ControlMasterNo
}
func (c ControlPolicy) EffectivePersist() ControlPersistSpec {
	if c.IsEnabled() && !c.persist.IsUnset() {
		return c.persist
	}
	return DisabledControlPersist()
}
func (c ControlPolicy) Compose(lower ControlPolicy) ControlPolicy {
	path := c.path
	if path.IsUnset() {
		path = lower.path
	}
	persist := c.persist
	if persist.IsUnset() {
		persist = lower.persist
	}
	return ControlPolicy{c.master.Combine(lower.master), path, persist}
}

func (c ControlPolicy) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, c.IsUnset(), true, ErrInvalidControlPolicy, controlPolicyWire{
		Master: c.Master().String(), Path: c.path.String(), LiteralPath: c.path.IsLiteral(), Persist: c.persist.String(),
	})
}
func (c *ControlPolicy) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(c, d, UnsetControlPolicy, decCtrlWire)
}
func decCtrlWire(w controlPolicyWire) (ControlPolicy, error) {
	if w.LiteralPath && (w.Path == "" || isNoneKeyword(strings.TrimSpace(w.Path))) {
		return UnsetControlPolicy(), domi18n.EF(ErrInvalidControlPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "literal_path"))
	}
	m, errM := decodeOpt(w.Master, ParseControlMasterMode)
	p, errP := decodeOpt(w.Path, func(s string) (ControlPathSpec, error) { return parseControlPathInternal(s, w.LiteralPath) })
	per, errPer := decodeOpt(w.Persist, ParseControlPersist)
	return UnsetControlPolicy().WithMaster(m).WithPath(p).WithPersist(per), cmp.Or(errM, errP, errPer)
}
