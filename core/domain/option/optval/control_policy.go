package optval

import (
	"cmp"
	"encoding/json/jsontext"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

// ControlMasterMode、ControlPathKind 与 ControlPersistKind 为多路复用枚举；零值代表未设置。
type (
	//xops:failclosed
	ControlMasterMode uint8
	//xops:failclosed
	ControlPathKind uint8
	//xops:failclosed
	ControlPersistKind uint8
)

const (
	ControlMasterUnset   ControlMasterMode = ControlMasterMode(optparse.ControlMasterUnset)
	ControlMasterNo      ControlMasterMode = ControlMasterMode(optparse.ControlMasterNo)
	ControlMasterYes     ControlMasterMode = ControlMasterMode(optparse.ControlMasterYes)
	ControlMasterAsk     ControlMasterMode = ControlMasterMode(optparse.ControlMasterAsk)
	ControlMasterAuto    ControlMasterMode = ControlMasterMode(optparse.ControlMasterAuto)
	ControlMasterAutoAsk ControlMasterMode = ControlMasterMode(optparse.ControlMasterAutoAsk)

	ControlPathUnset    ControlPathKind = ControlPathKind(optparse.ControlPathUnset)
	ControlPathDisabled ControlPathKind = ControlPathKind(optparse.ControlPathDisabled)
	ControlPathTemplate ControlPathKind = ControlPathKind(optparse.ControlPathTemplate)
	ControlPathLiteral  ControlPathKind = ControlPathKind(optparse.ControlPathLiteral)

	ControlPersistUnset      ControlPersistKind = ControlPersistKind(optparse.ControlPersistUnset)
	ControlPersistNo         ControlPersistKind = ControlPersistKind(optparse.ControlPersistNo)
	ControlPersistIndefinite ControlPersistKind = ControlPersistKind(optparse.ControlPersistIndefinite)
	ControlPersistTimeout    ControlPersistKind = ControlPersistKind(optparse.ControlPersistTimeout)
)

// ParseControlMasterMode 解析 ControlMaster（no/false/yes/true/ask/auto/autoask）。
func ParseControlMasterMode(raw string) (ControlMasterMode, error) {
	code, err := optparse.ParseControlMasterCode(raw, ErrInvalidControlPolicy)
	return ControlMasterMode(code), err
}
func (m ControlMasterMode) IsSet() bool { return m >= ControlMasterNo && m <= ControlMasterAutoAsk }
func (m ControlMasterMode) String() string {
	return optparse.EnumName(uint8(m), "no", "yes", "ask", "auto", "autoask")
}
func (m ControlMasterMode) AppendText(b []byte) ([]byte, error) {
	return optparse.AppendValidText(b, m.String(), m.IsSet(), ErrInvalidControlPolicy)
}
func (m ControlMasterMode) MarshalText() ([]byte, error)  { return m.AppendText(nil) }
func (m *ControlMasterMode) UnmarshalText(t []byte) error { return um(m, t, ParseControlMasterMode) }

// ControlPathSpec 表示不可变的 ControlPath 规格值对象。
//
//xops:opaque
//xops:failclosed
type ControlPathSpec struct {
	kind ControlPathKind
	raw  string
}

// UnsetControlPath、DisabledControlPath、ParseControlPath、NewLiteralControlPath 及只读访问器。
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
	kind, val, err := optparse.ParseControlPathRaw(raw, literal, ErrInvalidControlPolicy, ErrInvalidPercentInput)
	return pickIf(err == nil, ControlPathSpec{ControlPathKind(kind), val}, ControlPathSpec{}), err
}

// ControlPersistSpec 表示不可变的 ControlPersist 规格，严格使用 algebraic.Duration（零裸 time.Duration）。
//
//xops:opaque
//xops:failclosed
type ControlPersistSpec struct {
	kind    ControlPersistKind
	timeout algebraic.Duration
}

// UnsetControlPersist、DisabledControlPersist、IndefiniteControlPersist、TimeoutControlPersist 与 ParseControlPersist 构造驻留规格。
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
	kind, timeout, err := optparse.ParseControlPersistRaw(raw, ErrInvalidControlPolicy)
	return pickIf(err == nil, ControlPersistSpec{ControlPersistKind(kind), timeout}, ControlPersistSpec{}), err
}

// ControlPersistSpec 只读访问器与文本编解码方法。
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
	return optparse.AppendValidText(b, p.String(), !p.IsUnset(), ErrInvalidControlPolicy)
}
func (p ControlPersistSpec) MarshalText() ([]byte, error)  { return p.AppendText(nil) }
func (p *ControlPersistSpec) UnmarshalText(t []byte) error { return um(p, t, ParseControlPersist) }
func (p ControlPersistSpec) String() string {
	if p.kind == ControlPersistTimeout {
		return strconv.FormatInt(int64(p.timeout.Std()/time.Second), 10) + "s"
	}
	return optparse.EnumName(uint8(p.kind), "no", "yes")
}

// ControlPolicy 表示多路复用策略三槽 FirstWins 直积幺半群（ControlMaster × ControlPath × ControlPersist）。
// Compose 保留原始三槽维持结合律与 ssh -G 对齐；运行期投影 EffectiveMaster/EffectivePersist 在 !IsEnabled() 时一律归零。
//
//xops:opaque
//xops:failclosed
type ControlPolicy struct {
	master  algebraic.FirstWins[ControlMasterMode]
	path    ControlPathSpec
	persist ControlPersistSpec
}

// UnsetControlPolicy 及不可变槽位构造器、只读访问器、运行期投影、Compose 与 FoldControlPolicies。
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
	return optparse.FoldMonoid(UnsetControlPolicy(), ControlPolicy.Compose, ls)
}
func (c ControlPolicy) EffectiveMaster() ControlMasterMode {
	return pickIf(c.IsEnabled(), c.master.OrElse(ControlMasterNo), ControlMasterNo)
}
func (c ControlPolicy) EffectivePersist() ControlPersistSpec {
	return pickIf(c.IsEnabled() && !c.persist.IsUnset(), c.persist, DisabledControlPersist())
}
func (c ControlPolicy) Compose(lower ControlPolicy) ControlPolicy {
	return ControlPolicy{
		c.master.Combine(lower.master),
		pickIf(c.path.IsUnset(), lower.path, c.path),
		pickIf(c.persist.IsUnset(), lower.persist, c.persist),
	}
}

// MarshalJSONTo 与 UnmarshalJSONFrom 实现 ControlPolicy 的 json/v2 确定性编解码。
func (c ControlPolicy) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, c.IsUnset(), true, ErrInvalidControlPolicy, optparse.ControlPolicyWire{
		Master: c.Master().String(), Path: c.path.String(), LiteralPath: c.path.IsLiteral(), Persist: c.persist.String(),
	})
}
func (c *ControlPolicy) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(c, d, UnsetControlPolicy, decCtrlWire)
}
func decCtrlWire(w optparse.ControlPolicyWire) (ControlPolicy, error) {
	if w.LiteralPath && (w.Path == "" || optparse.IsNoneKeyword(strings.TrimSpace(w.Path))) {
		return UnsetControlPolicy(), domi18n.EF(ErrInvalidControlPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "literal_path"))
	}
	m, errM := optparse.DecodeOpt(w.Master, ParseControlMasterMode)
	p, errP := optparse.DecodeOpt(w.Path, func(s string) (ControlPathSpec, error) { return parseControlPathInternal(s, w.LiteralPath) })
	per, errPer := optparse.DecodeOpt(w.Persist, ParseControlPersist)
	return UnsetControlPolicy().WithMaster(m).WithPath(p).WithPersist(per), cmp.Or(errM, errP, errPer)
}
