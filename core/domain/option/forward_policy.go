package option

import (
	"encoding/json/jsontext"
	"math"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	DefaultStreamLocalBindMask uint32 = 0o177
	TunnelIDAny                uint32 = math.MaxInt32
)

//xops:opaque
//xops:failclosed
type ForwardEndpoint struct {
	data  forwardEndpointData
	valid bool
}

func ParseDynamicForward(raw string) (ForwardEndpoint, error) {
	d, err := parseDynamicForwardRaw(raw, ErrInvalidOption, ErrInvalidPercentInput)
	if err != nil {
		return ForwardEndpoint{}, err
	}
	return ForwardEndpoint{d, true}, nil
}
func (e ForwardEndpoint) IsValid() bool      { return e.valid }
func (e ForwardEndpoint) IsZero() bool       { return !e.valid }
func (e ForwardEndpoint) IsUnix() bool       { return e.valid && e.data.socketPath != "" }
func (e ForwardEndpoint) SocketPath() string { return e.data.socketPath }
func (e ForwardEndpoint) Host() string       { return e.data.host }
func (e ForwardEndpoint) Port() uint16       { return e.data.port }
func (e ForwardEndpoint) HasHost() bool      { return e.valid && e.data.hasHost }
func (e ForwardEndpoint) IsWildcard() bool   { return e.valid && e.data.wildcard }
func (e ForwardEndpoint) String() string {
	if e.valid {
		return formatForwardEndpoint(e.data)
	}
	return ""
}
func (e ForwardEndpoint) Equal(o ForwardEndpoint) bool        { return e.valid && o.valid && e.data == o.data }
func (e ForwardEndpoint) AppendText(b []byte) ([]byte, error) { return appVal(b, e) }
func (e ForwardEndpoint) MarshalText() ([]byte, error)        { return e.AppendText(nil) }
func (e *ForwardEndpoint) UnmarshalText(t []byte) error       { return um(e, t, ParseDynamicForward) }

//xops:opaque
//xops:failclosed
type ForwardSpec struct {
	bind, dest ForwardEndpoint
	dynamic    bool
	valid      bool
}

func ParseLocalForward(s string) (ForwardSpec, error) {
	return fwdSpec(parseLocalForwardRaw(s, ErrInvalidOption, ErrInvalidPercentInput))
}
func ParseRemoteForward(s string) (ForwardSpec, error) {
	return fwdSpec(parseRemoteForwardRaw(s, ErrInvalidOption, ErrInvalidPercentInput))
}
func fwdSpec(d forwardSpecData, err error) (ForwardSpec, error) {
	if err != nil {
		return ForwardSpec{}, err
	}
	return ForwardSpec{ForwardEndpoint{d.bind, true}, ForwardEndpoint{d.dest, !d.isDynamic}, d.isDynamic, true}, nil
}
func (s ForwardSpec) IsValid() bool {
	return s.valid && s.bind.IsValid() && (s.dynamic || s.dest.IsValid())
}
func (s ForwardSpec) IsZero() bool          { return !s.IsValid() }
func (s ForwardSpec) Bind() ForwardEndpoint { return s.bind }
func (s ForwardSpec) Dest() ForwardEndpoint { return s.dest }
func (s ForwardSpec) IsDynamic() bool       { return s.valid && s.dynamic }
func (s ForwardSpec) String() string {
	if s.IsValid() {
		return formatForwardSpec(forwardSpecData{bind: s.bind.data, dest: s.dest.data, isDynamic: s.dynamic})
	}
	return ""
}
func (s ForwardSpec) Equal(o ForwardSpec) bool {
	return s.IsValid() && o.IsValid() && s.dynamic == o.dynamic && s.bind.Equal(o.bind) && (s.dynamic || s.dest.Equal(o.dest))
}
func (s ForwardSpec) AppendText(b []byte) ([]byte, error) { return appVal(b, s) }
func (s ForwardSpec) MarshalText() ([]byte, error)        { return s.AppendText(nil) }
func (s *ForwardSpec) UnmarshalText(t []byte) error       { return um(s, t, ParseRemoteForward) }

type dedupList[T dedupItem[T]] struct{ items []T }

func (d dedupList[T]) IsUnset() bool      { return len(d.items) == 0 }
func (d dedupList[T]) IsZero() bool       { return len(d.items) == 0 }
func (d dedupList[T]) Items() []T         { return slices.Clone(d.items) }
func (d dedupList[T]) RawItems() []string { return formatDedupSlice(d.items) }

//xops:opaque
//xops:failclosed
type ForwardList struct{ dedupList[ForwardSpec] }

func UnsetForwardList() ForwardList { return ForwardList{} }
func NewForwardList(specs ...ForwardSpec) (ForwardList, error) {
	out, err := buildDedupSlice(specs, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward")))
	return ForwardList{dedupList[ForwardSpec]{out}}, err
}
func ParseLocalForwardList(raws []string) (ForwardList, error) {
	out, err := parseDedupSlice(raws, ErrInvalidOption, ParseLocalForward)
	return ForwardList{dedupList[ForwardSpec]{out}}, err
}
func ParseRemoteForwardList(raws []string) (ForwardList, error) {
	out, err := parseDedupSlice(raws, ErrInvalidOption, ParseRemoteForward)
	return ForwardList{dedupList[ForwardSpec]{out}}, err
}

func (l ForwardList) Clone() ForwardList {
	return ForwardList{dedupList[ForwardSpec]{slices.Clone(l.items)}}
}
func (l ForwardList) Equal(o ForwardList) bool {
	return slices.EqualFunc(l.items, o.items, ForwardSpec.Equal)
}
func (l ForwardList) Compose(lo ForwardList) ForwardList {
	return ForwardList{dedupList[ForwardSpec]{composeDedupSlice(l.items, lo.items)}}
}
func FoldForwardLists(ls ...ForwardList) ForwardList {
	return foldMonoid(UnsetForwardList(), ForwardList.Compose, ls)
}

func (l ForwardList) IsValidLocal() bool { return l.allValid(false) }

func (l ForwardList) IsValidRemote() bool { return l.allValid(true) }

func (l ForwardList) allValid(allowRemote bool) bool {
	return !slices.ContainsFunc(l.items, func(s ForwardSpec) bool {
		return !s.IsValid() || (!allowRemote && (s.IsDynamic() || (!s.bind.IsUnix() && s.bind.Port() == 0)))
	})
}

func (l ForwardList) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, l.IsUnset(), l.allValid(true), ErrInvalidOption, l.RawItems())
}
func (l *ForwardList) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(l, d, UnsetForwardList, ParseRemoteForwardList)
}

//xops:opaque
//xops:failclosed
type DynamicForwardList struct{ dedupList[ForwardEndpoint] }

func UnsetDynamicForwardList() DynamicForwardList { return DynamicForwardList{} }
func NewDynamicForwardList(eps ...ForwardEndpoint) (DynamicForwardList, error) {
	out, err := buildDedupSlice(eps, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dynamic_forward")))
	return DynamicForwardList{dedupList[ForwardEndpoint]{out}}, err
}
func ParseDynamicForwardList(raws []string) (DynamicForwardList, error) {
	out, err := parseDedupSlice(raws, ErrInvalidOption, ParseDynamicForward)
	return DynamicForwardList{dedupList[ForwardEndpoint]{out}}, err
}

func (l DynamicForwardList) Clone() DynamicForwardList {
	return DynamicForwardList{dedupList[ForwardEndpoint]{slices.Clone(l.items)}}
}
func (l DynamicForwardList) Equal(o DynamicForwardList) bool {
	return slices.EqualFunc(l.items, o.items, ForwardEndpoint.Equal)
}
func (l DynamicForwardList) Compose(lo DynamicForwardList) DynamicForwardList {
	return DynamicForwardList{dedupList[ForwardEndpoint]{composeDedupSlice(l.items, lo.items)}}
}
func FoldDynamicForwardLists(ls ...DynamicForwardList) DynamicForwardList {
	return foldMonoid(UnsetDynamicForwardList(), DynamicForwardList.Compose, ls)
}

func (l DynamicForwardList) IsValidAll() bool {
	return !slices.ContainsFunc(l.items, func(e ForwardEndpoint) bool { return !e.IsValid() || (!e.IsUnix() && e.Port() == 0) })
}

func (l DynamicForwardList) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, l.IsUnset(), l.IsValidAll(), ErrInvalidOption, l.RawItems())
}
func (l *DynamicForwardList) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(l, d, UnsetDynamicForwardList, ParseDynamicForwardList)
}

//xops:opaque
//xops:failclosed
type StreamLocalBindMask struct {
	mask  uint32
	valid bool
}

func defaultStreamLocalBindMaskSpec() StreamLocalBindMask {
	return StreamLocalBindMask{DefaultStreamLocalBindMask, true}
}

func NewStreamLocalBindMask(mask uint32) (StreamLocalBindMask, error) {
	err := validateOctalMask(mask, ErrInvalidOption)
	if err != nil {
		return StreamLocalBindMask{}, err
	}
	return StreamLocalBindMask{mask, true}, nil
}
func ParseStreamLocalBindMask(raw string) (StreamLocalBindMask, error) {
	v, err := parseStreamLocalBindMaskRaw(raw, ErrInvalidOption)
	if err != nil {
		return StreamLocalBindMask{}, err
	}
	return StreamLocalBindMask{v, true}, nil
}
func (m StreamLocalBindMask) IsValid() bool { return m.valid && m.mask <= 0o777 }
func (m StreamLocalBindMask) IsZero() bool  { return !m.IsValid() }
func (m StreamLocalBindMask) Value() uint32 {
	if !m.IsValid() {
		return 0
	}
	return m.mask
}
func (m StreamLocalBindMask) String() string {
	if m.IsValid() {
		return formatOctalMask(m.mask)
	}
	return ""
}
func (m StreamLocalBindMask) Equal(o StreamLocalBindMask) bool {
	return m.IsValid() && o.IsValid() && m.mask == o.mask
}
func (m StreamLocalBindMask) AppendText(b []byte) ([]byte, error) { return appVal(b, m) }
func (m StreamLocalBindMask) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *StreamLocalBindMask) UnmarshalText(t []byte) error {
	return um(m, t, ParseStreamLocalBindMask)
}

//xops:opaque
//xops:failclosed
type TunnelDeviceSpec struct {
	localUnit, remoteUnit uint32
	valid                 bool
}

func DefaultTunnelDeviceSpec() TunnelDeviceSpec {
	return TunnelDeviceSpec{TunnelIDAny, TunnelIDAny, true}
}
func NewTunnelDeviceSpec(localUnit, remoteUnit uint32) (TunnelDeviceSpec, error) {
	err := validateTunnelUnits(localUnit, remoteUnit, ErrInvalidOption)
	if err != nil {
		return TunnelDeviceSpec{}, err
	}
	return TunnelDeviceSpec{localUnit, remoteUnit, true}, nil
}
func ParseTunnelDevice(raw string) (TunnelDeviceSpec, error) {
	loc, rem, err := parseTunnelDeviceRaw(raw, ErrInvalidOption)
	if err != nil {
		return TunnelDeviceSpec{}, err
	}
	return TunnelDeviceSpec{loc, rem, true}, nil
}
func (d TunnelDeviceSpec) IsValid() bool {
	return d.valid && d.localUnit <= TunnelIDAny && d.remoteUnit <= TunnelIDAny
}
func (d TunnelDeviceSpec) IsZero() bool       { return !d.IsValid() }
func (d TunnelDeviceSpec) LocalUnit() uint32  { return d.localUnit }
func (d TunnelDeviceSpec) RemoteUnit() uint32 { return d.remoteUnit }
func (d TunnelDeviceSpec) String() string {
	if d.IsValid() {
		return formatTunnelDevice(d.localUnit, d.remoteUnit)
	}
	return ""
}
func (d TunnelDeviceSpec) Equal(o TunnelDeviceSpec) bool {
	return d.IsValid() && o.IsValid() && d.localUnit == o.localUnit && d.remoteUnit == o.remoteUnit
}
func (d TunnelDeviceSpec) AppendText(b []byte) ([]byte, error) { return appVal(b, d) }
func (d TunnelDeviceSpec) MarshalText() ([]byte, error)        { return d.AppendText(nil) }
func (d *TunnelDeviceSpec) UnmarshalText(t []byte) error       { return um(d, t, ParseTunnelDevice) }
