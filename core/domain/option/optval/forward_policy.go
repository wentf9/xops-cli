package optval

import (
	"encoding/json/jsontext"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

const (
	// DefaultStreamLocalBindMask 为 OpenSSH 默认 StreamLocalBindMask（0177）。
	DefaultStreamLocalBindMask uint32 = optparse.DefaultStreamLocalBindMask
	// TunnelIDAny 表示 OpenSSH TunnelDevice 的 "any" 隧道单元号（0x7fffffff）。
	TunnelIDAny uint32 = optparse.TunnelIDAny
)

// ForwardEndpoint 表示经校验的 TCP 或 StreamLocal 转发端点（亦直接表示 DynamicForward）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ForwardEndpoint struct {
	data  optparse.ForwardEndpointData
	valid bool
}

// ParseDynamicForward 解析 DynamicForward（[bind_address:]port 或 StreamLocal 套接字路径）。
func ParseDynamicForward(raw string) (ForwardEndpoint, error) {
	d, err := optparse.ParseDynamicForwardRaw(raw, ErrInvalidOption, ErrInvalidPercentInput)
	return pickIf(err == nil, ForwardEndpoint{d, true}, ForwardEndpoint{}), err
}
func (e ForwardEndpoint) IsValid() bool      { return e.valid }
func (e ForwardEndpoint) IsZero() bool       { return !e.valid }
func (e ForwardEndpoint) IsUnix() bool       { return e.valid && e.data.SocketPath != "" }
func (e ForwardEndpoint) SocketPath() string { return e.data.SocketPath }
func (e ForwardEndpoint) Host() string       { return e.data.Host }
func (e ForwardEndpoint) Port() uint16       { return e.data.Port }
func (e ForwardEndpoint) HasHost() bool      { return e.valid && e.data.HasHost }
func (e ForwardEndpoint) IsWildcard() bool   { return e.valid && e.data.Wildcard }
func (e ForwardEndpoint) String() string {
	return pickIf(e.valid, optparse.FormatForwardEndpoint(e.data), "")
}
func (e ForwardEndpoint) Equal(o ForwardEndpoint) bool        { return e.valid && o.valid && e.data == o.data }
func (e ForwardEndpoint) AppendText(b []byte) ([]byte, error) { return appVal(b, e) }
func (e ForwardEndpoint) MarshalText() ([]byte, error)        { return e.AppendText(nil) }
func (e *ForwardEndpoint) UnmarshalText(t []byte) error       { return um(e, t, ParseDynamicForward) }

// ForwardSpec 表示经校验的 LocalForward 或 RemoteForward 转发规范（支持反向动态 RemoteForward）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ForwardSpec struct {
	bind, dest ForwardEndpoint
	dynamic    bool
	valid      bool
}

// ParseLocalForward 与 ParseRemoteForward 分别按 OpenSSH 语法解析本地与远端转发规范。
func ParseLocalForward(s string) (ForwardSpec, error) {
	return fwdSpec(optparse.ParseLocalForwardRaw(s, ErrInvalidOption, ErrInvalidPercentInput))
}
func ParseRemoteForward(s string) (ForwardSpec, error) {
	return fwdSpec(optparse.ParseRemoteForwardRaw(s, ErrInvalidOption, ErrInvalidPercentInput))
}
func fwdSpec(d optparse.ForwardSpecData, err error) (ForwardSpec, error) {
	return pickIf(err == nil, ForwardSpec{ForwardEndpoint{d.Bind, true}, ForwardEndpoint{d.Dest, !d.IsDynamic}, d.IsDynamic, true}, ForwardSpec{}), err
}
func (s ForwardSpec) IsValid() bool {
	return s.valid && s.bind.IsValid() && (s.dynamic || s.dest.IsValid())
}
func (s ForwardSpec) IsZero() bool          { return !s.IsValid() }
func (s ForwardSpec) Bind() ForwardEndpoint { return s.bind }
func (s ForwardSpec) Dest() ForwardEndpoint { return s.dest }
func (s ForwardSpec) IsDynamic() bool       { return s.valid && s.dynamic }
func (s ForwardSpec) String() string {
	return pickIf(s.IsValid(), optparse.FormatForwardSpec(optparse.ForwardSpecData{Bind: s.bind.data, Dest: s.dest.data, IsDynamic: s.dynamic}), "")
}
func (s ForwardSpec) Equal(o ForwardSpec) bool {
	return s.IsValid() && o.IsValid() && s.dynamic == o.dynamic && s.bind.Equal(o.bind) && (s.dynamic || s.dest.Equal(o.dest))
}
func (s ForwardSpec) AppendText(b []byte) ([]byte, error) { return appVal(b, s) }
func (s ForwardSpec) MarshalText() ([]byte, error)        { return s.AppendText(nil) }
func (s *ForwardSpec) UnmarshalText(t []byte) error       { return um(s, t, ParseRemoteForward) }

type dedupList[T optparse.DedupItem[T]] struct{ items []T }

func (d dedupList[T]) IsUnset() bool      { return len(d.items) == 0 }
func (d dedupList[T]) IsZero() bool       { return len(d.items) == 0 }
func (d dedupList[T]) Items() []T         { return slices.Clone(d.items) }
func (d dedupList[T]) RawItems() []string { return optparse.FormatDedupSlice(d.items) }

// ForwardList 表示 LocalForward / RemoteForward 的保序去重追加幺半群（空列表为单位元）。
//
//xops:opaque
//xops:failclosed
type ForwardList struct{ dedupList[ForwardSpec] }

// UnsetForwardList、NewForwardList、ParseLocalForwardList、ParseRemoteForwardList 与 FoldForwardLists 构造及复合转发列表。
func UnsetForwardList() ForwardList { return ForwardList{} }
func NewForwardList(specs ...ForwardSpec) (ForwardList, error) {
	out, err := optparse.BuildDedupSlice(specs, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward")))
	return ForwardList{dedupList[ForwardSpec]{out}}, err
}
func ParseLocalForwardList(raws []string) (ForwardList, error) {
	out, err := optparse.ParseDedupSlice(raws, ErrInvalidOption, ParseLocalForward)
	return ForwardList{dedupList[ForwardSpec]{out}}, err
}
func ParseRemoteForwardList(raws []string) (ForwardList, error) {
	out, err := optparse.ParseDedupSlice(raws, ErrInvalidOption, ParseRemoteForward)
	return ForwardList{dedupList[ForwardSpec]{out}}, err
}

// Clone 返回转发列表的防御性深拷贝。
func (l ForwardList) Clone() ForwardList {
	return ForwardList{dedupList[ForwardSpec]{slices.Clone(l.items)}}
}
func (l ForwardList) Equal(o ForwardList) bool {
	return slices.EqualFunc(l.items, o.items, ForwardSpec.Equal)
}
func (l ForwardList) Compose(lo ForwardList) ForwardList {
	return ForwardList{dedupList[ForwardSpec]{optparse.ComposeDedupSlice(l.items, lo.items)}}
}
func FoldForwardLists(ls ...ForwardList) ForwardList {
	return optparse.FoldMonoid(UnsetForwardList(), ForwardList.Compose, ls)
}

// IsValidLocal 校验列表全部条目均为合法 LocalForward 规范（禁止反向动态与 0 端口）。
func (l ForwardList) IsValidLocal() bool { return l.allValid(false) }

// IsValidRemote 校验列表全部条目均为合法 RemoteForward 规范（允许反向动态与 0 端口）。
func (l ForwardList) IsValidRemote() bool { return l.allValid(true) }

func (l ForwardList) allValid(allowRemote bool) bool {
	return !slices.ContainsFunc(l.items, func(s ForwardSpec) bool {
		return !s.IsValid() || (!allowRemote && (s.IsDynamic() || (!s.bind.IsUnix() && s.bind.Port() == 0)))
	})
}

// MarshalJSONTo 与 UnmarshalJSONFrom 实现 ForwardList 的 json/v2 确定性编解码。
func (l ForwardList) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, l.IsUnset(), l.allValid(true), ErrInvalidOption, l.RawItems())
}
func (l *ForwardList) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(l, d, UnsetForwardList, ParseRemoteForwardList)
}

// DynamicForwardList 表示 DynamicForward 的保序去重追加幺半群（空列表为单位元）。
//
//xops:opaque
//xops:failclosed
type DynamicForwardList struct{ dedupList[ForwardEndpoint] }

// UnsetDynamicForwardList、NewDynamicForwardList、ParseDynamicForwardList 与 FoldDynamicForwardLists 构造及复合动态转发列表。
func UnsetDynamicForwardList() DynamicForwardList { return DynamicForwardList{} }
func NewDynamicForwardList(eps ...ForwardEndpoint) (DynamicForwardList, error) {
	out, err := optparse.BuildDedupSlice(eps, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dynamic_forward")))
	return DynamicForwardList{dedupList[ForwardEndpoint]{out}}, err
}
func ParseDynamicForwardList(raws []string) (DynamicForwardList, error) {
	out, err := optparse.ParseDedupSlice(raws, ErrInvalidOption, ParseDynamicForward)
	return DynamicForwardList{dedupList[ForwardEndpoint]{out}}, err
}

// Clone 返回动态转发列表的防御性深拷贝。
func (l DynamicForwardList) Clone() DynamicForwardList {
	return DynamicForwardList{dedupList[ForwardEndpoint]{slices.Clone(l.items)}}
}
func (l DynamicForwardList) Equal(o DynamicForwardList) bool {
	return slices.EqualFunc(l.items, o.items, ForwardEndpoint.Equal)
}
func (l DynamicForwardList) Compose(lo DynamicForwardList) DynamicForwardList {
	return DynamicForwardList{dedupList[ForwardEndpoint]{optparse.ComposeDedupSlice(l.items, lo.items)}}
}
func FoldDynamicForwardLists(ls ...DynamicForwardList) DynamicForwardList {
	return optparse.FoldMonoid(UnsetDynamicForwardList(), DynamicForwardList.Compose, ls)
}

// IsValidAll 校验动态转发列表内全部条目均合法且非 0 TCP 端口。
func (l DynamicForwardList) IsValidAll() bool {
	return !slices.ContainsFunc(l.items, func(e ForwardEndpoint) bool { return !e.IsValid() || (!e.IsUnix() && e.Port() == 0) })
}

// MarshalJSONTo 与 UnmarshalJSONFrom 实现 DynamicForwardList 的 json/v2 确定性编解码。
func (l DynamicForwardList) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, l.IsUnset(), l.IsValidAll(), ErrInvalidOption, l.RawItems())
}
func (l *DynamicForwardList) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(l, d, UnsetDynamicForwardList, ParseDynamicForwardList)
}

// StreamLocalBindMask 表示经校验的 Unix 域套接字八进制绑定掩码（0000..0777）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type StreamLocalBindMask struct {
	mask  uint32
	valid bool
}

// DefaultStreamLocalBindMaskSpec 返回 OpenSSH 默认 StreamLocalBindMask（0177）不可变值对象。
func DefaultStreamLocalBindMaskSpec() StreamLocalBindMask {
	return StreamLocalBindMask{DefaultStreamLocalBindMask, true}
}

// NewStreamLocalBindMask 与 ParseStreamLocalBindMask 构造不可变八进制绑定掩码值对象。
func NewStreamLocalBindMask(mask uint32) (StreamLocalBindMask, error) {
	err := optparse.ValidateOctalMask(mask, ErrInvalidOption)
	return pickIf(err == nil, StreamLocalBindMask{mask, true}, StreamLocalBindMask{}), err
}
func ParseStreamLocalBindMask(raw string) (StreamLocalBindMask, error) {
	v, err := optparse.ParseStreamLocalBindMaskRaw(raw, ErrInvalidOption)
	return pickIf(err == nil, StreamLocalBindMask{v, true}, StreamLocalBindMask{}), err
}
func (m StreamLocalBindMask) IsValid() bool { return m.valid && m.mask <= 0o777 }
func (m StreamLocalBindMask) IsZero() bool  { return !m.IsValid() }
func (m StreamLocalBindMask) Value() uint32 { return pickIf(m.IsValid(), m.mask, 0) }
func (m StreamLocalBindMask) String() string {
	return pickIf(m.IsValid(), optparse.FormatOctalMask(m.mask), "")
}
func (m StreamLocalBindMask) Equal(o StreamLocalBindMask) bool {
	return m.IsValid() && o.IsValid() && m.mask == o.mask
}
func (m StreamLocalBindMask) AppendText(b []byte) ([]byte, error) { return appVal(b, m) }
func (m StreamLocalBindMask) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *StreamLocalBindMask) UnmarshalText(t []byte) error {
	return um(m, t, ParseStreamLocalBindMask)
}

// TunnelDeviceSpec 表示 OpenSSH TunnelDevice（local[:remote]）不可变隧道设备规格；零值恒无效。
//
//xops:opaque
//xops:failclosed
type TunnelDeviceSpec struct {
	localUnit, remoteUnit uint32
	valid                 bool
}

// DefaultTunnelDeviceSpec、NewTunnelDeviceSpec 与 ParseTunnelDevice 构造隧道设备规格。
func DefaultTunnelDeviceSpec() TunnelDeviceSpec {
	return TunnelDeviceSpec{TunnelIDAny, TunnelIDAny, true}
}
func NewTunnelDeviceSpec(localUnit, remoteUnit uint32) (TunnelDeviceSpec, error) {
	err := optparse.ValidateTunnelUnits(localUnit, remoteUnit, ErrInvalidOption)
	return pickIf(err == nil, TunnelDeviceSpec{localUnit, remoteUnit, true}, TunnelDeviceSpec{}), err
}
func ParseTunnelDevice(raw string) (TunnelDeviceSpec, error) {
	loc, rem, err := optparse.ParseTunnelDeviceRaw(raw, ErrInvalidOption)
	return pickIf(err == nil, TunnelDeviceSpec{loc, rem, true}, TunnelDeviceSpec{}), err
}
func (d TunnelDeviceSpec) IsValid() bool {
	return d.valid && d.localUnit <= TunnelIDAny && d.remoteUnit <= TunnelIDAny
}
func (d TunnelDeviceSpec) IsZero() bool       { return !d.IsValid() }
func (d TunnelDeviceSpec) LocalUnit() uint32  { return d.localUnit }
func (d TunnelDeviceSpec) RemoteUnit() uint32 { return d.remoteUnit }
func (d TunnelDeviceSpec) String() string {
	return pickIf(d.IsValid(), optparse.FormatTunnelDevice(d.localUnit, d.remoteUnit), "")
}
func (d TunnelDeviceSpec) Equal(o TunnelDeviceSpec) bool {
	return d.IsValid() && o.IsValid() && d.localUnit == o.localUnit && d.remoteUnit == o.remoteUnit
}
func (d TunnelDeviceSpec) AppendText(b []byte) ([]byte, error) { return appVal(b, d) }
func (d TunnelDeviceSpec) MarshalText() ([]byte, error)        { return d.AppendText(nil) }
func (d *TunnelDeviceSpec) UnmarshalText(t []byte) error       { return um(d, t, ParseTunnelDevice) }
