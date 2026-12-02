package netaddr

import (
	"encoding"
	"net/netip"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var (
	_ encoding.TextAppender    = IPPrefix{}
	_ encoding.TextMarshaler   = IPPrefix{}
	_ encoding.TextUnmarshaler = (*IPPrefix)(nil)
)

// IPPrefix 表示经严格校验与规范化（主机位掩码归零）的不可变 IP CIDR 前缀（IPv4 或 IPv6）。
//
// 关键安全与规范化不变量（ADR-021 R-M2）：
//   - 构造期经 netip.ParsePrefix 校验并执行 Masked()，拒绝带区段标识（%zone）的 IPv6、
//     越界或含前导零的掩码位宽、方括号、空白及控制字符；
//   - ContainsHost 与 ContainsAddr 直接调用 p.prefix.Contains(addr)，绝不调用 addr.Unmap()，
//     严格保持 IPv4 与 IPv6 地址族隔离（IPv4-mapped IPv6 如 ::ffff:192.0.2.1 归属 IPv6），
//     带 %zone 的 IPv6 地址、DNS 主机名及无效零值一律失败关闭返回 false；
//   - 零值恒无效（IsValid() == false、Bits() == -1），且 Equal、ContainsHost 与序列化均严格失败关闭。
//
//xops:opaque
//xops:failclosed
type IPPrefix struct {
	prefix netip.Prefix
	valid  bool
}

// NewIPPrefix 从已解析的 netip.Prefix 构造规范化（Masked）的不可变 IPPrefix；
// 拒绝零值/无效前缀与携带区段标识的底层地址。
func NewIPPrefix(prefix netip.Prefix) (IPPrefix, error) {
	if !prefix.IsValid() || prefix.Addr().Zone() != "" {
		return IPPrefix{}, domi18n.EF(ErrInvalidPrefix, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "prefix"))
	}
	masked := prefix.Masked()
	if !masked.IsValid() {
		return IPPrefix{}, domi18n.EF(ErrInvalidPrefix, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "prefix"))
	}
	return IPPrefix{prefix: masked, valid: true}, nil
}

// ParseIPPrefix 解析标准 CIDR 文本（如 "10.20.0.0/16"、"fd00:20::/48"）为规范化 IPPrefix。
// 自动将主机位按掩码归零（Masked）；严禁空白、控制字符、IPv6 %zone 与非法位宽。
func ParseIPPrefix(raw string) (IPPrefix, error) {
	if raw == "" {
		return IPPrefix{}, domi18n.EF(ErrInvalidPrefix, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "prefix"))
	}
	if hasForbiddenHostChar(raw) {
		return IPPrefix{}, domi18n.EF(ErrInvalidPrefix, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "prefix"))
	}
	if strings.ContainsRune(raw, '%') {
		return IPPrefix{}, domi18n.EF(ErrInvalidPrefix, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "prefix"), domi18n.BoundStr("value", raw))
	}
	parsed, err := netip.ParsePrefix(raw)
	if err != nil || !parsed.IsValid() || parsed.Addr().Zone() != "" {
		return IPPrefix{}, domi18n.EF(ErrInvalidPrefix, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "prefix"), domi18n.BoundStr("value", raw))
	}
	return IPPrefix{prefix: parsed.Masked(), valid: true}, nil
}

// IsValid 报告 IPPrefix 是否经过合法构造。
func (p IPPrefix) IsValid() bool {
	return p.valid && p.prefix.IsValid()
}

// IsZero 报告 IPPrefix 是否为无效零值（配合 encoding/json/v2 omitzero）。
func (p IPPrefix) IsZero() bool {
	return !p.IsValid()
}

// Prefix 返回底层已 Masked 的 netip.Prefix 与 true；无效零值返回零值与 false。
func (p IPPrefix) Prefix() (netip.Prefix, bool) {
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	return p.prefix, true
}

// Addr 返回前缀网络地址（主机位已归零）与 true；无效零值返回零值与 false。
func (p IPPrefix) Addr() (netip.Addr, bool) {
	if !p.IsValid() {
		return netip.Addr{}, false
	}
	return p.prefix.Addr(), true
}

// Bits 返回前缀位宽（IPv4 为 [0, 32]，IPv6 为 [0, 128]）；无效零值返回 -1。
func (p IPPrefix) Bits() int {
	if !p.IsValid() {
		return -1
	}
	return p.prefix.Bits()
}

// Is4 报告前缀是否为纯 IPv4 CIDR（IPv4-mapped IPv6 前缀返回 false）。
func (p IPPrefix) Is4() bool {
	return p.IsValid() && p.prefix.Addr().Is4()
}

// Is6 报告前缀是否为 IPv6 CIDR（含 IPv4-mapped IPv6 如 ::ffff:192.0.2.0/120）。
func (p IPPrefix) Is6() bool {
	return p.IsValid() && p.prefix.Addr().Is6()
}

// ContainsAddr 报告 netip.Addr 是否落入当前 CIDR 前缀内。
// 严格遵守 R-M2：绝不调用 addr.Unmap()，保持 IPv4/IPv6 地址族隔离，带 %zone 的 IPv6 与无效值返回 false。
func (p IPPrefix) ContainsAddr(addr netip.Addr) bool {
	if !p.IsValid() || !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	return p.prefix.Contains(addr)
}

// ContainsHost 报告规范化主机 h 是否落入当前 CIDR 前缀内。
// 严格遵守 R-M2：直接对底层 netip.Addr 执行 p.prefix.Contains(addr)（绝不调用 addr.Unmap()），
// IPv4-mapped IPv6 归属 IPv6 地址族，带 %zone 的 IPv6、DNS 主机名及无效零值均明确返回 false。
func (p IPPrefix) ContainsHost(h CanonicalHost) bool {
	if !p.IsValid() || !h.IsIP() {
		return false
	}
	addr, ok := h.Addr()
	if !ok || addr.Zone() != "" {
		return false
	}
	return p.prefix.Contains(addr)
}

// String 返回主机位归零后的规范化 CIDR 文本（如 "10.20.0.0/16"、"2001:db8::/32"）；无效零值返回空串。
func (p IPPrefix) String() string {
	if !p.IsValid() {
		return ""
	}
	return p.prefix.String()
}

// Equal 严格比对两个 IPPrefix 是否均有效且规范化前缀完全相等（无效零值永不相等）。
func (p IPPrefix) Equal(other IPPrefix) bool {
	if !p.IsValid() || !other.IsValid() {
		return false
	}
	return p.prefix == other.prefix
}

// Compare 定义 IPPrefix 上的确定性全序关系（无效零值排在有效值之前，有效值委托 netip.Prefix.Compare）。
func (p IPPrefix) Compare(other IPPrefix) int {
	if !p.IsValid() && !other.IsValid() {
		return 0
	}
	if !p.IsValid() {
		return -1
	}
	if !other.IsValid() {
		return 1
	}
	return p.prefix.Compare(other.prefix)
}

// AppendText 实现 encoding.TextAppender（值接收者）；对无效零值失败关闭返回 ErrInvalidPrefix。
func (p IPPrefix) AppendText(b []byte) ([]byte, error) {
	if !p.IsValid() {
		return nil, ErrInvalidPrefix
	}
	return p.prefix.AppendTo(b), nil
}

// MarshalText 实现 encoding.TextMarshaler（值接收者），语义与 AppendText(nil) 完全一致。
func (p IPPrefix) MarshalText() ([]byte, error) {
	return p.AppendText(nil)
}

// UnmarshalText 实现 encoding.TextUnmarshaler，解析并 Masked 规范化 CIDR 文本；失败时重置为零值并失败关闭。
func (p *IPPrefix) UnmarshalText(text []byte) error {
	if p == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseIPPrefix(string(text))
	if err != nil {
		*p = IPPrefix{}
		return err
	}
	*p = parsed
	return nil
}
