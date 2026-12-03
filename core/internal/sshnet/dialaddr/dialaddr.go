package dialaddr

import (
	"net"
	"net/netip"
	"strconv"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

// DialTarget 表示经地址族过滤、IPv6 区段校验与 Unmap 规范化后的不可变单次拨号目标；
// 零值恒无效（fail-closed）。
//
// 核心安全与传输不变量：
//   - addr 恒有效且绝不为 IPv4-mapped IPv6（!addr.Is4In6()）；
//   - network 严格与 addr 地址族对齐：IPv4 恒绑定 "tcp4"，纯 IPv6 恒绑定 "tcp6"。
//
//xops:opaque
//xops:failclosed
type DialTarget struct {
	addr    netip.Addr
	network string
	valid   bool
}

// IsValid 报告 DialTarget 是否为满足地址族与网络严格对齐不变量的有效拨号目标。
func (t DialTarget) IsValid() bool {
	if !t.valid || !t.addr.IsValid() || t.addr.Is4In6() {
		return false
	}
	if t.addr.Is4() {
		return t.network == "tcp4"
	}
	return t.addr.Is6() && t.network == "tcp6"
}

// IsZero 报告 DialTarget 是否为无效零值。
func (t DialTarget) IsZero() bool {
	return !t.IsValid()
}

// Addr 返回已完成 Unmap 规范化的底层 IP 地址；无效零值返回零值 netip.Addr{}。
func (t DialTarget) Addr() netip.Addr {
	if !t.IsValid() {
		return netip.Addr{}
	}
	return t.addr
}

// Network 返回与 Addr 地址族严格对齐的 TCP 网络标识（"tcp4" 或 "tcp6"）；无效零值返回空串。
func (t DialTarget) Network() string {
	if !t.IsValid() {
		return ""
	}
	return t.network
}

// JoinHostPort 将规范 IP 与端口组合为可直接传入 net.Dialer 的 "host:port" 或 "[ipv6]:port" 文本；
// 无效零值返回空串。
func (t DialTarget) JoinHostPort(port uint16) string {
	if !t.IsValid() {
		return ""
	}
	return net.JoinHostPort(t.addr.String(), strconv.Itoa(int(port)))
}

// Equal 执行值语义相等判定；任一无效零值恒返回 false。
func (t DialTarget) Equal(other DialTarget) bool {
	if !t.IsValid() || !other.IsValid() {
		return false
	}
	return t.addr == other.addr && t.network == other.network
}

// TCPNetworkForFamily 将生效 AddressFamily 映射为标准库拨号网络名（"tcp"/"tcp4"/"tcp6"）；
// 对未设置（Unset）或非法枚举值严格失败关闭返回 ports.ErrInvalidArgument。
func TCPNetworkForFamily(af option.AddressFamily) (string, error) {
	switch af {
	case option.AddressFamilyAny:
		return "tcp", nil
	case option.AddressFamilyInet:
		return "tcp4", nil
	case option.AddressFamilyInet6:
		return "tcp6", nil
	default:
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "address_family"), domi18n.Str("value", af.String()))
	}
}

// MatchesAddressFamily 在 Unmap 前执行纯布尔地址族判定（零 error 吞噬）：
//   - 无效地址、AddressFamilyUnset 及任何未知枚举值一律返回 false（失败关闭）；
//   - AddressFamilyInet 仅允许纯 IPv4（拒绝 IPv6 与 ::ffff: 4-in-6）；
//   - AddressFamilyInet6 仅允许纯 IPv6（严拒 IPv4 与 ::ffff: 4-in-6）；
//   - AddressFamilyAny 放行有效地址，但拒绝带区段的 4-in-6（Is4In6() && Zone() != ""，避免 Unmap 无法剥离映射）。
func MatchesAddressFamily(addr netip.Addr, af option.AddressFamily) bool {
	if !addr.IsValid() {
		return false
	}
	switch af {
	case option.AddressFamilyInet:
		return addr.Is4()
	case option.AddressFamilyInet6:
		return addr.Is6() && !addr.Is4In6()
	case option.AddressFamilyAny:
		return !addr.Is4In6() || addr.Zone() == ""
	default:
		return false
	}
}

// NormalizeAndFilter 对候选 IP 切片按固定安全管线归一化为有序无重复 DialTarget 列表：
//  1. 校验 af 为合法已设置枚举（Unset/非法值返回 ports.ErrInvalidArgument）；
//  2. 先在 Unmap 前经 MatchesAddressFamily 执行地址族过滤；
//  3. 校验通过族过滤地址的 IPv6 区段标识（netaddr.ValidateIPv6Zone，非法区段失败关闭返回 ports.ErrInvalidArgument）；
//  4. 执行 ip.Unmap()、保序去重并按 Is4()/Is6() 严格绑定 "tcp4"/"tcp6"；
//  5. 若最终候选集合为空，返回 ports.ErrNotFound。
func NormalizeAndFilter(addrs []netip.Addr, af option.AddressFamily) ([]DialTarget, error) {
	if _, err := TCPNetworkForFamily(af); err != nil {
		return nil, err
	}
	out := make([]DialTarget, 0, len(addrs))
	seen := make(map[netip.Addr]bool, len(addrs))
	for _, ip := range addrs {
		if !MatchesAddressFamily(ip, af) {
			continue
		}
		if err := netaddr.ValidateIPv6Zone(ip.Zone()); err != nil {
			return nil, domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
		}
		target, ok := buildDialTarget(ip.Unmap())
		if !ok || seen[target.addr] {
			continue
		}
		seen[target.addr] = true
		out = append(out, target)
	}
	if len(out) == 0 {
		return nil, ports.ErrNotFound
	}
	return out, nil
}

func buildDialTarget(unmapped netip.Addr) (DialTarget, bool) {
	if !unmapped.IsValid() || unmapped.Is4In6() {
		return DialTarget{}, false
	}
	if unmapped.Is4() {
		return DialTarget{addr: unmapped, network: "tcp4", valid: true}, true
	}
	if unmapped.Is6() {
		return DialTarget{addr: unmapped, network: "tcp6", valid: true}, true
	}
	return DialTarget{}, false
}
