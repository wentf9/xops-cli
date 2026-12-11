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

//xops:opaque
//xops:failclosed
type DialTarget struct {
	addr    netip.Addr
	network string
	valid   bool
}

func (t DialTarget) IsValid() bool {
	if !t.valid || !t.addr.IsValid() || t.addr.Is4In6() {
		return false
	}
	if t.addr.Is4() {
		return t.network == "tcp4"
	}
	return t.addr.Is6() && t.network == "tcp6"
}

func (t DialTarget) IsZero() bool {
	return !t.IsValid()
}

func (t DialTarget) Addr() netip.Addr {
	if !t.IsValid() {
		return netip.Addr{}
	}
	return t.addr
}

func (t DialTarget) Network() string {
	if !t.IsValid() {
		return ""
	}
	return t.network
}

func (t DialTarget) JoinHostPort(port uint16) string {
	if !t.IsValid() {
		return ""
	}
	return net.JoinHostPort(t.addr.String(), strconv.Itoa(int(port)))
}

func (t DialTarget) Equal(other DialTarget) bool {
	if !t.IsValid() || !other.IsValid() {
		return false
	}
	return t.addr == other.addr && t.network == other.network
}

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

// MatchesAddressFamily 在 Unmap 前按严格地址族过滤（Inet/Inet6 均拒 ::ffff: 4-in-6）；Any 亦拒带区段 4-in-6（Unmap 无法剥离区段）。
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
