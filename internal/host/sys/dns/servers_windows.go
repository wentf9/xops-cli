//go:build windows

package dns

import (
	"context"
	"errors"
	"net/netip"
	"unsafe"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/sys/windows"
)

func loadSystemDNSConfigOS(_ context.Context, _ ports.OperatorReadFS) (systemDNSConfig, error) {
	flags := uint32(windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_FRIENDLY_NAME)
	buf, err := queryAdaptersBuffer(flags)
	if err != nil {
		return systemDNSConfig{}, i18n.Wrap(err, i18n.KeyHostSSHFPWinAdaptersFailed)
	}
	servers := collectWindowsDNSServers((*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])))
	if len(servers) == 0 {
		return systemDNSConfig{}, i18n.EF(ports.ErrNotFound, i18n.KeyHostSSHFPNoServers)
	}
	// Windows 本地 DNS 桩默认不透传上游 DNSSEC AD 信任标记，保持 trustAD=false 失败关闭。
	return systemDNSConfig{servers: servers, trustAD: false}, nil
}

func queryAdaptersBuffer(flags uint32) ([]byte, error) {
	bufLen := uint32(15000)
	buf := make([]byte, bufLen)
	err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &bufLen)
	if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
		buf = make([]byte, bufLen)
		err = windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &bufLen)
	}
	return buf, err
}

func collectWindowsDNSServers(head *windows.IpAdapterAddresses) []domdns.ServerSpec {
	var servers []domdns.ServerSpec
	seen := make(map[string]bool)
	for cur := head; cur != nil && len(servers) < maxSystemDNSServers; cur = cur.Next {
		if cur.OperStatus != windows.IfOperStatusUp {
			continue
		}
		servers = appendAdapterDNSServers(servers, seen, cur.FirstDnsServerAddress)
	}
	return servers
}

func appendAdapterDNSServers(servers []domdns.ServerSpec, seen map[string]bool, head *windows.IpAdapterDnsServerAdapter) []domdns.ServerSpec {
	for item := head; item != nil && len(servers) < maxSystemDNSServers; item = item.Next {
		addr, ok := parseWindowsDNSAddr(&item.Address)
		if !ok {
			continue
		}
		srv, err := domdns.ParseServerSpec(addr.String())
		if err != nil {
			continue
		}
		if key := srv.String(); !seen[key] {
			seen[key] = true
			servers = append(servers, srv)
		}
	}
	return servers
}

func parseWindowsDNSAddr(sa *windows.SocketAddress) (netip.Addr, bool) {
	ip := sa.IP()
	if ip == nil {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	// 跳过 Windows 未配置 IPv6 DNS 时自动填充的 fec0:0:0:ffff::1..3 站点本地伪地址。
	if addr.Is6() && isWindowsSiteLocalFEC0(addr) {
		return netip.Addr{}, false
	}
	return addr, true
}

func isWindowsSiteLocalFEC0(addr netip.Addr) bool {
	b := addr.As16()
	return b[0] == 0xfe && b[1] == 0xc0 && b[2] == 0x00 && b[3] == 0x00 && b[4] == 0x00 && b[5] == 0x00 && b[6] == 0xff && b[7] == 0xff
}
