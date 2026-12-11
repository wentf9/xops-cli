// Package dns 提供纯 Go 统一网络 DNS 解析器（支持按域分流、UDP/TCP/DoT/DoH 与系统回退）。
package dns

import (
	"context"
	"crypto/tls"
	"net/netip"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	maxSystemDNSServers = 3
	dnsHeaderBytes      = 12
	dnsUDPMaxPayload    = 4096
	dnsEDNSUDPPayload   = 1232
	dnsMaxWireBytes     = 65535
	maxDNSNameJumps     = 16
	maxCNAMEHops        = 8

	dnsTypeA     uint16 = 1
	dnsTypeCNAME uint16 = 5
	dnsTypeAAAA  uint16 = 28
	dnsTypeOPT   uint16 = 41
	dnsTypeSSHFP uint16 = 44
	dnsClassIN   uint16 = 1

	dnsFlagQR    uint16 = 0x8000
	dnsFlagTC    uint16 = 0x0200
	dnsFlagRD    uint16 = 0x0100
	dnsFlagAD    uint16 = 0x0020
	dnsRcodeMask uint16 = 0x000f
	dnsEDNSDOBit uint16 = 0x8000

	dnsRcodeOK       uint16 = 0
	dnsRcodeFormErr  uint16 = 1
	dnsRcodeServFail uint16 = 2
	dnsRcodeNXDomain uint16 = 3
	dnsRcodeNotImp   uint16 = 4
	dnsRcodeRefused  uint16 = 5
)

type SystemBackend interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

type Spec struct {
	Config        algebraic.Option[domdns.Config]
	OperatorFS    ports.OperatorReadFS
	Entropy       ports.Entropy
	SystemBackend SystemBackend
	BaseTLSConfig *tls.Config
}

type systemDNSConfig struct {
	servers []domdns.ServerSpec
	trustAD bool
}

var _ ports.DNSResolverPort = (*Resolver)(nil)
