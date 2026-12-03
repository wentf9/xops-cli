// Package dns 实现 XOps v2 纯 Go、零三方依赖的统一网络 DNS 解析层（ports.DNSResolverPort）：
//   - 统一汇聚自定义 DNS（按域分流 routes → 全局 servers）与系统 DNS（fallback_to_system）两级网络解析；
//   - 以五态错误代数（queryOutcome：Hit / Absence / HardError / InvalidInput / Canceled）保真主层硬错、
//     短路非法入参/取消并杜绝 SSHFP 无系统服务器时静默降级覆盖硬错；
//   - 以不可变 dnsQueryName 完整校验 RFC 1123/文本安全并向 SystemBackend 保真根锚定尾点 '.'；
//   - 原生支持 UDP（收到 TC=1 自动回退 TCP）、显式 TCP、DoT（tls://，RFC 7858）与 DoH（https://，RFC 8484）；
//   - 统一承接 A/AAAA（拨号与规范化）、CNAME（含 NODATA 返自身）与 SSHFP（含传输门控 DNSSEC AD 校验）；
//   - 全包遵循 CGO_ENABLED=0 跨平台、零裸 go（并发经 core/conc.RunWait）、零隐式全局状态与 MCP 物理隔离（绝不隐式构造 OperatorReadFS）。
package dns

import (
	"context"
	"crypto/tls"
	"net/netip"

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

// SystemBackend 抽象本机系统 DNS 解析后端，默认绑定 net.DefaultResolver，供单测注入确定性替身。
type SystemBackend interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// Spec 是构造统一网络 DNS 解析器 Resolver 的显式入参规格。
type Spec struct {
	// Config 指定自定义 DNS 路由、服务器、搜索域、超时、系统回退与 AD 策略（零值时回退 domdns.DefaultConfig()）。
	Config domdns.Config
	// HasExplicitConfig 为 true 时若 Config 无效将失败关闭报错；为 false 且 Config 为零值时采用默认系统配置。
	HasExplicitConfig bool
	// OperatorFS 为 Unix 读取 /etc/resolv.conf 供系统 SSHFP 回退的可选操作员只读端口；
	// MCP 模式下必须保持 nil，本包绝不隐式构造 osfs.NewOperatorReadFS()。
	OperatorFS ports.OperatorReadFS
	// Entropy 为生成 DNS 事务 ID 的显式熵源；留空时使用 crypto/rand.Reader。
	Entropy ports.Entropy
	// SystemBackend 可选系统 DNS 后端替身；留空时默认使用 net.DefaultResolver。
	SystemBackend SystemBackend
	// BaseTLSConfig 可选基础 TLS 配置模板（供测试注入自签 CA；生产留 nil 自动强制 TLS 1.2+）。
	BaseTLSConfig *tls.Config
}

type systemDNSConfig struct {
	servers []domdns.ServerSpec
	trustAD bool
}

func zeroVal[T any]() (z T) { return z }

// 编译期接口契约断言。
var _ ports.DNSResolverPort = (*Resolver)(nil)
