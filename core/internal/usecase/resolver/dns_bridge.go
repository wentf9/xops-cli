package resolver

import (
	"context"
	"net/netip"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

// DNSAdapter 将统一网络 DNS 端口 ports.DNSResolverPort 封装为解析层内部一致的 A/AAAA/CNAME 带溯源查询辅助器。
type DNSAdapter struct {
	unified ports.DNSResolverPort
}

// NewDNSAdapter 绑定统一 ports.DNSResolverPort。
func NewDNSAdapter(unified ports.DNSResolverPort) DNSAdapter {
	return DNSAdapter{unified: unified}
}

// IsConfigured 报告是否已注入可用底层 DNS 解析端口。
func (a DNSAdapter) IsConfigured() bool { return a.unified != nil }

// LookupIP 按指定地址族执行网络 IP 解析并返回带来源元信息的结果。
func (a DNSAdapter) LookupIP(ctx context.Context, host string, family option.AddressFamily) (z ports.DNSIPResult, err error) {
	if a.unified == nil {
		return z, ports.ErrNotFound
	}
	return a.unified.LookupIP(ctx, host, family)
}

// LookupCNAME 执行网络 CNAME 查询并返回带来源元信息的结果（NODATA 返自身，NXDOMAIN 返 ErrNotFound）。
func (a DNSAdapter) LookupCNAME(ctx context.Context, host string) (z ports.DNSCNAMEResult, err error) {
	if a.unified == nil {
		return z, ports.ErrNotFound
	}
	return a.unified.LookupCNAME(ctx, host)
}

// ProbeDNSAddress 对目标逻辑主机执行非致命只读 A/AAAA 诊断探测（供 xops hosts resolve 展示完整解析溯源链）：
//   - 若主机本身为 IP 字面量，记录 MatchDNSLiteralIP（零网络调用）；
//   - 若配置了 DNSAdapter，经自定义 DNS → 系统 DNS 探测并记录命中服务器、路由与 IP 列表；
//   - 离线或解析失败时绝不中断主解析流程，仅向轨迹写入非致命 ProbeError 摘要。
func ProbeDNSAddress(
	ctx context.Context,
	adapter DNSAdapter,
	host netaddr.CanonicalHost,
	family option.AddressFamily,
	trace domdns.ResolutionTrace,
) domdns.ResolutionTrace {
	if !host.IsValid() {
		return trace
	}
	if host.IsIP() {
		addr, _ := host.Addr()
		st, err := domdns.NewTraceStep(domdns.TraceStepSpec{
			Tier:      domdns.TierSystemDNS,
			MatchKind: domdns.MatchDNSLiteralIP,
			Input:     host.String(),
			Resolved:  host.String(),
			Addrs:     []netip.Addr{addr},
		})
		if err == nil {
			return trace.Append(st)
		}
		return trace
	}
	if !adapter.IsConfigured() {
		return trace
	}
	if !family.IsSet() {
		family = option.AddressFamilyAny
	}
	res, err := adapter.LookupIP(ctx, host.String(), family)
	if err != nil {
		return trace.WithProbeError(err.Error())
	}
	meta := res.Meta()
	st, sErr := domdns.NewTraceStep(domdns.TraceStepSpec{
		Tier:      meta.Source().ToResolutionTier(),
		MatchKind: domdns.MatchDNSAddress,
		Input:     host.String(),
		Resolved:  meta.CanonicalName(),
		Server:    meta.Server(),
		Addrs:     res.Addrs(),
		Detail:    meta.MatchedRoute(),
	})
	if sErr == nil {
		return trace.Append(st)
	}
	return trace
}
