package resolver

import (
	"net/netip"
	"strings"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
)

// AppendTraceStep 安全构造并追加单步解析溯源记录，构造校验失败时静默保持原轨迹不中断主路径。
func AppendTraceStep(tr domdns.ResolutionTrace, spec domdns.TraceStepSpec) domdns.ResolutionTrace {
	st, err := domdns.NewTraceStep(spec)
	if err != nil {
		return tr
	}
	return tr.Append(st)
}

// AppendCanonicalDNSTrace 将 Pass-2 规范化产出的自定义 DNS / 系统 DNS 信息记录至 ResolutionTrace。
func AppendCanonicalDNSTrace(
	tr domdns.ResolutionTrace,
	viaCNAME bool,
	src domdns.DNSSourceKind,
	server, matchedRoute, inputHost, resolvedHost string,
	rawAddrs []string,
) domdns.ResolutionTrace {
	if !src.IsValid() {
		src = domdns.DNSSourceSystem
	}
	mk := domdns.MatchDNSAddress
	if viaCNAME {
		mk = domdns.MatchDNSCNAME
	}
	addrs := make([]netip.Addr, 0, len(rawAddrs))
	for _, s := range rawAddrs {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			addrs = append(addrs, a)
		}
	}
	return AppendTraceStep(tr, domdns.TraceStepSpec{
		Tier:      src.ToResolutionTier(),
		MatchKind: mk,
		Input:     inputHost,
		Resolved:  resolvedHost,
		Server:    server,
		Addrs:     addrs,
		Detail:    matchedRoute,
	})
}
