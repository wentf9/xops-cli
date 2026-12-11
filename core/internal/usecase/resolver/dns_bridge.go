package resolver

import (
	"context"
	"net/netip"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

type DNSAdapter struct {
	unified ports.DNSResolverPort
}

func NewDNSAdapter(unified ports.DNSResolverPort) DNSAdapter {
	return DNSAdapter{unified: unified}
}

func (a DNSAdapter) IsConfigured() bool { return a.unified != nil }

func (a DNSAdapter) LookupIP(ctx context.Context, host string, family option.AddressFamily) (z ports.DNSIPResult, err error) {
	if a.unified == nil {
		return z, ports.ErrNotFound
	}
	return a.unified.LookupIP(ctx, host, family)
}

func (a DNSAdapter) LookupCNAME(ctx context.Context, host string) (z ports.DNSCNAMEResult, err error) {
	if a.unified == nil {
		return z, ports.ErrNotFound
	}
	return a.unified.LookupCNAME(ctx, host)
}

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
