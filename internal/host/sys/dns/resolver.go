package dns

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

//xops:opaque
//xops:failclosed
type Resolver struct {
	cfg           domdns.Config
	opFS          ports.OperatorReadFS
	entropy       ports.Entropy
	systemBackend SystemBackend
	baseTLS       *tls.Config
	httpTransport *http.Transport
	httpClient    *http.Client
	closed        atomic.Bool
	valid         bool
}

func NewResolver(spec Spec) (*Resolver, error) {
	cfg, hasCfg := spec.Config.Get()
	if !hasCfg {
		cfg = domdns.DefaultConfig()
	}
	if !cfg.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dns_config"))
	}
	ent := spec.Entropy
	if ent == nil {
		ent = rand.Reader
	}
	sysBackend := spec.SystemBackend
	if sysBackend == nil {
		sysBackend = net.DefaultResolver
	}
	httpTr, httpClient := newIsolatedHTTPTransport(spec.BaseTLSConfig)
	return &Resolver{
		cfg:           cfg,
		opFS:          spec.OperatorFS,
		entropy:       ent,
		systemBackend: sysBackend,
		baseTLS:       spec.BaseTLSConfig,
		httpTransport: httpTr,
		httpClient:    httpClient,
		valid:         true,
	}, nil
}

func (r *Resolver) Config() domdns.Config {
	if r == nil || !r.valid {
		return algebraic.Zero[domdns.Config]()
	}
	return r.cfg
}

func (r *Resolver) Close() error {
	if r == nil || !r.valid {
		return nil
	}
	r.closed.Store(true)
	if r.httpTransport != nil {
		r.httpTransport.CloseIdleConnections()
	}
	return nil
}

type ipQueryStep struct {
	name          dnsQueryName
	routeServers  []domdns.ServerSpec
	matchedRoute  string
	authoritative bool
}

func (r *Resolver) LookupIP(ctx context.Context, host string, family option.AddressFamily) (z ports.DNSIPResult, err error) {
	if err = r.checkOpen(ctx); err != nil {
		return z, err
	}
	if !family.IsSet() {
		return z, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "address_family"))
	}
	in, err := parseLookupIPInput(host)
	if err != nil {
		return z, err
	}
	if in.isIP {
		return literalIPResult(in.literal.String(), in.literal, family)
	}
	return r.executeIPQueryPlan(ctx, r.buildIPQueryPlan(in.name), family)
}

func (r *Resolver) buildIPQueryPlan(q dnsQueryName) []ipQueryStep {
	if routeSrvs, routeDom, matched := r.cfg.RouteServersFor(q.WireName()); matched {
		return []ipQueryStep{{
			name:          q,
			routeServers:  routeSrvs,
			matchedRoute:  routeDom,
			authoritative: true,
		}}
	}
	searchDomains := r.cfg.SearchDomains()
	if q.IsRootAnchored() || !q.IsSingleLabel() || isLocalhostName(q.WireName()) || len(searchDomains) == 0 {
		return []ipQueryStep{{name: q}}
	}
	steps := make([]ipQueryStep, 0, len(searchDomains)+1)
	for _, dom := range searchDomains {
		cand := q.withSearchDomain(dom)
		if !cand.IsValid() {
			continue
		}
		routeSrvs, routeDom, matched := r.cfg.RouteServersFor(cand.WireName())
		steps = append(steps, ipQueryStep{
			name:          cand,
			routeServers:  routeSrvs,
			matchedRoute:  routeDom,
			authoritative: matched,
		})
	}
	steps = append(steps, ipQueryStep{name: q})
	return steps
}

func (r *Resolver) executeIPQueryPlan(ctx context.Context, steps []ipQueryStep, family option.AddressFamily) (ports.DNSIPResult, error) {
	var acc queryOutcome[ports.DNSIPResult]
	for _, step := range steps {
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return algebraic.Zero[ports.DNSIPResult](), ctxErr
		}
		out := r.executeIPQueryStep(ctx, step, family)
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return algebraic.Zero[ports.DNSIPResult](), ctxErr
		}
		if shouldStopChain(out.kind) {
			return out.toResult()
		}
		if step.authoritative && out.kind != outcomeAbsence {
			return out.toResult()
		}
		acc = joinNonHit(acc, out)
	}
	if acc.kind == outcomeInvalid {
		return algebraic.Zero[ports.DNSIPResult](), ports.ErrNotFound
	}
	return acc.toResult()
}

func (r *Resolver) executeIPQueryStep(ctx context.Context, step ipQueryStep, family option.AddressFamily) queryOutcome[ports.DNSIPResult] {
	if step.authoritative {
		return r.lookupIPOnServers(ctx, step.name, family, step.routeServers, step.matchedRoute)
	}
	if srvs := r.cfg.Servers(); len(srvs) > 0 {
		primary := r.lookupIPOnServers(ctx, step.name, family, srvs, "")
		if shouldStopChain(primary.kind) || !r.cfg.FallbackToSystem() {
			return primary
		}
		fallback := r.lookupIPSystem(ctx, step.name, family)
		return combineFallbackOutcome(primary, fallback)
	}
	if !r.cfg.FallbackToSystem() {
		return r.lookupLocalhostOrFailClosed(ctx, step.name, family)
	}
	return r.lookupIPSystem(ctx, step.name, family)
}

func (r *Resolver) lookupLocalhostOrFailClosed(ctx context.Context, q dnsQueryName, family option.AddressFamily) queryOutcome[ports.DNSIPResult] {
	host := q.WireName()
	if isLocalhostName(host) {
		var addrs []netip.Addr
		if family == option.AddressFamilyAny || family == option.AddressFamilyInet {
			addrs = append(addrs, netip.AddrFrom4([4]byte{127, 0, 0, 1}))
		}
		if family == option.AddressFamilyAny || family == option.AddressFamilyInet6 {
			addrs = append(addrs, netip.IPv6Loopback())
		}
		meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{
			Source: domdns.DNSSourceSystem, Server: "system", CanonicalName: host,
		})
		if mErr != nil {
			return classifyOutcome[ports.DNSIPResult](ctx, mErr)
		}
		res, rErr := ports.NewDNSIPResult(addrs, meta)
		if rErr != nil {
			return classifyOutcome[ports.DNSIPResult](ctx, rErr)
		}
		return hitOutcome(res)
	}
	return absenceOutcome[ports.DNSIPResult](i18n.EF(ports.ErrNotFound, i18n.KeyHostSSHFPNoServers), false)
}

func (r *Resolver) lookupIPOnServers(
	ctx context.Context,
	q dnsQueryName,
	family option.AddressFamily,
	servers []domdns.ServerSpec,
	matchedRoute string,
) queryOutcome[ports.DNSIPResult] {
	host := q.WireName()
	return runOnServers(ctx, servers, func(c context.Context, srv domdns.ServerSpec) queryOutcome[ports.DNSIPResult] {
		addrsOut := r.queryServerIPs(c, srv, host, family)
		if addrsOut.kind != outcomeHit {
			return transferNonHit[ports.DNSIPResult](addrsOut)
		}
		meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{
			Source: domdns.DNSSourceCustom, Server: srv.String(), CanonicalName: host, MatchedRoute: matchedRoute,
		})
		if mErr != nil {
			return classifyOutcome[ports.DNSIPResult](c, mErr)
		}
		res, rErr := ports.NewDNSIPResult(addrsOut.value, meta)
		if rErr != nil {
			return classifyOutcome[ports.DNSIPResult](c, rErr)
		}
		return hitOutcome(res)
	})
}

func (r *Resolver) queryServerIPs(ctx context.Context, srv domdns.ServerSpec, host string, family option.AddressFamily) queryOutcome[[]netip.Addr] {
	switch family {
	case option.AddressFamilyInet:
		return r.querySingleFamilyOutcome(ctx, srv, host, dnsTypeA)
	case option.AddressFamilyInet6:
		out := r.querySingleFamilyOutcome(ctx, srv, host, dnsTypeAAAA)
		if out.kind != outcomeHit {
			return out
		}
		pure := filterPureIPv6(out.value)
		if len(pure) == 0 {
			return absenceOutcome[[]netip.Addr](ports.ErrNotFound, false)
		}
		return hitOutcome(pure)
	default:
		return r.queryDualFamilyOnServer(ctx, srv, host)
	}
}

func (r *Resolver) queryDualFamilyOnServer(ctx context.Context, srv domdns.ServerSpec, host string) queryOutcome[[]netip.Addr] {
	var o4, o6 queryOutcome[[]netip.Addr]
	_ = conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			o4 = r.querySingleFamilyOutcome(c, srv, host, dnsTypeA)
			return nil
		})
		_ = n.Go(func(c context.Context) error {
			o6 = r.querySingleFamilyOutcome(c, srv, host, dnsTypeAAAA)
			return nil
		})
		return nil
	})
	if ctxErr := callerContextErr(ctx); ctxErr != nil {
		return canceledOutcome[[]netip.Addr](ctxErr)
	}
	var merged []netip.Addr
	if o4.kind == outcomeHit {
		merged = append(merged, o4.value...)
	}
	if o6.kind == outcomeHit {
		merged = append(merged, o6.value...)
	}
	if len(merged) > 0 {
		return hitOutcome(merged)
	}
	return joinNonHit(o4, o6)
}

func (r *Resolver) querySingleFamilyOutcome(ctx context.Context, srv domdns.ServerSpec, host string, qtype uint16) queryOutcome[[]netip.Addr] {
	addrs, err := r.querySingleFamilyOnServer(ctx, srv, host, qtype)
	if err != nil {
		return classifyOutcome[[]netip.Addr](ctx, err)
	}
	if len(addrs) == 0 {
		return absenceOutcome[[]netip.Addr](ports.ErrNotFound, false)
	}
	return hitOutcome(addrs)
}

func (r *Resolver) querySingleFamilyOnServer(ctx context.Context, srv domdns.ServerSpec, host string, qtype uint16) ([]netip.Addr, error) {
	cur := host
	visited := make(map[string]bool, 4)
	for range maxCNAMEHops {
		if visited[cur] {
			return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPCNAMELoop, i18n.BoundStr("host", cur))
		}
		visited[cur] = true
		msg, err := r.exchangeDNS(ctx, srv, cur, qtype)
		if err != nil {
			return nil, err
		}
		if msg.rcode == dnsRcodeNXDomain {
			return nil, ports.ErrNotFound
		}
		if msg.rcode != dnsRcodeOK {
			return nil, i18n.EF(ports.ErrDialFailed, i18n.KeyHostSSHFPDNSRcode, i18n.BoundStr("server", srv.String()), i18n.Int("rcode", int(msg.rcode)))
		}
		addrs, nextCNAME, extractErr := extractIPsFromAnswers(msg.answers, cur, qtype)
		if extractErr != nil {
			return nil, extractErr
		}
		if len(addrs) > 0 {
			return addrs, nil
		}
		if nextCNAME == "" {
			return nil, ports.ErrNotFound
		}
		cur = nextCNAME
	}
	return nil, i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSSHFPCNAMETooDeep, i18n.BoundStr("host", host))
}

func (r *Resolver) lookupIPSystem(ctx context.Context, q dnsQueryName, family option.AddressFamily) queryOutcome[ports.DNSIPResult] {
	if ctxErr := callerContextErr(ctx); ctxErr != nil {
		return canceledOutcome[ports.DNSIPResult](ctxErr)
	}
	network := "ip"
	switch family {
	case option.AddressFamilyInet:
		network = "ip4"
	case option.AddressFamilyInet6:
		network = "ip6"
	}
	rawAddrs, err := r.systemBackend.LookupNetIP(ctx, network, q.SystemName())
	if err != nil {
		return classifyOutcome[ports.DNSIPResult](ctx, mapSystemDNSError(ctx, err))
	}
	addrs := filterSystemAddrs(rawAddrs, family)
	if len(addrs) == 0 {
		return absenceOutcome[ports.DNSIPResult](ports.ErrNotFound, false)
	}
	meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{
		Source: domdns.DNSSourceSystem, Server: "system", CanonicalName: q.WireName(),
	})
	if mErr != nil {
		return classifyOutcome[ports.DNSIPResult](ctx, mErr)
	}
	res, rErr := ports.NewDNSIPResult(addrs, meta)
	if rErr != nil {
		return classifyOutcome[ports.DNSIPResult](ctx, rErr)
	}
	return hitOutcome(res)
}
