package dns

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (r *Resolver) LookupCNAME(ctx context.Context, host string) (z ports.DNSCNAMEResult, err error) {
	if err = r.checkOpen(ctx); err != nil {
		return z, err
	}
	q, err := parseDNSQueryName(host)
	if err != nil {
		return z, err
	}
	if routeSrvs, routeDom, matched := r.cfg.RouteServersFor(q.WireName()); matched {
		return r.lookupCNAMEOnServers(ctx, q, routeSrvs, routeDom).toResult()
	}
	if srvs := r.cfg.Servers(); len(srvs) > 0 {
		primary := r.lookupCNAMEOnServers(ctx, q, srvs, "")
		if shouldStopChain(primary.kind) || !r.cfg.FallbackToSystem() {
			return primary.toResult()
		}
		fallback := r.lookupCNAMESystem(ctx, q)
		return combineFallbackOutcome(primary, fallback).toResult()
	}
	if !r.cfg.FallbackToSystem() {
		return z, i18n.EF(ports.ErrNotFound, i18n.KeyHostSSHFPNoServers)
	}
	return r.lookupCNAMESystem(ctx, q).toResult()
}

func (r *Resolver) lookupCNAMEOnServers(
	ctx context.Context,
	q dnsQueryName,
	servers []domdns.ServerSpec,
	matchedRoute string,
) queryOutcome[ports.DNSCNAMEResult] {
	return runOnServers(ctx, servers, func(c context.Context, srv domdns.ServerSpec) queryOutcome[ports.DNSCNAMEResult] {
		return r.queryCNAMEOnServer(c, srv, q, matchedRoute)
	})
}

func (r *Resolver) queryCNAMEOnServer(
	ctx context.Context,
	srv domdns.ServerSpec,
	q dnsQueryName,
	matchedRoute string,
) queryOutcome[ports.DNSCNAMEResult] {
	host := q.WireName()
	msg, qErr := r.exchangeDNS(ctx, srv, host, dnsTypeCNAME)
	if qErr != nil {
		return classifyOutcome[ports.DNSCNAMEResult](ctx, qErr)
	}
	if msg.rcode == dnsRcodeNXDomain {
		return absenceOutcome[ports.DNSCNAMEResult](ports.ErrNotFound, false)
	}
	if msg.rcode != dnsRcodeOK {
		return hardErrorOutcome[ports.DNSCNAMEResult](
			i18n.EF(ports.ErrDialFailed, i18n.KeyHostSSHFPDNSRcode, i18n.BoundStr("server", srv.String()), i18n.Int("rcode", int(msg.rcode))),
		)
	}
	target := extractFirstCNAME(msg.answers, host)
	if target == "" {
		// RFC 1035 NOERROR 且无 CNAME（NODATA）表示域名非别名，规范返回主机自身。
		target = host
	}
	meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{
		Source: domdns.DNSSourceCustom, Server: srv.String(), CanonicalName: host, MatchedRoute: matchedRoute,
	})
	if mErr != nil {
		return classifyOutcome[ports.DNSCNAMEResult](ctx, mErr)
	}
	res, rErr := ports.NewDNSCNAMEResult(target, meta)
	if rErr != nil {
		return classifyOutcome[ports.DNSCNAMEResult](ctx, rErr)
	}
	return hitOutcome(res)
}

func (r *Resolver) lookupCNAMESystem(ctx context.Context, q dnsQueryName) queryOutcome[ports.DNSCNAMEResult] {
	if ctxErr := callerContextErr(ctx); ctxErr != nil {
		return canceledOutcome[ports.DNSCNAMEResult](ctxErr)
	}
	raw, err := r.systemBackend.LookupCNAME(ctx, q.SystemName())
	if err != nil {
		return classifyOutcome[ports.DNSCNAMEResult](ctx, mapSystemDNSError(ctx, err))
	}
	parsed, pErr := parseDNSQueryName(raw)
	if pErr != nil {
		return hardErrorOutcome[ports.DNSCNAMEResult](i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed))
	}
	meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{
		Source: domdns.DNSSourceSystem, Server: "system", CanonicalName: q.WireName(),
	})
	if mErr != nil {
		return classifyOutcome[ports.DNSCNAMEResult](ctx, mErr)
	}
	res, rErr := ports.NewDNSCNAMEResult(parsed.WireName(), meta)
	if rErr != nil {
		return classifyOutcome[ports.DNSCNAMEResult](ctx, rErr)
	}
	return hitOutcome(res)
}

func (r *Resolver) LookupSSHFP(ctx context.Context, host netaddr.CanonicalHost) (z ports.DNSSSHFPResult, err error) {
	if err = r.checkOpen(ctx); err != nil {
		return z, err
	}
	if !host.IsValid() {
		return z, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "host"))
	}
	if host.IsIP() {
		return makeEmptySSHFP(domdns.DNSSourceSystem, "system", host.String(), "")
	}
	name := host.String()
	final := r.executeSSHFPQuery(ctx, name)
	if final.kind == outcomeAbsence && final.noSystemServers {
		return makeEmptySSHFP(domdns.DNSSourceSystem, "system", name, "")
	}
	return final.toResult()
}

func (r *Resolver) executeSSHFPQuery(ctx context.Context, name string) queryOutcome[ports.DNSSSHFPResult] {
	if routeSrvs, routeDom, matched := r.cfg.RouteServersFor(name); matched {
		return r.lookupSSHFPOnServers(ctx, name, routeSrvs, domdns.DNSSourceCustom, routeDom, r.cfg.EffectiveTrustADFor)
	}
	if srvs := r.cfg.Servers(); len(srvs) > 0 {
		primary := r.lookupSSHFPOnServers(ctx, name, srvs, domdns.DNSSourceCustom, "", r.cfg.EffectiveTrustADFor)
		if shouldStopChain(primary.kind) || !r.cfg.FallbackToSystem() {
			return primary
		}
		fallback := r.lookupSSHFPSystem(ctx, name)
		return combineFallbackOutcome(primary, fallback)
	}
	if !r.cfg.FallbackToSystem() {
		res, err := makeEmptySSHFP(domdns.DNSSourceCustom, "custom", name, "")
		if err != nil {
			return classifyOutcome[ports.DNSSSHFPResult](ctx, err)
		}
		return hitOutcome(res)
	}
	return r.lookupSSHFPSystem(ctx, name)
}

func (r *Resolver) lookupSSHFPSystem(ctx context.Context, name string) queryOutcome[ports.DNSSSHFPResult] {
	if ctxErr := callerContextErr(ctx); ctxErr != nil {
		return canceledOutcome[ports.DNSSSHFPResult](ctxErr)
	}
	sysCfg, err := loadSystemDNSConfigOS(ctx, r.opFS)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return absenceOutcome[ports.DNSSSHFPResult](err, true)
		}
		return classifyOutcome[ports.DNSSSHFPResult](ctx, err)
	}
	trustFn := func(srv domdns.ServerSpec) bool { return sysCfg.trustAD && srv.IsLoopbackIP() }
	return r.lookupSSHFPOnServers(ctx, name, sysCfg.servers, domdns.DNSSourceSystem, "", trustFn)
}

func (r *Resolver) lookupSSHFPOnServers(
	ctx context.Context,
	host string,
	servers []domdns.ServerSpec,
	src domdns.DNSSourceKind,
	matchedRoute string,
	trustADFn func(domdns.ServerSpec) bool,
) queryOutcome[ports.DNSSSHFPResult] {
	return runOnServers(ctx, servers, func(c context.Context, srv domdns.ServerSpec) queryOutcome[ports.DNSSSHFPResult] {
		recs, qErr := r.querySSHFPChainOnServer(c, srv, host, trustADFn(srv))
		if qErr != nil {
			return classifyOutcome[ports.DNSSSHFPResult](c, qErr)
		}
		res, bErr := buildSSHFPHitResult(src, srv, host, matchedRoute, recs)
		if bErr != nil {
			return classifyOutcome[ports.DNSSSHFPResult](c, bErr)
		}
		return hitOutcome(res)
	})
}

func buildSSHFPHitResult(src domdns.DNSSourceKind, srv domdns.ServerSpec, host, matchedRoute string, recs []ports.SSHFPRecord) (z ports.DNSSSHFPResult, err error) {
	serverLabel := srv.String()
	if src == domdns.DNSSourceSystem {
		serverLabel = "system"
	}
	meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{
		Source: src, Server: serverLabel, CanonicalName: host, MatchedRoute: matchedRoute,
	})
	if mErr != nil {
		return z, mErr
	}
	return ports.NewDNSSSHFPResult(recs, meta)
}

func (r *Resolver) querySSHFPChainOnServer(ctx context.Context, srv domdns.ServerSpec, host string, allowAD bool) ([]ports.SSHFPRecord, error) {
	cur := host
	chainAD := allowAD
	visited := make(map[string]bool, 4)
	for range maxCNAMEHops {
		if visited[cur] {
			return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPCNAMELoop, i18n.BoundStr("host", cur))
		}
		visited[cur] = true
		msg, err := r.exchangeDNS(ctx, srv, cur, dnsTypeSSHFP)
		if err != nil {
			return nil, err
		}
		// NXDOMAIN 映射为 ErrNotFound 以驱动故障切换/回退，NOERROR 空应答为权威 NODATA（直接返 nil, nil）。
		if msg.rcode == dnsRcodeNXDomain {
			return nil, ports.ErrNotFound
		}
		if msg.rcode != dnsRcodeOK {
			return nil, i18n.EF(ports.ErrDialFailed, i18n.KeyHostSSHFPDNSRcode, i18n.BoundStr("server", srv.String()), i18n.Int("rcode", int(msg.rcode)))
		}
		chainAD = chainAD && msg.ad
		recs, nextCNAME := extractSSHFPFromAnswers(msg.answers, cur, chainAD)
		if len(recs) > 0 || nextCNAME == "" {
			return recs, nil
		}
		cur = nextCNAME
	}
	return nil, i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSSHFPCNAMETooDeep, i18n.BoundStr("host", host))
}

func (r *Resolver) checkOpen(ctx context.Context) error {
	if r == nil || !r.valid || r.closed.Load() {
		return ports.ErrClosed
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	return callerContextErr(ctx)
}

func literalIPResult(host string, addr netip.Addr, family option.AddressFamily) (z ports.DNSIPResult, err error) {
	filtered := filterSystemAddrs([]netip.Addr{addr}, family)
	if len(filtered) == 0 {
		return z, ports.ErrNotFound
	}
	meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{Source: domdns.DNSSourceSystem, Server: "literal", CanonicalName: host})
	if mErr != nil {
		return z, mErr
	}
	return ports.NewDNSIPResult(filtered, meta)
}

func isLocalhostName(host string) bool {
	return host == "localhost" || host == "localhost.localdomain" || strings.HasSuffix(host, ".localhost")
}

func filterPureIPv6(addrs []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if a.Is6() && !a.Is4In6() {
			out = append(out, a)
		}
	}
	return out
}

func filterSystemAddrs(addrs []netip.Addr, family option.AddressFamily) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		switch family {
		case option.AddressFamilyInet:
			if a.Is4() {
				out = append(out, a)
			}
		case option.AddressFamilyInet6:
			if a.Is6() && !a.Is4In6() {
				out = append(out, a)
			}
		default:
			out = append(out, a)
		}
	}
	return out
}

func mapSystemDNSError(ctx context.Context, err error) error {
	if cErr := callerContextErr(ctx); cErr != nil {
		return cErr
	}
	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {
		return ports.ErrNotFound
	}
	return err
}

func makeEmptySSHFP(src domdns.DNSSourceKind, server, host, route string) (z ports.DNSSSHFPResult, err error) {
	meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{Source: src, Server: server, CanonicalName: host, MatchedRoute: route})
	if mErr != nil {
		return z, mErr
	}
	return ports.NewDNSSSHFPResult(nil, meta)
}

func ParseResolvConf(raw []byte) (servers []domdns.ServerSpec, trustAD bool) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	seen := make(map[string]bool)
	for sc.Scan() {
		fields := strings.Fields(stripResolvComment(sc.Text()))
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "nameserver":
			servers = appendResolvNameserver(servers, seen, fields[1])
		case "options":
			if containsTrustADOption(fields[1:]) {
				trustAD = true
			}
		}
	}
	return servers, trustAD
}

func stripResolvComment(line string) string {
	if idx := strings.IndexAny(line, "#;"); idx >= 0 {
		return line[:idx]
	}
	return line
}

func appendResolvNameserver(servers []domdns.ServerSpec, seen map[string]bool, rawIP string) []domdns.ServerSpec {
	if len(servers) >= maxSystemDNSServers {
		return servers
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return servers
	}
	srv, err := domdns.ParseServerSpec(addr.Unmap().String())
	if err != nil {
		return servers
	}
	if key := srv.String(); !seen[key] {
		seen[key] = true
		servers = append(servers, srv)
	}
	return servers
}

func containsTrustADOption(opts []string) bool {
	for _, opt := range opts {
		if opt == "trust-ad" {
			return true
		}
	}
	return false
}
