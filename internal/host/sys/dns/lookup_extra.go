package dns

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"unicode"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// LookupCNAME 按「权威分流 routes → 全局 servers → 系统 DNS」查询 CNAME；
// 严格不应用 search_domains；仅 NXDOMAIN 返回 ErrNotFound，NODATA 返回主机自身规范名。
func (r *Resolver) LookupCNAME(ctx context.Context, host string) (z ports.DNSCNAMEResult, err error) {
	q, err := r.prepareHostQuery(ctx, host)
	if err != nil {
		return z, err
	}
	normHost := q.host
	if routeSrvs, routeDom, matched := r.cfg.RouteServersFor(normHost); matched {
		return r.lookupCNAMEOnServers(ctx, normHost, routeSrvs, routeDom)
	}
	if srvs := r.cfg.Servers(); len(srvs) > 0 {
		res, sErr := r.lookupCNAMEOnServers(ctx, normHost, srvs, "")
		if sErr == nil || !r.cfg.FallbackToSystem() {
			return res, sErr
		}
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return z, ctxErr
		}
	} else if !r.cfg.FallbackToSystem() {
		return z, i18n.EF(ports.ErrNotFound, i18n.KeyHostSSHFPNoServers)
	}
	return r.lookupCNAMESystem(ctx, normHost)
}

func (r *Resolver) lookupCNAMEOnServers(ctx context.Context, host string, servers []domdns.ServerSpec, matchedRoute string) (z ports.DNSCNAMEResult, err error) {
	var lastErr error
	for _, srv := range servers {
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return z, ctxErr
		}
		res, hit, qErr := r.queryCNAMEOnServer(ctx, srv, host, matchedRoute)
		if hit {
			return res, nil
		}
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return z, ctxErr
		}
		if qErr != nil && !errors.Is(qErr, ports.ErrNotFound) {
			lastErr = qErr
		}
	}
	if lastErr != nil {
		return z, lastErr
	}
	return z, ports.ErrNotFound
}

func (r *Resolver) queryCNAMEOnServer(ctx context.Context, srv domdns.ServerSpec, host, matchedRoute string) (z ports.DNSCNAMEResult, hit bool, err error) {
	msg, qErr := r.exchangeDNS(ctx, srv, host, dnsTypeCNAME)
	if qErr != nil {
		return z, false, qErr
	}
	if msg.rcode == dnsRcodeNXDomain {
		return z, false, ports.ErrNotFound
	}
	if msg.rcode != dnsRcodeOK {
		return z, false, i18n.EF(ports.ErrDialFailed, i18n.KeyHostSSHFPDNSRcode, i18n.BoundStr("server", srv.String()), i18n.Int("rcode", int(msg.rcode)))
	}
	target := extractFirstCNAME(msg.answers, host)
	if target == "" {
		// RFC 1035 NOERROR + 0 CNAME 应答（NODATA）：域名存在但非别名，规范返回主机自身。
		target = host
	}
	meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{
		Source: domdns.DNSSourceCustom, Server: srv.String(), CanonicalName: host, MatchedRoute: matchedRoute,
	})
	if mErr != nil {
		return z, false, mErr
	}
	res, rErr := ports.NewDNSCNAMEResult(target, meta)
	return res, rErr == nil, rErr
}

func (r *Resolver) lookupCNAMESystem(ctx context.Context, host string) (z ports.DNSCNAMEResult, err error) {
	if ctxErr := callerContextErr(ctx); ctxErr != nil {
		return z, ctxErr
	}
	raw, err := r.systemBackend.LookupCNAME(ctx, host)
	if err != nil {
		return z, mapSystemDNSError(ctx, err)
	}
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if norm == "" {
		return z, ports.ErrNotFound
	}
	meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{Source: domdns.DNSSourceSystem, Server: "system", CanonicalName: host})
	if mErr != nil {
		return z, mErr
	}
	return ports.NewDNSCNAMEResult(norm, meta)
}

// LookupSSHFP 按「权威分流 routes → 全局 servers → 系统 DNS（绝不继承 dns.trust_ad）」查询 SSHFP；
// 严格不应用 search_domains，IP 字面量直接返回空切片。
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
	if routeSrvs, routeDom, matched := r.cfg.RouteServersFor(name); matched {
		return r.lookupSSHFPOnServers(ctx, name, routeSrvs, domdns.DNSSourceCustom, routeDom, r.cfg.EffectiveTrustADFor)
	}
	if srvs := r.cfg.Servers(); len(srvs) > 0 {
		res, sErr := r.lookupSSHFPOnServers(ctx, name, srvs, domdns.DNSSourceCustom, "", r.cfg.EffectiveTrustADFor)
		if sErr == nil || !r.cfg.FallbackToSystem() {
			return res, sErr
		}
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return z, ctxErr
		}
	} else if !r.cfg.FallbackToSystem() {
		return makeEmptySSHFP(domdns.DNSSourceCustom, "custom", name, "")
	}
	return r.lookupSSHFPSystem(ctx, name)
}

func (r *Resolver) lookupSSHFPSystem(ctx context.Context, name string) (z ports.DNSSSHFPResult, err error) {
	if ctxErr := callerContextErr(ctx); ctxErr != nil {
		return z, ctxErr
	}
	sysCfg, err := loadSystemDNSConfigOS(ctx, r.opFS)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return makeEmptySSHFP(domdns.DNSSourceSystem, "system", name, "")
		}
		return z, err
	}
	// 系统 DNS 回退绝不继承全局 dns.trust_ad，仅受 OS 自身配置且限定环回服务器信任 AD。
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
) (z ports.DNSSSHFPResult, err error) {
	var lastErr error
	for _, srv := range servers {
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return z, ctxErr
		}
		recs, qErr := r.querySSHFPChainOnServer(ctx, srv, host, trustADFn(srv))
		if qErr == nil {
			return buildSSHFPHitResult(src, srv, host, matchedRoute, recs)
		}
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return z, ctxErr
		}
		// 统一 NXDOMAIN（ErrNotFound）语义：继续探测后续服务器并在全量未命中时返回 ErrNotFound 以触发系统回退。
		if !errors.Is(qErr, ports.ErrNotFound) {
			lastErr = qErr
		}
	}
	if lastErr != nil {
		return z, lastErr
	}
	return z, ports.ErrNotFound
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
		// 区分 NXDOMAIN（域不存在 -> ErrNotFound，驱动备选服务器/系统回退）与 NOERROR 空应答（NODATA -> nil, nil）。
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

type preparedHost struct {
	host         string
	rootAnchored bool
}

func (r *Resolver) prepareHostQuery(ctx context.Context, host string) (preparedHost, error) {
	if err := r.checkOpen(ctx); err != nil {
		return preparedHost{}, err
	}
	if host == "" || hasBadHostChar(host) {
		return preparedHost{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", host))
	}
	lower := strings.ToLower(host)
	rootAnchored := strings.HasSuffix(lower, ".")
	norm := strings.TrimSuffix(lower, ".")
	if norm == "" {
		return preparedHost{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "host"))
	}
	// 拒绝连续多尾点（如 "app.."、".."），避免静默吞掉非法域名后缀。
	if strings.HasSuffix(norm, ".") {
		return preparedHost{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", host))
	}
	return preparedHost{host: norm, rootAnchored: rootAnchored}, nil
}

func hasBadHostChar(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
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

// ParseResolvConf 解析 POSIX /etc/resolv.conf 文本，提取最多 3 个规范 nameserver 与 options trust-ad 标志。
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
