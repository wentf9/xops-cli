package dns

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// Resolver 实现全仓统一网络 DNS 端口 ports.DNSResolverPort（自定义 DNS → 系统 DNS），
// 支持权威按域分流（routes 严格失败关闭防泄漏）、全局自定义服务器、单标签 search_domains、
// 传输门控 DNSSEC AD 与同步零泄漏 Close()；零值恒失败关闭。
//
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

// NewResolver 校验配置并构造统一网络 DNS 解析器（绝不隐式构造 OperatorReadFS）。
func NewResolver(spec Spec) (*Resolver, error) {
	cfg := spec.Config
	if cfg.IsZero() && !spec.HasExplicitConfig {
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

// Config 返回当前解析器持有的不可变 DNS 配置快照。
func (r *Resolver) Config() domdns.Config {
	if r == nil || !r.valid {
		return zeroVal[domdns.Config]()
	}
	return r.cfg
}

// Close 幂等关闭内部 DoH 传输连接池，确保退出零协程泄漏。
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

// ipQueryStep 表示显式 IP 查询计划中的单个候选步骤及其权威分流锁定状态。
type ipQueryStep struct {
	host          string
	routeServers  []domdns.ServerSpec
	matchedRoute  string
	authoritative bool
}

// LookupIP 按显式查询计划解析 IP 地址：
//   - 若原始主机名命中权威分流 routes，则锁定权威路由并严格失败关闭，不展开 search_domains 且绝不泄漏公网/系统 DNS；
//   - 若为非根锚定（无尾点 '.'）单标签主机且配置了 search_domains，按 [host+"."+dom..., host] 顺序优先解析内部搜索域；
//   - 其余情况按「全局 servers → 系统 DNS（fallback_to_system）」解析，所有外层循环均以调用方取消与截止时间守卫（callerContextErr）作为终止边界。
func (r *Resolver) LookupIP(ctx context.Context, host string, family option.AddressFamily) (z ports.DNSIPResult, err error) {
	q, err := r.prepareHostQuery(ctx, host)
	if err != nil {
		return z, err
	}
	if !family.IsSet() {
		return z, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "address_family"))
	}
	if !q.rootAnchored {
		if addr, pErr := netip.ParseAddr(q.host); pErr == nil {
			return literalIPResult(q.host, addr, family)
		}
	}
	return r.executeIPQueryPlan(ctx, r.buildIPQueryPlan(q), family)
}

func (r *Resolver) buildIPQueryPlan(q preparedHost) []ipQueryStep {
	// 1. 原始主机名若直接命中权威分流路由，锁定 authoritative=true，绝不拼接 search_domains 或泄漏公网/系统 DNS。
	if routeSrvs, routeDom, matched := r.cfg.RouteServersFor(q.host); matched {
		return []ipQueryStep{{
			host:          q.host,
			routeServers:  routeSrvs,
			matchedRoute:  routeDom,
			authoritative: true,
		}}
	}
	// 2. 非根锚定单标签非 localhost 主机在配置了 search_domains 时，按 [host+"."+dom..., host] 排序，
	// 确保内部搜索域优先于裸主机名命中公网/系统 DNS。
	searchDomains := r.cfg.SearchDomains()
	if q.rootAnchored || strings.ContainsRune(q.host, '.') || isLocalhostName(q.host) || len(searchDomains) == 0 {
		return []ipQueryStep{{host: q.host}}
	}
	steps := make([]ipQueryStep, 0, len(searchDomains)+1)
	for _, dom := range searchDomains {
		cand := q.host + "." + dom
		routeSrvs, routeDom, matched := r.cfg.RouteServersFor(cand)
		steps = append(steps, ipQueryStep{
			host:          cand,
			routeServers:  routeSrvs,
			matchedRoute:  routeDom,
			authoritative: matched,
		})
	}
	steps = append(steps, ipQueryStep{host: q.host})
	return steps
}

func (r *Resolver) executeIPQueryPlan(ctx context.Context, steps []ipQueryStep, family option.AddressFamily) (z ports.DNSIPResult, err error) {
	var lastErr error
	for _, step := range steps {
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return z, ctxErr
		}
		res, cErr := r.executeIPQueryStep(ctx, step, family)
		if cErr == nil {
			return res, nil
		}
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return z, ctxErr
		}
		// 若候选命中权威分流路由且发生非 ErrNotFound 故障（超时/SERVFAIL/损坏报文），立即失败关闭停止推进，防泄漏至公网/系统 DNS。
		if step.authoritative && !errors.Is(cErr, ports.ErrNotFound) {
			return z, cErr
		}
		if lastErr == nil || !errors.Is(cErr, ports.ErrNotFound) {
			lastErr = cErr
		}
	}
	if lastErr != nil {
		return z, lastErr
	}
	return z, ports.ErrNotFound
}

func (r *Resolver) executeIPQueryStep(ctx context.Context, step ipQueryStep, family option.AddressFamily) (z ports.DNSIPResult, err error) {
	// 1. 权威按域分流路由：一旦命中则严格失败关闭，绝不回落公网 servers 或系统 DNS。
	if step.authoritative {
		return r.lookupIPOnServers(ctx, step.host, family, step.routeServers, step.matchedRoute)
	}
	// 2. 全局自定义 DNS 服务器列表。
	if srvs := r.cfg.Servers(); len(srvs) > 0 {
		res, sErr := r.lookupIPOnServers(ctx, step.host, family, srvs, "")
		if sErr == nil || !r.cfg.FallbackToSystem() {
			return res, sErr
		}
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return z, ctxErr
		}
	} else if !r.cfg.FallbackToSystem() {
		return r.lookupLocalhostOrFailClosed(step.host, family)
	}
	// 3. 系统 DNS 回退。
	return r.lookupIPSystem(ctx, step.host, family)
}

func (r *Resolver) lookupLocalhostOrFailClosed(host string, family option.AddressFamily) (z ports.DNSIPResult, err error) {
	if isLocalhostName(host) {
		var addrs []netip.Addr
		if family == option.AddressFamilyAny || family == option.AddressFamilyInet {
			addrs = append(addrs, netip.AddrFrom4([4]byte{127, 0, 0, 1}))
		}
		if family == option.AddressFamilyAny || family == option.AddressFamilyInet6 {
			addrs = append(addrs, netip.IPv6Loopback())
		}
		meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{Source: domdns.DNSSourceSystem, Server: "system", CanonicalName: host})
		if mErr != nil {
			return z, mErr
		}
		return ports.NewDNSIPResult(addrs, meta)
	}
	return z, i18n.EF(ports.ErrNotFound, i18n.KeyHostSSHFPNoServers)
}

func (r *Resolver) lookupIPOnServers(
	ctx context.Context,
	host string,
	family option.AddressFamily,
	servers []domdns.ServerSpec,
	matchedRoute string,
) (z ports.DNSIPResult, err error) {
	var lastErr error
	for _, srv := range servers {
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return z, ctxErr
		}
		addrs, qErr := r.queryServerIPs(ctx, srv, host, family)
		if qErr == nil && len(addrs) > 0 {
			meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{
				Source: domdns.DNSSourceCustom, Server: srv.String(), CanonicalName: host, MatchedRoute: matchedRoute,
			})
			if mErr != nil {
				return z, mErr
			}
			return ports.NewDNSIPResult(addrs, meta)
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

func (r *Resolver) queryServerIPs(ctx context.Context, srv domdns.ServerSpec, host string, family option.AddressFamily) ([]netip.Addr, error) {
	switch family {
	case option.AddressFamilyInet:
		return r.querySingleFamilyOnServer(ctx, srv, host, dnsTypeA)
	case option.AddressFamilyInet6:
		addrs, err := r.querySingleFamilyOnServer(ctx, srv, host, dnsTypeAAAA)
		return filterPureIPv6(addrs), err
	default:
		return r.queryDualFamilyOnServer(ctx, srv, host)
	}
}

func (r *Resolver) queryDualFamilyOnServer(ctx context.Context, srv domdns.ServerSpec, host string) ([]netip.Addr, error) {
	var v4, v6 []netip.Addr
	var err4, err6 error
	_ = conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			v4, err4 = r.querySingleFamilyOnServer(c, srv, host, dnsTypeA)
			return nil
		})
		_ = n.Go(func(c context.Context) error {
			v6, err6 = r.querySingleFamilyOnServer(c, srv, host, dnsTypeAAAA)
			return nil
		})
		return nil
	})
	merged := make([]netip.Addr, 0, len(v4)+len(v6))
	merged = append(merged, v4...)
	merged = append(merged, v6...)
	if len(merged) > 0 {
		return merged, nil
	}
	if ctxErr := callerContextErr(ctx); ctxErr != nil {
		return nil, ctxErr
	}
	if err4 != nil && !errors.Is(err4, ports.ErrNotFound) {
		return nil, err4
	}
	if err6 != nil && !errors.Is(err6, ports.ErrNotFound) {
		return nil, err6
	}
	return nil, ports.ErrNotFound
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

func (r *Resolver) lookupIPSystem(ctx context.Context, host string, family option.AddressFamily) (z ports.DNSIPResult, err error) {
	if ctxErr := callerContextErr(ctx); ctxErr != nil {
		return z, ctxErr
	}
	network := "ip"
	switch family {
	case option.AddressFamilyInet:
		network = "ip4"
	case option.AddressFamilyInet6:
		network = "ip6"
	}
	rawAddrs, err := r.systemBackend.LookupNetIP(ctx, network, host)
	if err != nil {
		return z, mapSystemDNSError(ctx, err)
	}
	addrs := filterSystemAddrs(rawAddrs, family)
	if len(addrs) == 0 {
		return z, ports.ErrNotFound
	}
	meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{Source: domdns.DNSSourceSystem, Server: "system", CanonicalName: host})
	if mErr != nil {
		return z, mErr
	}
	return ports.NewDNSIPResult(addrs, meta)
}
