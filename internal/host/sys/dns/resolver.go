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
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// Resolver 实现全仓统一网络 DNS 端口 ports.DNSResolverPort（自定义 DNS → 系统 DNS），
// 支持权威按域分流（routes 严格失败关闭防泄漏）、全局自定义服务器、单标签 search_domains、
// 五态错误代数保真根因、根锚定查询名保真、传输门控 DNSSEC AD 与同步零泄漏 Close()；零值恒失败关闭。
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
	name          dnsQueryName
	routeServers  []domdns.ServerSpec
	matchedRoute  string
	authoritative bool
}

// LookupIP 按显式查询计划与五态错误代数解析 IP 地址：
//   - 若原始主机名命中权威分流 routes，则锁定权威路由并严格失败关闭，不展开 search_domains 且绝不泄漏公网/系统 DNS；
//   - 若为非根锚定（无尾点 '.'）单标签主机且配置了 search_domains，按 [host+"."+dom..., host] 顺序优先解析内部搜索域
//     （超 253B 候选安全跳过，已展开候选显式根锚定防 OS 二次追加搜索域）；
//   - 其余情况按「全局 servers → 系统 DNS（fallback_to_system）」执行五态半格合并，
//     保真主层硬错不被系统 NXDOMAIN 覆盖，所有外层循环均以调用方取消与截止时间守卫（callerContextErr）为终止边界。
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
	// 1. 原始主机名若直接命中权威分流路由，锁定 authoritative=true，绝不拼接 search_domains 或泄漏公网/系统 DNS。
	if routeSrvs, routeDom, matched := r.cfg.RouteServersFor(q.WireName()); matched {
		return []ipQueryStep{{
			name:          q,
			routeServers:  routeSrvs,
			matchedRoute:  routeDom,
			authoritative: true,
		}}
	}
	// 2. 非根锚定单标签非 localhost 主机在配置了 search_domains 时，按 [host+"."+dom..., host] 排序，
	// 确保内部搜索域优先于裸主机名命中公网/系统 DNS；拼接超 253B 的候选经 withSearchDomain 安全跳过。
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
			return zeroVal[ports.DNSIPResult](), ctxErr
		}
		out := r.executeIPQueryStep(ctx, step, family)
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return zeroVal[ports.DNSIPResult](), ctxErr
		}
		if shouldStopChain(out.kind) {
			return out.toResult()
		}
		// 若候选命中权威分流路由且发生非 Absence 故障（超时/SERVFAIL/损坏报文），立即失败关闭停止推进，防泄漏至公网/系统 DNS。
		if step.authoritative && out.kind != outcomeAbsence {
			return out.toResult()
		}
		acc = joinNonHit(acc, out)
	}
	if acc.kind == outcomeInvalid {
		return zeroVal[ports.DNSIPResult](), ports.ErrNotFound
	}
	return acc.toResult()
}

func (r *Resolver) executeIPQueryStep(ctx context.Context, step ipQueryStep, family option.AddressFamily) queryOutcome[ports.DNSIPResult] {
	// 1. 权威按域分流路由：一旦命中则严格失败关闭，绝不回落公网 servers 或系统 DNS。
	if step.authoritative {
		return r.lookupIPOnServers(ctx, step.name, family, step.routeServers, step.matchedRoute)
	}
	// 2. 全局自定义 DNS 服务器列表。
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
	// 3. 系统 DNS 回退。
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
