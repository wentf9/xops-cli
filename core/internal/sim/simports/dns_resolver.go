package simports

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

// DNSResolver 实现统一网络 DNS 端口 ports.DNSResolverPort 的零网络确定性仿真器，
// 支持自定义 DNS 优先级（custom -> system）模拟、按域分流标记、单标签 search_domains、A/AAAA 地址族过滤、
// CNAME 链与 NODATA 自返回、SSHFP 记录与虚拟时钟延迟/故障注入；零值恒失败关闭。
//
//xops:opaque
//xops:failclosed
type DNSResolver struct {
	simBase
	clock            ports.Clock
	customHosts      map[string][]netip.Addr
	systemHosts      map[string][]netip.Addr
	customCNAMEs     map[string]string
	systemCNAMEs     map[string]string
	customSSHFP      map[string][]ports.SSHFPRecord
	systemSSHFP      map[string][]ports.SSHFPRecord
	hostErrs         map[string]error
	searchDomains    []string
	customServer     string
	fallbackToSystem bool
	latency          time.Duration
	maxCNAMEHops     int
	followCNAMEChain bool
	queries          []string
	ipLookups        atomic.Uint64
	cnameLookups     atomic.Uint64
	sshfpLookups     atomic.Uint64
}

// NewDNSResolver 创建零网络确定性统一 DNS 仿真器（默认 customServer="10.0.0.53:53"、fallbackToSystem=true）。
func NewDNSResolver(clk ports.Clock) *DNSResolver {
	return &DNSResolver{
		simBase:          newSimBase(),
		clock:            clk,
		customHosts:      make(map[string][]netip.Addr),
		systemHosts:      make(map[string][]netip.Addr),
		customCNAMEs:     make(map[string]string),
		systemCNAMEs:     make(map[string]string),
		customSSHFP:      make(map[string][]ports.SSHFPRecord),
		systemSSHFP:      make(map[string][]ports.SSHFPRecord),
		hostErrs:         make(map[string]error),
		customServer:     "10.0.0.53:53",
		fallbackToSystem: true,
		maxCNAMEHops:     defaultSimMaxCNAMEHops,
	}
}

// SetCustomServerLabel 配置仿真自定义 DNS 服务器标识。
func (r *DNSResolver) SetCustomServerLabel(label string) {
	r.withLock(func() { r.customServer = strings.TrimSpace(label) })
}

// SetFallbackToSystem 控制自定义 DNS 未命中时是否回退系统 DNS 仿真表。
func (r *DNSResolver) SetFallbackToSystem(allow bool) {
	r.withLock(func() { r.fallbackToSystem = allow })
}

// SetSearchDomains 配置仅作用于单标签 LookupIP 的搜索域列表。
func (r *DNSResolver) SetSearchDomains(domains ...string) {
	r.withLock(func() {
		r.searchDomains = nil
		for _, d := range domains {
			if norm, ok := normalizeDNSHost(d); ok {
				r.searchDomains = append(r.searchDomains, norm)
			}
		}
	})
}

// SetLatency 配置虚拟时钟查询延迟。
func (r *DNSResolver) SetLatency(d time.Duration) {
	r.withLock(func() { r.latency = d })
}

// SetError 为指定主机注入确定性查询错误。
func (r *DNSResolver) SetError(host string, err error) {
	key, ok := normalizeDNSHost(host)
	if !ok {
		return
	}
	r.withLock(func() {
		if err == nil {
			delete(r.hostErrs, key)
			return
		}
		r.hostErrs[key] = err
	})
}

// SetCustomHost 在自定义 DNS 层注册主机的 IP 列表。
func (r *DNSResolver) SetCustomHost(host string, rawAddrs ...string) {
	r.setHostTable(true, host, rawAddrs...)
}

// SetSystemHost 在系统 DNS 层注册主机的 IP 列表。
func (r *DNSResolver) SetSystemHost(host string, rawAddrs ...string) {
	r.setHostTable(false, host, rawAddrs...)
}

func (r *DNSResolver) setHostTable(custom bool, host string, rawAddrs ...string) {
	key, ok := normalizeDNSHost(host)
	if !ok {
		return
	}
	parsed := make([]netip.Addr, 0, len(rawAddrs))
	for _, s := range rawAddrs {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			parsed = append(parsed, a)
		}
	}
	r.withLock(func() {
		tbl := r.systemHosts
		if custom {
			tbl = r.customHosts
		}
		if len(parsed) == 0 {
			delete(tbl, key)
			return
		}
		tbl[key] = parsed
	})
}

// SetCustomCNAME 与 SetSystemCNAME 分别在自定义/系统层注册单跳 CNAME。
func (r *DNSResolver) SetCustomCNAME(host, target string) { r.setCNAMETable(true, host, target) }
func (r *DNSResolver) SetSystemCNAME(host, target string) { r.setCNAMETable(false, host, target) }

func (r *DNSResolver) setCNAMETable(custom bool, host, target string) {
	key, ok := normalizeDNSHost(host)
	if !ok {
		return
	}
	r.withLock(func() {
		tbl := r.systemCNAMEs
		if custom {
			tbl = r.customCNAMEs
		}
		if normTgt, tOK := normalizeDNSHost(target); tOK {
			tbl[key] = normTgt
			return
		}
		delete(tbl, key)
	})
}

// SetCustomSSHFP 与 SetSystemSSHFP 分别在自定义/系统层注册 SSHFP 记录。
func (r *DNSResolver) SetCustomSSHFP(host string, recs ...ports.SSHFPRecord) {
	r.setSSHFPTable(true, host, recs...)
}
func (r *DNSResolver) SetSystemSSHFP(host string, recs ...ports.SSHFPRecord) {
	r.setSSHFPTable(false, host, recs...)
}

func (r *DNSResolver) setSSHFPTable(custom bool, host string, recs ...ports.SSHFPRecord) {
	key, ok := normalizeDNSHost(host)
	if !ok {
		return
	}
	r.withLock(func() {
		tbl := r.systemSSHFP
		if custom {
			tbl = r.customSSHFP
		}
		if len(recs) == 0 {
			delete(tbl, key)
			return
		}
		tbl[key] = slices.Clone(recs)
	})
}

// Queries 与计数访问器用于测试断言解析次数与顺序。
func (r *DNSResolver) Queries() []string {
	var out []string
	r.withLock(func() { out = slices.Clone(r.queries) })
	return out
}
func (r *DNSResolver) IPLookups() uint64    { return r.ipLookups.Load() }
func (r *DNSResolver) CNAMELookups() uint64 { return r.cnameLookups.Load() }
func (r *DNSResolver) SSHFPLookups() uint64 { return r.sshfpLookups.Load() }

// LookupIP 按 Custom DNS -> System DNS（含单标签 search_domains）解析 IP 并严格按 family 过滤。
func (r *DNSResolver) LookupIP(ctx context.Context, host string, family option.AddressFamily) (z ports.DNSIPResult, err error) {
	if !r.ok() {
		return z, ErrSimNotInitialized
	}
	if !family.IsSet() {
		return z, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "address_family"))
	}
	key, err := r.prepareDNSQuery(ctx, host, "ip:", &r.ipLookups)
	if err != nil {
		return z, err
	}
	return r.resolveIPWithSearch(key, family)
}

func (r *DNSResolver) resolveIPWithSearch(key string, family option.AddressFamily) (ports.DNSIPResult, error) {
	var res ports.DNSIPResult
	var retErr error
	r.withLock(func() {
		res, retErr = r.resolveIPWithSearchLocked(key, family)
	})
	return res, retErr
}

func (r *DNSResolver) resolveIPWithSearchLocked(key string, family option.AddressFamily) (z ports.DNSIPResult, err error) {
	candidates := r.buildIPSearchCandidatesLocked(key)
	for _, cand := range candidates {
		if hErr := r.hostErrs[cand]; hErr != nil {
			return z, hErr
		}
		if res, ok, lErr := r.lookupIPLayerLocked(cand, family, domdns.DNSSourceCustom, r.customServer, r.customHosts, r.customCNAMEs); ok || lErr != nil {
			return res, lErr
		}
		if r.fallbackToSystem {
			if res, ok, lErr := r.lookupIPLayerLocked(cand, family, domdns.DNSSourceSystem, "system", r.systemHosts, r.systemCNAMEs); ok || lErr != nil {
				return res, lErr
			}
		}
	}
	return z, ports.ErrNotFound
}

func (r *DNSResolver) buildIPSearchCandidatesLocked(key string) []string {
	candidates := []string{key}
	if !strings.ContainsRune(key, '.') {
		for _, dom := range r.searchDomains {
			candidates = append(candidates, key+"."+dom)
		}
	}
	return candidates
}

func (r *DNSResolver) lookupIPLayerLocked(
	cand string,
	family option.AddressFamily,
	src domdns.DNSSourceKind,
	server string,
	hosts map[string][]netip.Addr,
	cnames map[string]string,
) (z ports.DNSIPResult, ok bool, err error) {
	addrs, found, lErr := r.lookupIPInTable(hosts, cnames, cand, family)
	if lErr != nil || !found {
		return z, false, lErr
	}
	meta, mErr := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{Source: src, Server: server, CanonicalName: cand})
	if mErr != nil {
		return z, false, mErr
	}
	res, rErr := ports.NewDNSIPResult(addrs, meta)
	return res, rErr == nil, rErr
}

func (r *DNSResolver) lookupIPInTable(hosts map[string][]netip.Addr, cnames map[string]string, key string, family option.AddressFamily) ([]netip.Addr, bool, error) {
	cur := key
	visited := map[string]bool{cur: true}
	limit := max(r.maxCNAMEHops, defaultSimMaxCNAMEHops)
	if r.maxCNAMEHops > 0 {
		limit = r.maxCNAMEHops
	}
	for hops := 0; ; hops++ {
		if hErr := r.hostErrs[cur]; hErr != nil {
			return nil, false, hErr
		}
		if raw := hosts[cur]; len(raw) > 0 {
			filtered := filterAddrsByFamily(raw, family)
			return filtered, len(filtered) > 0, nil
		}
		next, ok := cnames[cur]
		if !ok {
			return nil, false, nil
		}
		if hops >= limit || visited[next] {
			return nil, false, ports.ErrLimitExceeded
		}
		visited[next], cur = true, next
	}
}

// LookupCNAME 严格遵守端口契约：有 CNAME 返回下一跳，NODATA（主机存在但无 CNAME）返回自身，NXDOMAIN 返回 ErrNotFound。
func (r *DNSResolver) LookupCNAME(ctx context.Context, host string) (z ports.DNSCNAMEResult, err error) {
	key, err := r.prepareDNSQuery(ctx, host, "cname:", &r.cnameLookups)
	if err != nil {
		return z, err
	}
	var res ports.DNSCNAMEResult
	var retErr error
	r.withLock(func() {
		if err := r.hostErrs[key]; err != nil {
			retErr = err
			return
		}
		if tgt, meta, found, lErr := r.lookupCNAMEInLayer(key, domdns.DNSSourceCustom, r.customServer, r.customCNAMEs, r.customHosts); lErr != nil {
			retErr = lErr
			return
		} else if found {
			res, retErr = ports.NewDNSCNAMEResult(tgt, meta)
			return
		}
		if r.fallbackToSystem {
			if tgt, meta, found, lErr := r.lookupCNAMEInLayer(key, domdns.DNSSourceSystem, "system", r.systemCNAMEs, r.systemHosts); lErr != nil {
				retErr = lErr
				return
			} else if found {
				res, retErr = ports.NewDNSCNAMEResult(tgt, meta)
				return
			}
		}
		retErr = ports.ErrNotFound
	})
	return res, retErr
}

func (r *DNSResolver) lookupCNAMEInLayer(
	key string,
	src domdns.DNSSourceKind,
	server string,
	cnames map[string]string,
	hosts map[string][]netip.Addr,
) (tgt string, meta ports.DNSLookupMeta, found bool, err error) {
	if !r.followCNAMEChain {
		if c, ok := cnames[key]; ok {
			meta, err = ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{Source: src, Server: server, CanonicalName: key})
			return c, meta, err == nil, err
		}
		if len(hosts[key]) > 0 {
			meta, err = ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{Source: src, Server: server, CanonicalName: key})
			return key, meta, err == nil, err
		}
		return "", meta, false, nil
	}
	return r.followCNAMELayerLocked(key, src, server, cnames, hosts)
}

func (r *DNSResolver) followCNAMELayerLocked(
	start string,
	src domdns.DNSSourceKind,
	server string,
	cnames map[string]string,
	hosts map[string][]netip.Addr,
) (tgt string, meta ports.DNSLookupMeta, found bool, err error) {
	cur := start
	visited := map[string]bool{cur: true}
	limit := r.maxCNAMEHops
	if limit <= 0 {
		limit = defaultSimMaxCNAMEHops
	}
	for hops := 0; ; hops++ {
		if hErr := r.hostErrs[cur]; hErr != nil {
			return "", meta, false, hErr
		}
		next, ok := cnames[cur]
		if !ok {
			if hops > 0 || len(hosts[cur]) > 0 {
				meta, err = ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{Source: src, Server: server, CanonicalName: cur})
				return cur, meta, err == nil, err
			}
			return "", meta, false, nil
		}
		if hops >= limit || visited[next] {
			return "", meta, false, ports.ErrLimitExceeded
		}
		visited[next], cur = true, next
	}
}

// LookupSSHFP 按 Custom DNS -> System DNS 查询 SSHFP 记录（IP 字面量直接返回空切片）。
func (r *DNSResolver) LookupSSHFP(ctx context.Context, host netaddr.CanonicalHost) (z ports.DNSSSHFPResult, err error) {
	if err = r.prepareSSHFPQuery(ctx, host); err != nil {
		return z, err
	}
	if host.IsIP() {
		return makeSSHFPResult(domdns.DNSSourceSystem, "system", host.String(), nil)
	}
	r.sshfpLookups.Add(1)
	r.withLock(func() { r.queries = append(r.queries, "sshfp:"+host.String()) })
	if err = r.sleepLatency(ctx); err != nil {
		return z, err
	}
	if err = r.faults.Check("sshfp.lookup"); err != nil {
		return z, err
	}
	var res ports.DNSSSHFPResult
	var retErr error
	r.withLock(func() {
		res, retErr = r.lookupSSHFPLocked(host.String())
	})
	return res, retErr
}

func (r *DNSResolver) prepareSSHFPQuery(ctx context.Context, host netaddr.CanonicalHost) error {
	if !r.ok() {
		return ErrSimNotInitialized
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !host.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "host"))
	}
	return nil
}

func (r *DNSResolver) lookupSSHFPLocked(key string) (z ports.DNSSSHFPResult, err error) {
	if hErr := r.hostErrs[key]; hErr != nil {
		return z, hErr
	}
	if recs, ok := r.customSSHFP[key]; ok {
		return makeSSHFPResult(domdns.DNSSourceCustom, r.customServer, key, recs)
	}
	if r.fallbackToSystem {
		if recs, ok := r.systemSSHFP[key]; ok {
			return makeSSHFPResult(domdns.DNSSourceSystem, "system", key, recs)
		}
	}
	return makeSSHFPResult(domdns.DNSSourceSystem, "system", key, nil)
}

func makeSSHFPResult(src domdns.DNSSourceKind, server, host string, recs []ports.SSHFPRecord) (z ports.DNSSSHFPResult, err error) {
	meta, err := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{Source: src, Server: server, CanonicalName: host})
	if err != nil {
		return z, err
	}
	return ports.NewDNSSSHFPResult(recs, meta)
}

func (r *DNSResolver) prepareDNSQuery(ctx context.Context, host, prefix string, counter *atomic.Uint64) (string, error) {
	if !r.ok() {
		return "", ErrSimNotInitialized
	}
	if ctx == nil {
		return "", ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if strings.TrimSpace(host) == "" {
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "host"))
	}
	key, ok := normalizeDNSHost(host)
	if !ok {
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", host))
	}
	counter.Add(1)
	r.withLock(func() { r.queries = append(r.queries, prefix+key) })
	if err := r.sleepLatency(ctx); err != nil {
		return "", err
	}
	return key, r.faults.Check("dns.lookup")
}

func (r *DNSResolver) sleepLatency(ctx context.Context) error {
	var lat time.Duration
	r.withLock(func() { lat = r.latency })
	if lat > 0 && r.clock != nil {
		return r.clock.Sleep(ctx, lat)
	}
	return nil
}

func filterAddrsByFamily(addrs []netip.Addr, family option.AddressFamily) []netip.Addr {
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
