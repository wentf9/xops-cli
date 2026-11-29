package simports

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/ports"
)

const defaultSimMaxCNAMEHops = 16

// CanonicalResolver 实现 ports.CanonicalResolverPort 的零网络确定性主机/CNAME 解析仿真器（ADR-019 E1），
// 支持主机记录、CNAME 链与环路模拟、虚拟时钟延迟与确定性故障注入；零值恒失败关闭。
//
//xops:opaque
//xops:failclosed
type CanonicalResolver struct {
	simBase
	clock            ports.Clock
	hosts            map[string][]string
	cnames           map[string]string
	hostErrs         map[string]error
	latency          time.Duration
	maxCNAMEHops     int
	followCNAMEChain bool
	queries          []string
	hostLookups      atomic.Uint64
	cnameLookups     atomic.Uint64
}

// NewCanonicalResolver 创建零网络确定性规范化解析仿真器（clk 可为 nil，仅在设置延迟时用于虚拟睡眠）。
func NewCanonicalResolver(clk ports.Clock) *CanonicalResolver {
	return &CanonicalResolver{
		simBase:      newSimBase(),
		clock:        clk,
		hosts:        make(map[string][]string),
		cnames:       make(map[string]string),
		hostErrs:     make(map[string]error),
		maxCNAMEHops: defaultSimMaxCNAMEHops,
	}
}

// SetHost 注册或清空主机名对应的解析地址列表（不区分大小写，自动归一末尾点号）。
func (r *CanonicalResolver) SetHost(host string, addrs ...string) {
	key, ok := normalizeDNSHost(host)
	if !ok {
		return
	}
	r.withLock(func() {
		if len(addrs) == 0 {
			delete(r.hosts, key)
			return
		}
		r.hosts[key] = slices.Clone(addrs)
	})
}

// SetCNAME 注册或清空单跳 CNAME 映射（host -> target）。
func (r *CanonicalResolver) SetCNAME(host, target string) {
	key, ok := normalizeDNSHost(host)
	if !ok {
		return
	}
	r.withLock(func() {
		if strings.TrimSpace(target) == "" {
			delete(r.cnames, key)
			return
		}
		if normTgt, tOK := normalizeDNSHost(target); tOK {
			r.cnames[key] = normTgt
		}
	})
}

// SetCNAMEChain 按顺序批量注册多跳 CNAME 链（names[0] -> names[1] -> ... -> names[n-1]）。
func (r *CanonicalResolver) SetCNAMEChain(names ...string) {
	for i := 0; i+1 < len(names); i++ {
		r.SetCNAME(names[i], names[i+1])
	}
}

// SetCNAMELoop 注册首尾闭环的 CNAME 环路（names[0] -> ... -> names[n-1] -> names[0]），用于验证防环截断。
func (r *CanonicalResolver) SetCNAMELoop(names ...string) {
	if len(names) == 0 {
		return
	}
	for i := range names {
		next := names[(i+1)%len(names)]
		r.SetCNAME(names[i], next)
	}
}

// SetHostError 为指定主机名注入确定性解析错误（传 nil 清除）。
func (r *CanonicalResolver) SetHostError(host string, err error) {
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

// SetLatency 配置单次查询通过注入 Clock 等待的确定性延迟（<= 0 表示无延迟）。
func (r *CanonicalResolver) SetLatency(d time.Duration) {
	r.withLock(func() { r.latency = max(d, 0) })
}

// SetMaxCNAMEHops 配置解析器内部追链最大跳数上限（<= 0 恢复默认值 16）。
func (r *CanonicalResolver) SetMaxCNAMEHops(maxHops int) {
	if maxHops <= 0 {
		maxHops = defaultSimMaxCNAMEHops
	}
	r.withLock(func() { r.maxCNAMEHops = maxHops })
}

// SetFollowCNAMEChain 控制 LookupCNAME 是返回单跳下一规范名（false，默认，便于调用方逐跳校验与防环）还是递归追链至终点（true）。
func (r *CanonicalResolver) SetFollowCNAMEChain(follow bool) {
	r.withLock(func() { r.followCNAMEChain = follow })
}

// HostLookupCount / CNAMELookupCount / LookupCount / RecordedQueries 提供零 DNS 副作用与查询序列观测。
func (r *CanonicalResolver) HostLookupCount() uint64  { return r.hostLookups.Load() }
func (r *CanonicalResolver) CNAMELookupCount() uint64 { return r.cnameLookups.Load() }
func (r *CanonicalResolver) LookupCount() uint64      { return r.hostLookups.Load() + r.cnameLookups.Load() }
func (r *CanonicalResolver) RecordedQueries() []string {
	return withLockRet(&r.simBase, nil, func() []string { return slices.Clone(r.queries) })
}

// LookupHost 解析主机名对应地址列表（沿 CNAME 链追查并执行环路与跳数上限防呆，返回防御性副本）。
func (r *CanonicalResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	key, ok := normalizeDNSHost(host)
	if err := r.prepareLookup(ctx, "dns.lookup_host", "host:"+key, ok, &r.hostLookups); err != nil {
		return nil, err
	}
	var addrs []string
	var err error
	r.withLock(func() {
		addrs, err = r.lookupHostLocked(key)
	})
	return addrs, err
}

// LookupCNAME 查询主机名对应的 CNAME 规范名（默认单跳便于调用方校验 PermittedCNAMEs；开启 FollowCNAMEChain 时完整追链并防环）。
// 遵循 ports.CanonicalResolverPort 契约：返回小写且不含末尾 DNS 根点 '.' 的规范主机名
// （真实宿主适配器包装标准库 net.Resolver.LookupCNAME 时亦须在端口边界去除末尾 '.'）。
func (r *CanonicalResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	key, ok := normalizeDNSHost(host)
	if err := r.prepareLookup(ctx, "dns.lookup_cname", "cname:"+key, ok, &r.cnameLookups); err != nil {
		return "", err
	}
	var cname string
	var err error
	r.withLock(func() {
		cname, err = r.lookupCNAMELocked(key)
	})
	return cname, err
}

func (r *CanonicalResolver) prepareLookup(ctx context.Context, faultOp, record string, hostOK bool, counter *atomic.Uint64) error {
	if err := r.check(ctx, "", hostOK); err != nil {
		return err
	}
	counter.Add(1)
	var lat time.Duration
	var clk ports.Clock
	r.withLock(func() {
		r.queries = append(r.queries, record)
		lat, clk = r.latency, r.clock
	})
	if lat > 0 && clk != nil {
		if err := clk.Sleep(ctx, lat); err != nil {
			return err
		}
	}
	return r.faults.Check(faultOp)
}

func (r *CanonicalResolver) lookupHostLocked(start string) ([]string, error) {
	cur := start
	visited := map[string]bool{cur: true}
	for hops := 0; ; hops++ {
		if err := r.hostErrs[cur]; err != nil {
			return nil, err
		}
		if addrs, ok := r.hosts[cur]; ok && len(addrs) > 0 {
			return slices.Clone(addrs), nil
		}
		next, hasCNAME := r.cnames[cur]
		if !hasCNAME {
			return nil, ports.ErrNotFound
		}
		if hops >= r.maxCNAMEHops || visited[next] {
			return nil, ports.ErrLimitExceeded
		}
		visited[next], cur = true, next
	}
}

func (r *CanonicalResolver) lookupCNAMELocked(start string) (string, error) {
	if !r.followCNAMEChain {
		return r.lookupSingleCNAMELocked(start)
	}
	cur := start
	visited := map[string]bool{cur: true}
	for hops := 0; ; hops++ {
		if err := r.hostErrs[cur]; err != nil {
			return "", err
		}
		next, hasCNAME := r.cnames[cur]
		if !hasCNAME {
			if hops > 0 || len(r.hosts[cur]) > 0 {
				return cur, nil
			}
			return "", ports.ErrNotFound
		}
		if hops >= r.maxCNAMEHops || visited[next] {
			return "", ports.ErrLimitExceeded
		}
		visited[next], cur = true, next
	}
}

func (r *CanonicalResolver) lookupSingleCNAMELocked(start string) (string, error) {
	if err := r.hostErrs[start]; err != nil {
		return "", err
	}
	if next, ok := r.cnames[start]; ok {
		return next, nil
	}
	// 无 CNAME 记录但存在主机地址记录时，按端口契约返回归一化后的无末尾点号主机名自身。
	if len(r.hosts[start]) > 0 {
		return start, nil
	}
	return "", ports.ErrNotFound
}

func normalizeDNSHost(raw string) (string, bool) {
	s := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if s == "" || len(s) > 255 || !utf8.ValidString(s) {
		return "", false
	}
	if strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", false
	}
	return strings.ToLower(s), true
}
