package ports

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// DNSLookupMetaSpec 是构造不可变网络 DNS 溯源元信息 DNSLookupMeta 的显式入参。
type DNSLookupMetaSpec struct {
	Source        domdns.DNSSourceKind // 严格二态：DNSSourceCustom 或 DNSSourceSystem
	Server        string               // 命中的自定义 DNS 服务器规范地址（系统 DNS 约定为 "system"）
	CanonicalName string               // 最终命中的查询域名（含单标签 search_domains 展开结果，去除尾点）
	MatchedRoute  string               // 若命中按域分流路由，记录匹配的域名后缀（可选）
}

// DNSLookupMeta 承载单次网络 DNS 查询的权威来源与服务器溯源信息；零值恒无效。
//
//xops:opaque
//xops:failclosed
type DNSLookupMeta struct {
	source        domdns.DNSSourceKind
	server        string
	canonicalName string
	matchedRoute  string
	valid         bool
}

// NewDNSLookupMeta 校验二态来源并构造不可变 DNSLookupMeta。
func NewDNSLookupMeta(spec DNSLookupMetaSpec) (DNSLookupMeta, error) {
	if !spec.Source.IsValid() {
		return DNSLookupMeta{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dns_source"))
	}
	srv := strings.TrimSpace(spec.Server)
	if srv == "" {
		srv = pc.PickIf(spec.Source == domdns.DNSSourceSystem, "system", "custom")
	}
	return DNSLookupMeta{
		source:        spec.Source,
		server:        srv,
		canonicalName: strings.TrimSuffix(strings.TrimSpace(spec.CanonicalName), "."),
		matchedRoute:  strings.TrimSuffix(strings.TrimSpace(spec.MatchedRoute), "."),
		valid:         true,
	}, nil
}

func (m DNSLookupMeta) IsValid() bool                { return m.valid && m.source.IsValid() && m.server != "" }
func (m DNSLookupMeta) IsZero() bool                 { return !m.IsValid() }
func (m DNSLookupMeta) Source() domdns.DNSSourceKind { return pc.OrZero(m.IsValid(), m.source) }
func (m DNSLookupMeta) Server() string               { return pc.OrZero(m.IsValid(), m.server) }
func (m DNSLookupMeta) CanonicalName() string        { return pc.OrZero(m.IsValid(), m.canonicalName) }
func (m DNSLookupMeta) MatchedRoute() string         { return pc.OrZero(m.IsValid(), m.matchedRoute) }

// DNSIPResult 封装单次 LookupIP 查询返回的规范 IP 地址切片与溯源元信息；零值恒无效。
//
//xops:opaque
//xops:failclosed
type DNSIPResult struct {
	addrs []netip.Addr
	meta  DNSLookupMeta
	valid bool
}

// NewDNSIPResult 校验非空合法 IP 列表与溯源元信息并构造不可变 DNSIPResult。
func NewDNSIPResult(addrs []netip.Addr, meta DNSLookupMeta) (DNSIPResult, error) {
	if !meta.IsValid() {
		return DNSIPResult{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dns_meta"))
	}
	clean := make([]netip.Addr, 0, len(addrs))
	for i, a := range addrs {
		if !a.IsValid() {
			return DNSIPResult{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "addrs"), domi18n.Int("index", i))
		}
		clean = append(clean, a)
	}
	if len(clean) == 0 {
		return DNSIPResult{}, ErrNotFound
	}
	return DNSIPResult{addrs: clean, meta: meta, valid: true}, nil
}

func (r DNSIPResult) IsValid() bool       { return r.valid && len(r.addrs) > 0 && r.meta.IsValid() }
func (r DNSIPResult) IsZero() bool        { return !r.IsValid() }
func (r DNSIPResult) Addrs() []netip.Addr { return pc.PickIf(r.IsValid(), slices.Clone(r.addrs), nil) }
func (r DNSIPResult) Meta() DNSLookupMeta { return pc.OrZero(r.IsValid(), r.meta) }

// DNSCNAMEResult 封装单次 LookupCNAME 查询返回的无尾点规范名与溯源元信息；零值恒无效。
//
//xops:opaque
//xops:failclosed
type DNSCNAMEResult struct {
	target string
	meta   DNSLookupMeta
	valid  bool
}

// NewDNSCNAMEResult 校验非空规范名（自动去除末尾根点 '.'）与元信息并构造不可变 DNSCNAMEResult。
func NewDNSCNAMEResult(target string, meta DNSLookupMeta) (DNSCNAMEResult, error) {
	if !meta.IsValid() {
		return DNSCNAMEResult{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dns_meta"))
	}
	norm := strings.TrimSuffix(strings.TrimSpace(target), ".")
	if norm == "" {
		return DNSCNAMEResult{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "cname"))
	}
	return DNSCNAMEResult{target: norm, meta: meta, valid: true}, nil
}

func (r DNSCNAMEResult) IsValid() bool       { return r.valid && r.target != "" && r.meta.IsValid() }
func (r DNSCNAMEResult) IsZero() bool        { return !r.IsValid() }
func (r DNSCNAMEResult) Target() string      { return pc.OrZero(r.IsValid(), r.target) }
func (r DNSCNAMEResult) Meta() DNSLookupMeta { return pc.OrZero(r.IsValid(), r.meta) }

// DNSSSHFPResult 封装单次 LookupSSHFP 查询返回的合法 SSHFP 记录切片与溯源元信息；零值恒无效。
//
//xops:opaque
//xops:failclosed
type DNSSSHFPResult struct {
	records []SSHFPRecord
	meta    DNSLookupMeta
	valid   bool
}

// NewDNSSSHFPResult 校验全部 SSHFP 记录与元信息并构造不可变 DNSSSHFPResult（允许空切片表示无记录）。
func NewDNSSSHFPResult(records []SSHFPRecord, meta DNSLookupMeta) (DNSSSHFPResult, error) {
	if !meta.IsValid() {
		return DNSSSHFPResult{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dns_meta"))
	}
	clean := make([]SSHFPRecord, 0, len(records))
	for i, rec := range records {
		if !rec.IsValid() {
			return DNSSSHFPResult{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "sshfp_records"), domi18n.Int("index", i))
		}
		clean = append(clean, rec)
	}
	return DNSSSHFPResult{records: clean, meta: meta, valid: true}, nil
}

func (r DNSSSHFPResult) IsValid() bool { return r.valid && r.meta.IsValid() }
func (r DNSSSHFPResult) IsZero() bool  { return !r.IsValid() }
func (r DNSSSHFPResult) Records() []SSHFPRecord {
	return pc.PickIf(r.IsValid(), slices.Clone(r.records), nil)
}
func (r DNSSSHFPResult) Meta() DNSLookupMeta { return pc.OrZero(r.IsValid(), r.meta) }

// DNSResolverPort 定义全仓统一的网络 DNS 出站端口（自定义 DNS → 系统 DNS），
// 汇聚 A/AAAA 拨号与规范化地址解析、CNAME 追踪与 SSHFP 记录校验（由 internal/host/sys/dns 或 core/internal/sim 实现）。
//
// 强制端口契约：
//   - LookupIP：严格按 family（any/inet/inet6）过滤结果（inet6 剔除 4-in-6）；NXDOMAIN 或目标族无记录返回 ErrNotFound；
//     单标签 search_domains 展开仅作用于 LookupIP，绝不作用于多标签域名、LookupCNAME 或 LookupSSHFP。
//   - LookupCNAME：仅 NXDOMAIN 返回 ErrNotFound；NOERROR 无 CNAME 记录（NODATA）规范返回主机自身无尾点名称；
//     存在 CNAME 时剥离尾点 '.' 返回下一跳规范名。
//   - LookupSSHFP：IP 字面量返回空记录集；AD 标记必须经传输安全门控（TLS 或本机环回）方允许置 Authenticated=true。
type DNSResolverPort interface {
	LookupIP(ctx context.Context, host string, family option.AddressFamily) (DNSIPResult, error)
	LookupCNAME(ctx context.Context, host string) (DNSCNAMEResult, error)
	LookupSSHFP(ctx context.Context, host netaddr.CanonicalHost) (DNSSSHFPResult, error)
}
