package ports

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/netip"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

type SSHFPRecordSpec struct {
	Algorithm, FingerprintType uint8
	Digest                     []byte
	Authenticated              bool
}

//xops:opaque
//xops:failclosed
type SSHFPRecord struct {
	s     SSHFPRecordSpec
	valid bool
}

func NewSSHFPRecord(spec SSHFPRecordSpec) (SSHFPRecord, error) {
	dig, err := validateSSHFPFields(spec.Algorithm, spec.FingerprintType, spec.Digest)
	spec.Digest = dig
	if err != nil {
		return SSHFPRecord{}, err
	}
	return SSHFPRecord{s: spec, valid: true}, nil
}
func (r SSHFPRecord) IsValid() bool    { return r.valid && r.s.Algorithm != 0 && len(r.s.Digest) > 0 }
func (r SSHFPRecord) IsZero() bool     { return !r.IsValid() }
func (r SSHFPRecord) Algorithm() uint8 { return algebraic.OrZero(r.IsValid(), r.s.Algorithm) }
func (r SSHFPRecord) FingerprintType() uint8 {
	return algebraic.OrZero(r.IsValid(), r.s.FingerprintType)
}
func (r SSHFPRecord) Digest() []byte      { return bytes.Clone(r.s.Digest) }
func (r SSHFPRecord) Authenticated() bool { return r.IsValid() && r.s.Authenticated }
func (r SSHFPRecord) Equal(o SSHFPRecord) bool {
	return r.IsValid() && o.IsValid() && r.s.Algorithm == o.s.Algorithm && r.s.FingerprintType == o.s.FingerprintType && r.s.Authenticated == o.s.Authenticated && bytes.Equal(r.s.Digest, o.s.Digest)
}
func (r SSHFPRecord) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), sshfpWire{
		Algorithm:       r.s.Algorithm,
		FingerprintType: r.s.FingerprintType,
		DigestB64:       base64.StdEncoding.EncodeToString(r.s.Digest),
		Authenticated:   someOpt(r.s.Authenticated),
	})
}
func (r *SSHFPRecord) UnmarshalJSONFrom(c jDec) error { return dec(r, c, decodeSSHFPWire) }

type DNSLookupMetaSpec struct {
	Source        domdns.DNSSourceKind
	Server        string // 命中的 DNS 服务器地址（系统 DNS 约定为 "system"）
	CanonicalName string // 最终命中域名（含单标签 search_domains 展开，去尾点）
	MatchedRoute  string
}

//xops:opaque
//xops:failclosed
type DNSLookupMeta struct {
	source        domdns.DNSSourceKind
	server        string
	canonicalName string
	matchedRoute  string
	valid         bool
}

func NewDNSLookupMeta(spec DNSLookupMetaSpec) (DNSLookupMeta, error) {
	if !spec.Source.IsValid() {
		return DNSLookupMeta{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dns_source"))
	}
	srv := strings.TrimSpace(spec.Server)
	if srv == "" {
		if spec.Source == domdns.DNSSourceSystem {
			srv = "system"
		} else {
			srv = "custom"
		}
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
func (m DNSLookupMeta) Source() domdns.DNSSourceKind { return algebraic.OrZero(m.IsValid(), m.source) }
func (m DNSLookupMeta) Server() string               { return algebraic.OrZero(m.IsValid(), m.server) }
func (m DNSLookupMeta) CanonicalName() string        { return algebraic.OrZero(m.IsValid(), m.canonicalName) }
func (m DNSLookupMeta) MatchedRoute() string         { return algebraic.OrZero(m.IsValid(), m.matchedRoute) }

//xops:opaque
//xops:failclosed
type DNSIPResult struct {
	addrs []netip.Addr
	meta  DNSLookupMeta
	valid bool
}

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

func (r DNSIPResult) IsValid() bool { return r.valid && len(r.addrs) > 0 && r.meta.IsValid() }
func (r DNSIPResult) IsZero() bool  { return !r.IsValid() }
func (r DNSIPResult) Addrs() []netip.Addr {
	if r.IsValid() {
		return slices.Clone(r.addrs)
	}
	return nil
}
func (r DNSIPResult) Meta() DNSLookupMeta { return algebraic.OrZero(r.IsValid(), r.meta) }

//xops:opaque
//xops:failclosed
type DNSCNAMEResult struct {
	target string
	meta   DNSLookupMeta
	valid  bool
}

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
func (r DNSCNAMEResult) Target() string      { return algebraic.OrZero(r.IsValid(), r.target) }
func (r DNSCNAMEResult) Meta() DNSLookupMeta { return algebraic.OrZero(r.IsValid(), r.meta) }

//xops:opaque
//xops:failclosed
type DNSSSHFPResult struct {
	records []SSHFPRecord
	meta    DNSLookupMeta
	valid   bool
}

// 校验 SSHFP 记录与元信息（允许空切片表示无记录，区别于 NewDNSIPResult）。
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
	if r.IsValid() {
		return slices.Clone(r.records)
	}
	return nil
}
func (r DNSSSHFPResult) Meta() DNSLookupMeta { return algebraic.OrZero(r.IsValid(), r.meta) }

// DNSResolverPort 强制契约：
//   - LookupIP：按 family 过滤（inet6 剔除 4-in-6），无记录返回 ErrNotFound；单标签 search_domains 仅作用于 LookupIP。
//   - LookupCNAME：仅 NXDOMAIN 返回 ErrNotFound；NODATA 返回主机自身（去尾点），存在 CNAME 时去尾点返回下一跳。
//   - LookupSSHFP：IP 字面量返回空集；AD 须经 TLS 或本机环回门控方可置 Authenticated=true。
type DNSResolverPort interface {
	LookupIP(ctx context.Context, host string, family option.AddressFamily) (DNSIPResult, error)
	LookupCNAME(ctx context.Context, host string) (DNSCNAMEResult, error)
	LookupSSHFP(ctx context.Context, host netaddr.CanonicalHost) (DNSSSHFPResult, error)
}
