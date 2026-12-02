package dns

import (
	"encoding"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var (
	_ encoding.TextAppender    = TransportKind(0)
	_ encoding.TextMarshaler   = TransportKind(0)
	_ encoding.TextUnmarshaler = (*TransportKind)(nil)
	_ encoding.TextAppender    = DNSSourceKind(0)
	_ encoding.TextMarshaler   = DNSSourceKind(0)
	_ encoding.TextUnmarshaler = (*DNSSourceKind)(nil)
	_ encoding.TextAppender    = ResolutionTier(0)
	_ encoding.TextMarshaler   = ResolutionTier(0)
	_ encoding.TextUnmarshaler = (*ResolutionTier)(nil)
	_ encoding.TextAppender    = MatchKind(0)
	_ encoding.TextMarshaler   = MatchKind(0)
	_ encoding.TextUnmarshaler = (*MatchKind)(nil)
)

// TransportKind 表示自定义 DNS 服务器传输协议分类；零值 TransportInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type TransportKind uint8

const (
	TransportInvalid TransportKind = iota // 无效协议（失败关闭零值）
	TransportUDP                          // 标准 UDP DNS（收 TC=1 自动回退 TCP）
	TransportTCP                          // 显式 TCP DNS（2 字节长度前缀帧）
	TransportDoT                          // RFC 7858 DNS-over-TLS（tls://，默认 853）
	TransportDoH                          // RFC 8484 DNS-over-HTTPS（https://，默认 443）
)

func (k TransportKind) IsValid() bool { return k >= TransportUDP && k <= TransportDoH }
func (k TransportKind) IsZero() bool  { return !k.IsValid() }
func (k TransportKind) IsTLS() bool   { return k == TransportDoT || k == TransportDoH }

func (k TransportKind) String() string {
	switch k {
	case TransportUDP:
		return "udp"
	case TransportTCP:
		return "tcp"
	case TransportDoT:
		return "tls"
	case TransportDoH:
		return "https"
	default:
		return "invalid"
	}
}

// ParseTransportKind 解析规范 DNS 传输协议名（udp/tcp/tls/dot/https/doh）。
func ParseTransportKind(raw string) (TransportKind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "udp":
		return TransportUDP, nil
	case "tcp":
		return TransportTCP, nil
	case "tls", "dot":
		return TransportDoT, nil
	case "https", "doh":
		return TransportDoH, nil
	default:
		return TransportInvalid, domi18n.EF(ErrInvalidServer, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "transport"), domi18n.BoundStr("value", raw))
	}
}

func (k TransportKind) AppendText(b []byte) ([]byte, error) {
	if !k.IsValid() {
		return nil, domi18n.EF(ErrInvalidServer, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "transport"))
	}
	return append(b, k.String()...), nil
}
func (k TransportKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *TransportKind) UnmarshalText(t []byte) error {
	if k == nil {
		return ErrNilReceiver
	}
	v, err := ParseTransportKind(string(t))
	if err != nil {
		return err
	}
	*k = v
	return nil
}

// DNSSourceKind 表示网络 DNS 端口返回结果的二态权威来源（仅允许自定义 DNS 或系统 DNS）；零值失败关闭。
//
//xops:opaque
//xops:failclosed
type DNSSourceKind uint8

const (
	DNSSourceInvalid DNSSourceKind = iota // 无效来源（失败关闭零值）
	DNSSourceCustom                       // 自定义 DNS（routes 或 servers）
	DNSSourceSystem                       // 系统 DNS（OS Resolver / resolv.conf）
)

func (s DNSSourceKind) IsValid() bool { return s == DNSSourceCustom || s == DNSSourceSystem }
func (s DNSSourceKind) IsZero() bool  { return !s.IsValid() }

func (s DNSSourceKind) String() string {
	switch s {
	case DNSSourceCustom:
		return "custom_dns"
	case DNSSourceSystem:
		return "system_dns"
	default:
		return "invalid"
	}
}

// ToResolutionTier 将网络 DNS 二态来源无损提升为四级逻辑解析层级。
func (s DNSSourceKind) ToResolutionTier() ResolutionTier {
	switch s {
	case DNSSourceCustom:
		return TierCustomDNS
	case DNSSourceSystem:
		return TierSystemDNS
	default:
		return TierInvalid
	}
}

// ParseDNSSourceKind 解析二态网络 DNS 来源名。
func ParseDNSSourceKind(raw string) (DNSSourceKind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "custom_dns":
		return DNSSourceCustom, nil
	case "system_dns":
		return DNSSourceSystem, nil
	default:
		return DNSSourceInvalid, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "dns_source"), domi18n.BoundStr("value", raw))
	}
}

func (s DNSSourceKind) AppendText(b []byte) ([]byte, error) {
	if !s.IsValid() {
		return nil, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dns_source"))
	}
	return append(b, s.String()...), nil
}
func (s DNSSourceKind) MarshalText() ([]byte, error) { return s.AppendText(nil) }
func (s *DNSSourceKind) UnmarshalText(t []byte) error {
	if s == nil {
		return ErrNilReceiver
	}
	v, err := ParseDNSSourceKind(string(t))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// ResolutionTier 表示统一目标解析四级权威优先级层级；零值 TierInvalid 失败关闭。
// 优先级固定为：TierManaged(1) > TierOpenSSH(2) > TierCustomDNS(3) > TierSystemDNS(4)。
//
//xops:opaque
//xops:failclosed
type ResolutionTier uint8

const (
	TierInvalid   ResolutionTier = iota // 无效层级（失败关闭零值）
	TierManaged                         // 第 1 级：本地托管资产（Inventory）
	TierOpenSSH                         // 第 2 级：OpenSSH 配置（字面量/通配符/Match/Include）
	TierCustomDNS                       // 第 3 级：自定义 DNS 域名解析（routes / servers）
	TierSystemDNS                       // 第 4 级：系统 DNS 解析（OS Resolver）
)

func (t ResolutionTier) IsValid() bool { return t >= TierManaged && t <= TierSystemDNS }
func (t ResolutionTier) IsZero() bool  { return !t.IsValid() }

func (t ResolutionTier) String() string {
	switch t {
	case TierManaged:
		return "managed"
	case TierOpenSSH:
		return "openssh"
	case TierCustomDNS:
		return "custom_dns"
	case TierSystemDNS:
		return "system_dns"
	default:
		return "invalid"
	}
}

// ParseResolutionTier 解析四级解析来源标识。
func ParseResolutionTier(raw string) (ResolutionTier, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "managed":
		return TierManaged, nil
	case "openssh":
		return TierOpenSSH, nil
	case "custom_dns":
		return TierCustomDNS, nil
	case "system_dns":
		return TierSystemDNS, nil
	default:
		return TierInvalid, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "tier"), domi18n.BoundStr("value", raw))
	}
}

func (t ResolutionTier) AppendText(b []byte) ([]byte, error) {
	if !t.IsValid() {
		return nil, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tier"))
	}
	return append(b, t.String()...), nil
}
func (t ResolutionTier) MarshalText() ([]byte, error) { return t.AppendText(nil) }
func (t *ResolutionTier) UnmarshalText(txt []byte) error {
	if t == nil {
		return ErrNilReceiver
	}
	v, err := ParseResolutionTier(string(txt))
	if err != nil {
		return err
	}
	*t = v
	return nil
}

// MatchKind 表示解析步骤命中的具体类别；零值 MatchInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type MatchKind uint8

const (
	MatchInvalid        MatchKind = iota // 无效类别（失败关闭零值）
	MatchNodeID                          // 命中托管节点 ID
	MatchNodeAlias                       // 命中托管节点别名
	MatchHostID                          // 命中托管主机 ID
	MatchHostAlias                       // 命中托管主机别名
	MatchEndpoint                        // 命中托管端点（host:port）
	MatchTag                             // 命中节点或主机标签
	MatchOpenSSHLiteral                  // 命中 OpenSSH 字面量 Host 块
	MatchOpenSSHPattern                  // 命中 OpenSSH 通配符 Host 或 Match host/originalhost 块
	MatchDNSLiteralIP                    // 直接解析为 IP 字面量（免 DNS 查询）
	MatchDNSCNAME                        // 命中 DNS CNAME 规范化重写
	MatchDNSAddress                      // 命中 DNS A/AAAA 地址解析
)

func (m MatchKind) IsValid() bool { return m >= MatchNodeID && m <= MatchDNSAddress }
func (m MatchKind) IsZero() bool  { return !m.IsValid() }

func (m MatchKind) String() string {
	switch m {
	case MatchNodeID:
		return "node_id"
	case MatchNodeAlias:
		return "node_alias"
	case MatchHostID:
		return "host_id"
	case MatchHostAlias:
		return "host_alias"
	case MatchEndpoint:
		return "endpoint"
	case MatchTag:
		return "tag"
	case MatchOpenSSHLiteral:
		return "openssh_literal"
	case MatchOpenSSHPattern:
		return "openssh_pattern"
	case MatchDNSLiteralIP:
		return "dns_literal_ip"
	case MatchDNSCNAME:
		return "dns_cname"
	case MatchDNSAddress:
		return "dns_address"
	default:
		return "invalid"
	}
}

// ParseMatchKind 解析解析命中类别名。
func ParseMatchKind(raw string) (MatchKind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "node_id":
		return MatchNodeID, nil
	case "node_alias":
		return MatchNodeAlias, nil
	case "host_id":
		return MatchHostID, nil
	case "host_alias":
		return MatchHostAlias, nil
	case "endpoint":
		return MatchEndpoint, nil
	case "tag":
		return MatchTag, nil
	case "openssh_literal":
		return MatchOpenSSHLiteral, nil
	case "openssh_pattern":
		return MatchOpenSSHPattern, nil
	case "dns_literal_ip":
		return MatchDNSLiteralIP, nil
	case "dns_cname":
		return MatchDNSCNAME, nil
	case "dns_address":
		return MatchDNSAddress, nil
	default:
		return MatchInvalid, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "match_kind"), domi18n.BoundStr("value", raw))
	}
}

func (m MatchKind) AppendText(b []byte) ([]byte, error) {
	if !m.IsValid() {
		return nil, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "match_kind"))
	}
	return append(b, m.String()...), nil
}
func (m MatchKind) MarshalText() ([]byte, error) { return m.AppendText(nil) }
func (m *MatchKind) UnmarshalText(txt []byte) error {
	if m == nil {
		return ErrNilReceiver
	}
	v, err := ParseMatchKind(string(txt))
	if err != nil {
		return err
	}
	*m = v
	return nil
}
