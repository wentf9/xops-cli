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

//xops:opaque
//xops:failclosed
type TransportKind uint8

const (
	TransportInvalid TransportKind = iota
	TransportUDP
	TransportTCP
	TransportDoT
	TransportDoH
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

//xops:opaque
//xops:failclosed
type DNSSourceKind uint8

const (
	DNSSourceInvalid DNSSourceKind = iota
	DNSSourceCustom
	DNSSourceSystem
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

//xops:opaque
//xops:failclosed
type ResolutionTier uint8

const (
	TierInvalid ResolutionTier = iota
	TierManaged
	TierAdHocRule
	TierCustomDNS
	TierSystemDNS
)

func (t ResolutionTier) IsValid() bool { return t >= TierManaged && t <= TierSystemDNS }
func (t ResolutionTier) IsZero() bool  { return !t.IsValid() }

func (t ResolutionTier) String() string {
	switch t {
	case TierManaged:
		return "managed"
	case TierAdHocRule:
		return "adhoc_rule"
	case TierCustomDNS:
		return "custom_dns"
	case TierSystemDNS:
		return "system_dns"
	default:
		return "invalid"
	}
}

func ParseResolutionTier(raw string) (ResolutionTier, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "managed":
		return TierManaged, nil
	case "adhoc_rule":
		return TierAdHocRule, nil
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

//xops:opaque
//xops:failclosed
type MatchKind uint8

const (
	MatchInvalid MatchKind = iota
	MatchNodeID
	MatchNodeAlias
	MatchHostID
	MatchHostAlias
	MatchEndpoint
	MatchTag
	MatchAdHocRule
	MatchDNSLiteralIP
	MatchDNSAddress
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
	case MatchAdHocRule:
		return "adhoc_rule"
	case MatchDNSLiteralIP:
		return "dns_literal_ip"
	case MatchDNSAddress:
		return "dns_address"
	default:
		return "invalid"
	}
}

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
	case "adhoc_rule":
		return MatchAdHocRule, nil
	case "dns_literal_ip":
		return MatchDNSLiteralIP, nil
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
