package netaddr

import (
	"encoding"
	"net/netip"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var (
	_ encoding.TextAppender    = IPPrefix{}
	_ encoding.TextMarshaler   = IPPrefix{}
	_ encoding.TextUnmarshaler = (*IPPrefix)(nil)
)

//xops:opaque
//xops:failclosed
type IPPrefix struct {
	prefix netip.Prefix
	valid  bool
}

func NewIPPrefix(prefix netip.Prefix) (IPPrefix, error) {
	if !prefix.IsValid() || prefix.Addr().Zone() != "" {
		return IPPrefix{}, domi18n.EF(ErrInvalidPrefix, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "prefix"))
	}
	masked := prefix.Masked()
	if !masked.IsValid() {
		return IPPrefix{}, domi18n.EF(ErrInvalidPrefix, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "prefix"))
	}
	return IPPrefix{prefix: masked, valid: true}, nil
}

func ParseIPPrefix(raw string) (IPPrefix, error) {
	if raw == "" {
		return IPPrefix{}, domi18n.EF(ErrInvalidPrefix, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "prefix"))
	}
	if hasForbiddenHostChar(raw) {
		return IPPrefix{}, domi18n.EF(ErrInvalidPrefix, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "prefix"))
	}
	if strings.ContainsRune(raw, '%') {
		return IPPrefix{}, domi18n.EF(ErrInvalidPrefix, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "prefix"), domi18n.BoundStr("value", raw))
	}
	parsed, err := netip.ParsePrefix(raw)
	if err != nil || !parsed.IsValid() || parsed.Addr().Zone() != "" {
		return IPPrefix{}, domi18n.EF(ErrInvalidPrefix, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "prefix"), domi18n.BoundStr("value", raw))
	}
	return IPPrefix{prefix: parsed.Masked(), valid: true}, nil
}

func (p IPPrefix) IsValid() bool {
	return p.valid && p.prefix.IsValid()
}

func (p IPPrefix) IsZero() bool {
	return !p.IsValid()
}

func (p IPPrefix) Prefix() (netip.Prefix, bool) {
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	return p.prefix, true
}

func (p IPPrefix) Addr() (netip.Addr, bool) {
	if !p.IsValid() {
		return netip.Addr{}, false
	}
	return p.prefix.Addr(), true
}

func (p IPPrefix) Bits() int {
	if !p.IsValid() {
		return -1
	}
	return p.prefix.Bits()
}

func (p IPPrefix) Is4() bool {
	return p.IsValid() && p.prefix.Addr().Is4()
}

func (p IPPrefix) Is6() bool {
	return p.IsValid() && p.prefix.Addr().Is6()
}

func (p IPPrefix) ContainsAddr(addr netip.Addr) bool {
	if !p.IsValid() || !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	return p.prefix.Contains(addr)
}

func (p IPPrefix) ContainsHost(h CanonicalHost) bool {
	if !p.IsValid() || !h.IsIP() {
		return false
	}
	addr, ok := h.Addr()
	if !ok || addr.Zone() != "" {
		return false
	}
	return p.prefix.Contains(addr)
}

func (p IPPrefix) String() string {
	if !p.IsValid() {
		return ""
	}
	return p.prefix.String()
}

func (p IPPrefix) Equal(other IPPrefix) bool {
	if !p.IsValid() || !other.IsValid() {
		return false
	}
	return p.prefix == other.prefix
}

func (p IPPrefix) Compare(other IPPrefix) int {
	if !p.IsValid() && !other.IsValid() {
		return 0
	}
	if !p.IsValid() {
		return -1
	}
	if !other.IsValid() {
		return 1
	}
	return p.prefix.Compare(other.prefix)
}

func (p IPPrefix) AppendText(b []byte) ([]byte, error) {
	if !p.IsValid() {
		return nil, ErrInvalidPrefix
	}
	return p.prefix.AppendTo(b), nil
}

func (p IPPrefix) MarshalText() ([]byte, error) {
	return p.AppendText(nil)
}

func (p *IPPrefix) UnmarshalText(text []byte) error {
	if p == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseIPPrefix(string(text))
	if err != nil {
		*p = IPPrefix{}
		return err
	}
	*p = parsed
	return nil
}
