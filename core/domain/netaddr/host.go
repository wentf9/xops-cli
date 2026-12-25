package netaddr

import (
	"cmp"
	"encoding"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	maxHostnameLen  = 253
	maxHostLabelLen = 63
	maxIPv6ZoneLen  = 64
)

var (
	_ encoding.TextAppender    = CanonicalHost{}
	_ encoding.TextMarshaler   = CanonicalHost{}
	_ encoding.TextUnmarshaler = (*CanonicalHost)(nil)
)

//xops:failclosed
type HostKind uint8

const (
	HostKindInvalid HostKind = iota
	HostKindIPv4
	HostKindIPv6
	HostKindDNS
)

func (k HostKind) String() string {
	switch k {
	case HostKindIPv4:
		return "ipv4"
	case HostKindIPv6:
		return "ipv6"
	case HostKindDNS:
		return "dns"
	default:
		return "invalid"
	}
}

//xops:opaque
//xops:failclosed
type CanonicalHost struct {
	addr     netip.Addr
	hostname string
	kind     HostKind
}

func CanonicalHostFromAddr(addr netip.Addr) (CanonicalHost, error) {
	if !addr.IsValid() {
		return CanonicalHost{}, domi18n.EF(ErrInvalidHost, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ip"))
	}
	if addr.Is4In6() && addr.Zone() != "" {
		return CanonicalHost{}, domi18n.WrapSentinel(ErrInvalidHost, domi18n.EF(ErrInvalidZone, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "zone"), domi18n.BoundStr("value", addr.Zone())))
	}
	if err := ValidateIPv6Zone(addr.Zone()); err != nil {
		return CanonicalHost{}, domi18n.WrapSentinel(ErrInvalidHost, err)
	}
	if addr.Is4() {
		return CanonicalHost{addr: addr, kind: HostKindIPv4}, nil
	}
	return CanonicalHost{addr: addr, kind: HostKindIPv6}, nil
}

func ParseCanonicalHost(raw string) (CanonicalHost, error) {
	if raw == "" {
		return CanonicalHost{}, domi18n.EF(ErrInvalidHost, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "host"))
	}
	if hasForbiddenHostChar(raw) {
		return CanonicalHost{}, domi18n.EF(ErrInvalidHost, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "host"))
	}
	if raw[0] == '[' || raw[len(raw)-1] == ']' {
		return parseBracketedIPv6Host(raw)
	}
	if strings.ContainsAny(raw, "[]") {
		return CanonicalHost{}, domi18n.EF(ErrInvalidHost, domi18n.KeyNetaddrBracketsMalformed, domi18n.BoundStr("value", raw))
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return CanonicalHostFromAddr(addr)
	}
	folded, err := validateAndFoldRFC1123Hostname(raw)
	if err != nil {
		return CanonicalHost{}, domi18n.WrapSentinel(ErrInvalidHost, err)
	}
	return CanonicalHost{hostname: folded, kind: HostKindDNS}, nil
}

func parseBracketedIPv6Host(raw string) (CanonicalHost, error) {
	if len(raw) < 3 || raw[0] != '[' || raw[len(raw)-1] != ']' {
		return CanonicalHost{}, domi18n.EF(ErrInvalidHost, domi18n.KeyNetaddrBracketsMalformed, domi18n.BoundStr("value", raw))
	}
	inner := raw[1 : len(raw)-1]
	if strings.ContainsAny(inner, "[]") {
		return CanonicalHost{}, domi18n.EF(ErrInvalidHost, domi18n.KeyNetaddrBracketsMalformed, domi18n.BoundStr("value", raw))
	}
	addr, err := netip.ParseAddr(inner)
	if err != nil || !addr.Is6() {
		return CanonicalHost{}, domi18n.EF(ErrInvalidHost, domi18n.KeyNetaddrBracketsMalformed, domi18n.BoundStr("value", raw))
	}
	return CanonicalHostFromAddr(addr)
}

func ValidateIPv6Zone(zone string) error {
	if zone == "" {
		return nil
	}
	if len(zone) > maxIPv6ZoneLen {
		return domi18n.EF(ErrInvalidZone, domi18n.KeyCommonFieldMaxExceeded, domi18n.Str("field", "zone"), domi18n.Int("value", len(zone)), domi18n.Int("max", maxIPv6ZoneLen))
	}
	if !isZoneStartByte(zone[0]) || zone[len(zone)-1] == '.' {
		return domi18n.EF(ErrInvalidZone, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "zone"), domi18n.BoundStr("value", zone))
	}
	for i := 1; i < len(zone); i++ {
		if !isZoneBodyByte(zone[i]) {
			return domi18n.EF(ErrInvalidZone, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "zone"), domi18n.BoundStr("value", zone))
		}
	}
	return nil
}

func isZoneStartByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isZoneBodyByte(b byte) bool {
	return isZoneStartByte(b) || b == '.' || b == '-'
}

func (h CanonicalHost) IsValid() bool {
	return h.kind != HostKindInvalid
}

func (h CanonicalHost) IsZero() bool {
	return h.kind == HostKindInvalid
}

func (h CanonicalHost) Kind() HostKind {
	return h.kind
}

func (h CanonicalHost) IsIP() bool {
	return h.kind == HostKindIPv4 || h.kind == HostKindIPv6
}

func (h CanonicalHost) IsIPv4() bool {
	return h.kind == HostKindIPv4
}

func (h CanonicalHost) IsIPv6() bool {
	return h.kind == HostKindIPv6
}

func (h CanonicalHost) IsDNS() bool {
	return h.kind == HostKindDNS
}

func (h CanonicalHost) Addr() (netip.Addr, bool) {
	if !h.IsIP() {
		return netip.Addr{}, false
	}
	return h.addr, true
}

func (h CanonicalHost) Zone() string {
	if h.kind != HostKindIPv6 {
		return ""
	}
	return h.addr.Zone()
}

func (h CanonicalHost) String() string {
	switch h.kind {
	case HostKindIPv4, HostKindIPv6:
		return h.addr.String()
	case HostKindDNS:
		return h.hostname
	default:
		return ""
	}
}

func (h CanonicalHost) Bracketed() string {
	switch h.kind {
	case HostKindIPv6:
		return "[" + h.addr.String() + "]"
	case HostKindIPv4:
		return h.addr.String()
	case HostKindDNS:
		return h.hostname
	default:
		return ""
	}
}

func (h CanonicalHost) Equal(other CanonicalHost) bool {
	if !h.IsValid() || !other.IsValid() {
		return false
	}
	return h.kind == other.kind && h.addr == other.addr && h.hostname == other.hostname
}

func (h CanonicalHost) Compare(other CanonicalHost) int {
	if c := cmp.Compare(h.kind, other.kind); c != 0 {
		return c
	}
	switch h.kind {
	case HostKindIPv4, HostKindIPv6:
		return h.addr.Compare(other.addr)
	case HostKindDNS:
		return cmp.Compare(h.hostname, other.hostname)
	default:
		return 0
	}
}

func (h CanonicalHost) AppendText(b []byte) ([]byte, error) {
	switch h.kind {
	case HostKindIPv4, HostKindIPv6:
		return h.addr.AppendTo(b), nil
	case HostKindDNS:
		return append(b, h.hostname...), nil
	default:
		return nil, ErrInvalidHost
	}
}

func (h CanonicalHost) MarshalText() ([]byte, error) {
	return h.AppendText(nil)
}

func (h *CanonicalHost) UnmarshalText(text []byte) error {
	if h == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseCanonicalHost(string(text))
	if err != nil {
		*h = CanonicalHost{}
		return err
	}
	*h = parsed
	return nil
}

func HasForbiddenTextChar(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

func hasForbiddenHostChar(s string) bool {
	return HasForbiddenTextChar(s)
}

func validateAndFoldRFC1123Hostname(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > maxHostnameLen {
		return "", domi18n.E(domi18n.KeyNetaddrHostnameInvalid, domi18n.BoundStr("value", raw), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyNetaddrReasonLength)))
	}
	if raw[0] == '.' || raw[len(raw)-1] == '.' {
		return "", domi18n.E(domi18n.KeyNetaddrHostnameInvalid, domi18n.BoundStr("value", raw), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyNetaddrReasonEdgeDot)))
	}

	var b strings.Builder
	b.Grow(len(raw))
	lastLabelHasAlpha := false
	labelStart := 0
	lastFoldedStart := 0
	for i := 0; i <= len(raw); i++ {
		if i < len(raw) && raw[i] != '.' {
			continue
		}
		lastFoldedStart = b.Len()
		hasAlpha, err := appendFoldedLabel(&b, raw[labelStart:i], raw)
		if err != nil {
			return "", err
		}
		lastLabelHasAlpha = hasAlpha
		if i < len(raw) {
			b.WriteByte('.')
		}
		labelStart = i + 1
	}
	folded := b.String()
	if !lastLabelHasAlpha || isHexNumericLabel(folded[lastFoldedStart:]) {
		return "", domi18n.E(domi18n.KeyNetaddrHostnameInvalid, domi18n.BoundStr("value", raw), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyNetaddrReasonNumericTLD)))
	}
	return folded, nil
}

// Matches POSIX/WinSock inet_aton hex IPv4 labels (0x[0-9a-f]+) that would otherwise masquerade as DNS labels.
func isHexNumericLabel(foldedLabel string) bool {
	if len(foldedLabel) < 3 || foldedLabel[0] != '0' || foldedLabel[1] != 'x' {
		return false
	}
	for i := 2; i < len(foldedLabel); i++ {
		c := foldedLabel[i]
		isDigit := c >= '0' && c <= '9'
		isHexAlpha := c >= 'a' && c <= 'f'
		if !isDigit && !isHexAlpha {
			return false
		}
	}
	return true
}

func appendFoldedLabel(b *strings.Builder, label, full string) (bool, error) {
	if len(label) == 0 || len(label) > maxHostLabelLen {
		return false, domi18n.E(domi18n.KeyNetaddrHostnameInvalid, domi18n.BoundStr("value", full), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyNetaddrReasonLabelLength)))
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false, domi18n.E(domi18n.KeyNetaddrHostnameInvalid, domi18n.BoundStr("value", full), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyNetaddrReasonEdgeHyphen)))
	}
	hasAlpha := false
	for i := 0; i < len(label); i++ {
		ch := label[i]
		folded, alpha, ok := foldLabelByte(ch)
		if !ok {
			return false, domi18n.E(domi18n.KeyNetaddrHostnameInvalid, domi18n.BoundStr("value", full), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyNetaddrReasonIllegalChar)))
		}
		if alpha {
			hasAlpha = true
		}
		b.WriteByte(folded)
	}
	return hasAlpha, nil
}

func foldLabelByte(c byte) (folded byte, isAlpha, ok bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return c + ('a' - 'A'), true, true
	case c >= 'a' && c <= 'z':
		return c, true, true
	case (c >= '0' && c <= '9') || c == '-':
		return c, false, true
	default:
		return 0, false, false
	}
}
