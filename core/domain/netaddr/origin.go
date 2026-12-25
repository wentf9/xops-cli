package netaddr

import (
	"net/netip"
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func ParseHTTPOrigin(raw string) (origin, authority string, err error) {
	if raw == "" {
		return "", "", domi18n.EF(ErrInvalidHost, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "public_url"))
	}
	if strings.ContainsAny(raw, "*\\?#@") || HasForbiddenTextChar(raw) {
		return "", "", invalidOriginErr(raw)
	}
	scheme, rest, ok := cutHTTPOriginScheme(raw)
	if !ok {
		return "", "", invalidOriginErr(raw)
	}
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" || strings.ContainsRune(rest, '/') || strings.HasSuffix(rest, ":") {
		return "", "", invalidOriginErr(raw)
	}
	hostPart, portPart, ok := splitOriginAuthority(rest)
	if !ok {
		return "", "", invalidOriginErr(raw)
	}
	ch, port, err := parseOriginHostPort(hostPart, portPart, raw)
	if err != nil {
		return "", "", err
	}
	authority = formatCanonicalOriginAuthority(scheme, ch, port)
	return scheme + "://" + authority, authority, nil
}

func ValidateHTTPOriginURL(raw string) error {
	_, _, err := ParseHTTPOrigin(raw)
	return err
}

func ValidateListenAddr(raw string) error {
	if raw == "" {
		return domi18n.EF(ErrInvalidHostPort, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "listen_addr"))
	}
	if HasForbiddenTextChar(raw) {
		return domi18n.EF(ErrInvalidHostPort, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "listen_addr"))
	}
	idx := strings.LastIndexByte(raw, ':')
	if idx < 0 {
		return domi18n.EF(ErrInvalidHostPort, domi18n.KeyNetaddrHostPortFormat, domi18n.BoundStr("value", raw))
	}
	if err := validateListenPort(raw[idx+1:], raw); err != nil {
		return err
	}
	hostPart := raw[:idx]
	if hostPart == "" {
		return nil
	}
	if _, err := parseStrictAuthorityHost(hostPart); err != nil {
		return domi18n.EF(ErrInvalidHostPort, domi18n.KeyNetaddrHostPortFormat, domi18n.BoundStr("value", raw))
	}
	return nil
}

func IsLoopbackAddr(addr netip.Addr) bool {
	return addr.IsValid() && addr.Zone() == "" && addr.Unmap().IsLoopback()
}

// EqualFoldASCII reports whether a and b are equal under strict ASCII case-folding ('A'..'Z' <-> 'a'..'z').
// Unlike strings.EqualFold, non-ASCII code points (e.g. U+017F 'ſ', U+212A 'K') never fold to ASCII letters.
func EqualFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lowerASCIIByte(a[i]) != lowerASCIIByte(b[i]) {
			return false
		}
	}
	return true
}

// ToLowerASCII lowercases only ASCII bytes 'A'..'Z', leaving all other bytes (including UTF-8 sequences) untouched.
// Unlike strings.ToLower, non-ASCII code points (e.g. U+0130 'İ', U+212A 'K') never fold into ASCII letters.
func ToLowerASCII(s string) string {
	for i := range len(s) {
		if s[i] >= 'A' && s[i] <= 'Z' {
			buf := []byte(s)
			for j := i; j < len(buf); j++ {
				buf[j] = lowerASCIIByte(buf[j])
			}
			return string(buf)
		}
	}
	return s
}

func lowerASCIIByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func ValidateLoopbackBindHost(host string) error {
	if !IsLoopbackBindHost(host) {
		return domi18n.EF(ErrInvalidHost, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "bind_host"), domi18n.BoundStr("value", host))
	}
	return nil
}

func IsLoopbackBindHost(host string) bool {
	if host == "" || HasForbiddenTextChar(host) {
		return false
	}
	if EqualFoldASCII(host, "localhost") {
		return true
	}
	raw, wantV6 := host, false
	if strings.HasPrefix(raw, "[") || strings.HasSuffix(raw, "]") {
		if len(raw) < 3 || raw[0] != '[' || raw[len(raw)-1] != ']' {
			return false
		}
		raw, wantV6 = raw[1:len(raw)-1], true
	}
	addr, ok := parsePureNoZoneIP(raw)
	return ok && (!wantV6 || addr.Is6()) && IsLoopbackAddr(addr)
}

func invalidOriginErr(raw string) error {
	return domi18n.EF(ErrInvalidHost, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "public_url"), domi18n.BoundStr("value", raw))
}

func cutHTTPOriginScheme(raw string) (scheme, rest string, ok bool) {
	if len(raw) >= 8 && EqualFoldASCII(raw[:8], "https://") {
		return "https", raw[8:], true
	}
	if len(raw) >= 7 && EqualFoldASCII(raw[:7], "http://") {
		return "http", raw[7:], true
	}
	return "", "", false
}

func splitOriginAuthority(authority string) (host, port string, ok bool) {
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end <= 1 {
			return "", "", false
		}
		host, rest := authority[:end+1], authority[end+1:]
		if rest == "" {
			return host, "", true
		}
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		return host, rest[1:], true
	}
	if h, p, hasColon := strings.Cut(authority, ":"); hasColon {
		if strings.ContainsRune(p, ':') {
			return "", "", false
		}
		return h, p, true
	}
	return authority, "", true
}

func parseOriginHostPort(hostPart, portPart, raw string) (CanonicalHost, uint16, error) {
	ch, err := parseStrictAuthorityHost(hostPart)
	if err != nil || ch.Zone() != "" {
		return CanonicalHost{}, 0, invalidOriginErr(raw)
	}
	if portPart == "" {
		return ch, 0, nil
	}
	port, err := ParsePort(portPart)
	if err != nil {
		return CanonicalHost{}, 0, invalidOriginErr(raw)
	}
	return ch, port, nil
}

func parseStrictAuthorityHost(hostPart string) (CanonicalHost, error) {
	if hostPart == "" {
		return CanonicalHost{}, ErrInvalidHost
	}
	if strings.HasPrefix(hostPart, "[") {
		if !strings.HasSuffix(hostPart, "]") {
			return CanonicalHost{}, ErrInvalidHost
		}
		ch, err := ParseCanonicalHost(hostPart)
		if err != nil || !ch.IsIPv6() {
			return CanonicalHost{}, ErrInvalidHost
		}
		return ch, nil
	}
	if strings.ContainsAny(hostPart, ":[]") {
		return CanonicalHost{}, ErrInvalidHost
	}
	return ParseCanonicalHost(hostPart)
}

func formatCanonicalOriginAuthority(scheme string, ch CanonicalHost, port uint16) string {
	host := ch.Bracketed()
	if port == 0 || (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return host
	}
	return host + ":" + strconv.FormatUint(uint64(port), 10)
}

func validateListenPort(portPart, raw string) error {
	if portPart == "0" {
		return nil
	}
	if _, err := ParsePort(portPart); err != nil {
		return domi18n.EF(ErrInvalidHostPort, domi18n.KeyNetaddrHostPortFormat, domi18n.BoundStr("value", raw))
	}
	return nil
}

// maxNoZoneIPLen is the maximum byte length of any valid no-zone IPv4 or IPv6 literal
// ("0000:0000:0000:0000:0000:ffff:255.255.255.255" = 45 bytes), bounding parsePureIPv6 allocations to O(1).
const maxNoZoneIPLen = 45

func parsePureNoZoneIP(raw string) (netip.Addr, bool) {
	if raw == "" || len(raw) > maxNoZoneIPLen || strings.ContainsRune(raw, '%') {
		return netip.Addr{}, false
	}
	if strings.ContainsRune(raw, ':') {
		return parsePureIPv6(raw)
	}
	b4, ok := parsePureIPv4(raw)
	if !ok {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4(b4), true
}

func parsePureIPv4(raw string) ([4]byte, bool) {
	var out [4]byte
	rem := raw
	for i := range 4 {
		seg := rem
		if i < 3 {
			var found bool
			seg, rem, found = strings.Cut(rem, ".")
			if !found {
				return out, false
			}
		}
		v, ok := parseStrictDecByte(seg)
		if !ok {
			return out, false
		}
		out[i] = v
	}
	return out, true
}

func parseStrictDecByte(seg string) (byte, bool) {
	if len(seg) == 0 || len(seg) > 3 || (len(seg) > 1 && seg[0] == '0') {
		return 0, false
	}
	var v int
	for i := range len(seg) {
		if seg[i] < '0' || seg[i] > '9' {
			return 0, false
		}
		v = v*10 + int(seg[i]-'0')
	}
	if v > 255 {
		return 0, false
	}
	return byte(v), true
}

func parsePureIPv6(raw string) (netip.Addr, bool) {
	left, right, hasElide := strings.Cut(raw, "::")
	if hasElide && strings.Contains(right, "::") {
		return netip.Addr{}, false
	}
	leftWords, ok := parseIPv6Half(left, !hasElide)
	if !ok {
		return netip.Addr{}, false
	}
	rightWords, ok := parseIPv6Half(right, true)
	if !ok {
		return netip.Addr{}, false
	}
	total := len(leftWords) + len(rightWords)
	if (!hasElide && total != 8) || (hasElide && total >= 8) {
		return netip.Addr{}, false
	}
	var b16 [16]byte
	for i, w := range leftWords {
		b16[2*i], b16[2*i+1] = byte(w>>8), byte(w)
	}
	off := 8 - len(rightWords)
	for i, w := range rightWords {
		idx := off + i
		b16[2*idx], b16[2*idx+1] = byte(w>>8), byte(w)
	}
	return netip.AddrFrom16(b16), true
}

func parseIPv6Half(part string, allowV4Tail bool) ([]uint16, bool) {
	if part == "" {
		return nil, true
	}
	var words []uint16
	segs := strings.Split(part, ":")
	for i, seg := range segs {
		if allowV4Tail && i == len(segs)-1 && strings.ContainsRune(seg, '.') {
			b4, ok := parsePureIPv4(seg)
			if !ok {
				return nil, false
			}
			words = append(words, uint16(b4[0])<<8|uint16(b4[1]), uint16(b4[2])<<8|uint16(b4[3]))
			continue
		}
		w, ok := parseHexU16(seg)
		if !ok {
			return nil, false
		}
		words = append(words, w)
	}
	return words, true
}

func parseHexU16(seg string) (uint16, bool) {
	if len(seg) == 0 || len(seg) > 4 {
		return 0, false
	}
	var v uint16
	for i := range len(seg) {
		d, ok := hexNibble(seg[i])
		if !ok {
			return 0, false
		}
		v = v<<4 | uint16(d)
	}
	return v, true
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}
