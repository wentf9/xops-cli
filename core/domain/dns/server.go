package dns

import (
	"encoding"
	"net/netip"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

const (
	maxServerSpecLen = 512
	maxDoHPathLen    = 256
)

var (
	_ encoding.TextAppender    = ServerSpec{}
	_ encoding.TextMarshaler   = ServerSpec{}
	_ encoding.TextUnmarshaler = (*ServerSpec)(nil)
)

// ServerSpec represents a normalized custom DNS server: bare/udp://, tcp://, tls://host[:port][#sni], or https://host[:port][/path].
// Rejects plaintext http://, userinfo, query params, and IPv6 %zone on TLS transports.
//
//xops:opaque
//xops:failclosed
type ServerSpec struct {
	transport TransportKind
	host      netaddr.CanonicalHost
	port      uint16
	sni       string
	path      string
	valid     bool
}

func ParseServerSpec(raw string) (ServerSpec, error) {
	if raw == "" || len(raw) > maxServerSpecLen || netaddr.HasForbiddenTextChar(raw) {
		return ServerSpec{}, invalidServerErr(raw)
	}
	transport, rest, err := parseServerScheme(raw)
	if err != nil {
		return ServerSpec{}, err
	}
	if strings.ContainsRune(rest, '?') {
		return ServerSpec{}, invalidServerErr(raw)
	}
	rest, sni, err := splitAndValidateSNI(rest, transport, raw)
	if err != nil {
		return ServerSpec{}, err
	}
	authority, path, err := splitAndValidateDoHPath(rest, transport, raw)
	if err != nil {
		return ServerSpec{}, err
	}
	if authority == "" || strings.ContainsRune(authority, '@') {
		return ServerSpec{}, invalidServerErr(raw)
	}
	host, port, err := parseServerHostPort(authority, defaultPortForTransport(transport), raw)
	if err != nil {
		return ServerSpec{}, err
	}
	// Reject IPv6 %zone on DoT/DoH to avoid TLS IP SAN mismatch and unescaped '%' breaking RFC 8484 URLs.
	if transport.IsTLS() && host.Zone() != "" {
		return ServerSpec{}, invalidServerErr(raw)
	}
	return ServerSpec{
		transport: transport,
		host:      host,
		port:      port,
		sni:       sni,
		path:      path,
		valid:     true,
	}, nil
}

func parseServerScheme(raw string) (TransportKind, string, error) {
	scheme, rest, hasScheme := strings.Cut(raw, "://")
	if !hasScheme {
		return TransportUDP, raw, nil
	}
	switch netaddr.ToLowerASCII(scheme) {
	case "udp":
		return TransportUDP, rest, nil
	case "tcp":
		return TransportTCP, rest, nil
	case "tls", "dot":
		return TransportDoT, rest, nil
	case "https", "doh":
		return TransportDoH, rest, nil
	default:
		return TransportInvalid, "", invalidServerErr(raw)
	}
}

func splitAndValidateSNI(rest string, transport TransportKind, raw string) (string, string, error) {
	before, frag, hasFrag := strings.Cut(rest, "#")
	if !hasFrag {
		return rest, "", nil
	}
	if transport != TransportDoT || frag == "" || strings.ContainsRune(frag, '#') {
		return "", "", invalidServerErr(raw)
	}
	sniHost, err := netaddr.ParseCanonicalHost(frag)
	if err != nil || !sniHost.IsDNS() {
		return "", "", invalidServerErr(raw)
	}
	return before, sniHost.String(), nil
}

func splitAndValidateDoHPath(rest string, transport TransportKind, raw string) (string, string, error) {
	slashIdx := strings.IndexByte(rest, '/')
	if slashIdx < 0 {
		if transport == TransportDoH {
			return rest, DefaultDoHPath, nil
		}
		return rest, "", nil
	}
	if transport != TransportDoH {
		return "", "", invalidServerErr(raw)
	}
	authority, path := rest[:slashIdx], rest[slashIdx:]
	if err := validateDoHPath(path, raw); err != nil {
		return "", "", err
	}
	return authority, path, nil
}

func validateDoHPath(path, raw string) error {
	if len(path) == 0 || len(path) > maxDoHPathLen || path[0] != '/' || netaddr.HasForbiddenTextChar(path) {
		return invalidServerErr(raw)
	}
	for seg := range strings.SplitSeq(path[1:], "/") {
		if !isValidDoHPathSegment(seg) {
			return invalidServerErr(raw)
		}
	}
	return nil
}

func isValidDoHPathSegment(seg string) bool {
	if netaddr.HasForbiddenTextChar(seg) || seg == "." || seg == ".." || strings.ContainsAny(seg, "/\\?#") {
		return false
	}
	if !strings.ContainsRune(seg, '%') {
		return true
	}
	decoded, ok := decodePercentSegment(seg)
	if !ok || netaddr.HasForbiddenTextChar(decoded) || decoded == "." || decoded == ".." {
		return false
	}
	return !strings.ContainsAny(decoded, "/\\?#")
}

func decodePercentSegment(seg string) (string, bool) {
	buf := make([]byte, 0, len(seg))
	for i := 0; i < len(seg); i++ {
		if seg[i] != '%' {
			buf = append(buf, seg[i])
			continue
		}
		if i+2 >= len(seg) {
			return "", false
		}
		hi, ok1 := fromHexByte(seg[i+1])
		lo, ok2 := fromHexByte(seg[i+2])
		if !ok1 || !ok2 {
			return "", false
		}
		buf = append(buf, (hi<<4)|lo)
		i += 2
	}
	decoded := string(buf)
	if netaddr.HasForbiddenTextChar(decoded) {
		return "", false
	}
	return decoded, true
}

func fromHexByte(c byte) (byte, bool) {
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

func parseServerHostPort(authority string, defaultPort uint16, raw string) (netaddr.CanonicalHost, uint16, error) {
	if !strings.HasPrefix(authority, "[") && strings.Count(authority, ":") >= 2 {
		if ch, err := netaddr.ParseCanonicalHost(authority); err == nil && ch.IsIPv6() {
			return ch, defaultPort, nil
		}
		return algebraic.Zero[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
	}
	if strings.HasPrefix(authority, "[") {
		return parseBracketedServerHostPort(authority, defaultPort, raw)
	}
	if hostStr, portStr, hasColon := strings.Cut(authority, ":"); hasColon {
		port, err := netaddr.ParsePort(portStr)
		if err != nil {
			return algebraic.Zero[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
		}
		ch, err := netaddr.ParseCanonicalHost(hostStr)
		if err != nil {
			return algebraic.Zero[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
		}
		return ch, port, nil
	}
	ch, err := netaddr.ParseCanonicalHost(authority)
	if err != nil {
		return algebraic.Zero[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
	}
	return ch, defaultPort, nil
}

func parseBracketedServerHostPort(authority string, defaultPort uint16, raw string) (netaddr.CanonicalHost, uint16, error) {
	closeIdx := strings.IndexByte(authority, ']')
	if closeIdx <= 1 {
		return algebraic.Zero[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
	}
	hostStr := authority[1:closeIdx]
	tail := authority[closeIdx+1:]
	ch, err := netaddr.ParseCanonicalHost(hostStr)
	if err != nil || !ch.IsIPv6() {
		return algebraic.Zero[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
	}
	if tail == "" {
		return ch, defaultPort, nil
	}
	if !strings.HasPrefix(tail, ":") {
		return algebraic.Zero[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
	}
	port, err := netaddr.ParsePort(tail[1:])
	if err != nil {
		return algebraic.Zero[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
	}
	return ch, port, nil
}

func defaultPortForTransport(t TransportKind) uint16 {
	switch t {
	case TransportDoT:
		return DefaultPortDoT
	case TransportDoH:
		return DefaultPortDoH
	default:
		return DefaultPortUDPOrTCP
	}
}

func invalidServerErr(raw string) error {
	return domi18n.EF(ErrInvalidServer, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "dns_server"), domi18n.BoundStr("value", raw))
}

func (s ServerSpec) IsValid() bool {
	return s.valid && s.transport.IsValid() && s.host.IsValid() && s.port != 0
}
func (s ServerSpec) IsZero() bool { return !s.IsValid() }
func (s ServerSpec) Transport() TransportKind {
	if !s.IsValid() {
		return TransportInvalid
	}
	return s.transport
}
func (s ServerSpec) Host() netaddr.CanonicalHost {
	return algebraic.OrZero(s.IsValid(), s.host)
}
func (s ServerSpec) Port() uint16 { return algebraic.OrZero(s.IsValid(), s.port) }
func (s ServerSpec) SNI() string  { return algebraic.OrZero(s.IsValid(), s.sni) }
func (s ServerSpec) Path() string { return algebraic.OrZero(s.IsValid(), s.path) }
func (s ServerSpec) IsTLS() bool  { return s.IsValid() && s.transport.IsTLS() }

func (s ServerSpec) IsLoopbackIP() bool {
	if !s.IsValid() || !s.host.IsIP() {
		return false
	}
	addr, ok := s.host.Addr()
	return ok && addr.IsLoopback()
}

func (s ServerSpec) Addr() (netip.Addr, bool) {
	if !s.IsValid() {
		return netip.Addr{}, false
	}
	return s.host.Addr()
}

func (s ServerSpec) DialAddress() string {
	if !s.IsValid() {
		return ""
	}
	if s.host.IsIPv6() {
		return "[" + s.host.String() + "]:" + strconv.Itoa(int(s.port))
	}
	return s.host.String() + ":" + strconv.Itoa(int(s.port))
}

func (s ServerSpec) TLSServerName() string {
	if !s.IsValid() {
		return ""
	}
	if s.sni != "" {
		return s.sni
	}
	return s.host.String()
}

func (s ServerSpec) DoHURL() string {
	if !s.IsValid() || s.transport != TransportDoH {
		return ""
	}
	hostPart := s.host.String()
	if s.host.IsIPv6() {
		hostPart = "[" + hostPart + "]"
	}
	if s.port != DefaultPortDoH {
		hostPart += ":" + strconv.Itoa(int(s.port))
	}
	return "https://" + hostPart + s.path
}

func (s ServerSpec) String() string {
	if !s.IsValid() {
		return ""
	}
	switch s.transport {
	case TransportUDP:
		return s.DialAddress()
	case TransportTCP:
		return "tcp://" + s.DialAddress()
	case TransportDoT:
		base := "tls://" + s.DialAddress()
		if s.sni != "" {
			return base + "#" + s.sni
		}
		return base
	case TransportDoH:
		return s.DoHURL()
	default:
		return ""
	}
}

func (s ServerSpec) Equal(o ServerSpec) bool {
	return s.IsValid() && o.IsValid() &&
		s.transport == o.transport &&
		s.host.Equal(o.host) &&
		s.port == o.port &&
		s.sni == o.sni &&
		s.path == o.path
}

func (s ServerSpec) AppendText(b []byte) ([]byte, error) {
	if !s.IsValid() {
		return nil, domi18n.EF(ErrInvalidServer, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dns_server"))
	}
	return append(b, s.String()...), nil
}
func (s ServerSpec) MarshalText() ([]byte, error) { return s.AppendText(nil) }
func (s *ServerSpec) UnmarshalText(t []byte) error {
	if s == nil {
		return ErrNilReceiver
	}
	v, err := ParseServerSpec(string(t))
	if err != nil {
		return err
	}
	*s = v
	return nil
}
