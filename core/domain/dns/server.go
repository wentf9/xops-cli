package dns

import (
	"encoding"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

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

// ServerSpec 表示经过严格校验与规范化的自定义 DNS 服务器规格（UDP / TCP / DoT / DoH）；零值恒无效。
//
// 支持格式：
//   - 标准 UDP（默认端口 53）："10.0.0.53"、"10.0.0.53:5353"、"[fd00::53]:53"、"udp://10.0.0.53:53"
//   - 显式 TCP（默认端口 53）："tcp://10.0.0.53:53"、"tcp://[fd00::53]:5353"
//   - DNS-over-TLS（默认端口 853）："tls://1.1.1.1:853"、"tls://1.1.1.1:853#cloudflare-dns.com"、"tls://dns.google"
//   - DNS-over-HTTPS（默认端口 443，默认路径 /dns-query）："https://dns.quad9.net/dns-query"、"https://1.1.1.1/dns-query"
//
// 安全不变量：
//   - 严禁明文 http://、userinfo@ 凭据、查询参数 ?、空白与控制字符；
//   - DoT/DoH 严禁携带 IPv6 %zone 区段标识（防 TLS SNI/IP SAN 校验失配与无效 DoH URL）；
//   - #sni 仅允许用于 tls://，且必须为合法 DNS 域名（禁空、禁 IP、禁通配符）；
//   - 路径仅允许用于 https://，必须以 '/' 开头，严格校验 %XX 转义并禁止原始或解码后的 ".." 段及转义分隔/控制字符。
//
//xops:opaque
//xops:failclosed
type ServerSpec struct {
	transport TransportKind
	host      netaddr.CanonicalHost
	port      uint16
	sni       string // 仅 DoT 可选自定义 TLS SNI 域名
	path      string // 仅 DoH 规范路径（如 "/dns-query"）
	valid     bool
}

// ParseServerSpec 解析并规范化单条自定义 DNS 服务器规格。
func ParseServerSpec(raw string) (ServerSpec, error) {
	if raw == "" || len(raw) > maxServerSpecLen || hasWhitespaceOrControl(raw) {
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
	// DoT/DoH 禁止携带 IPv6 %zone 区段标识（防 TLS IP SAN 失配及未转义 % 破坏 RFC 8484 URL）。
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
	switch strings.ToLower(scheme) {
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
	if len(path) == 0 || len(path) > maxDoHPathLen || path[0] != '/' {
		return invalidServerErr(raw)
	}
	for seg := range strings.SplitSeq(path[1:], "/") {
		if !isValidDoHPathSegment(seg) {
			return invalidServerErr(raw)
		}
	}
	return nil
}

// isValidDoHPathSegment 校验单段 DoH 路径：拒绝原始或百分号解码后的 ".." 穿越段、非法 %XX 转义及转义后的分隔/控制字符。
func isValidDoHPathSegment(seg string) bool {
	if seg == ".." || strings.ContainsAny(seg, "\\?#") {
		return false
	}
	if !strings.ContainsRune(seg, '%') {
		return true
	}
	decoded, ok := decodePercentSegment(seg)
	if !ok || decoded == ".." {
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
		v := (hi << 4) | lo
		if v < 0x20 || v == 0x7f {
			return "", false
		}
		buf = append(buf, v)
		i += 2
	}
	return string(buf), true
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
	// 裸 IPv6（无括号，如 "2001:4860:4860::8888" 或 "::1"）直接解析为默认端口。
	if !strings.HasPrefix(authority, "[") && strings.Count(authority, ":") >= 2 {
		if ch, err := netaddr.ParseCanonicalHost(authority); err == nil && ch.IsIPv6() {
			return ch, defaultPort, nil
		}
		return zeroVal[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
	}
	if strings.HasPrefix(authority, "[") {
		return parseBracketedServerHostPort(authority, defaultPort, raw)
	}
	if hostStr, portStr, hasColon := strings.Cut(authority, ":"); hasColon {
		port, err := parseStrictPort(portStr, raw)
		if err != nil {
			return zeroVal[netaddr.CanonicalHost](), 0, err
		}
		ch, err := netaddr.ParseCanonicalHost(hostStr)
		if err != nil {
			return zeroVal[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
		}
		return ch, port, nil
	}
	ch, err := netaddr.ParseCanonicalHost(authority)
	if err != nil {
		return zeroVal[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
	}
	return ch, defaultPort, nil
}

func parseBracketedServerHostPort(authority string, defaultPort uint16, raw string) (netaddr.CanonicalHost, uint16, error) {
	closeIdx := strings.IndexByte(authority, ']')
	if closeIdx <= 1 {
		return zeroVal[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
	}
	hostStr := authority[1:closeIdx]
	tail := authority[closeIdx+1:]
	ch, err := netaddr.ParseCanonicalHost(hostStr)
	if err != nil || !ch.IsIPv6() {
		return zeroVal[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
	}
	if tail == "" {
		return ch, defaultPort, nil
	}
	if !strings.HasPrefix(tail, ":") {
		return zeroVal[netaddr.CanonicalHost](), 0, invalidServerErr(raw)
	}
	port, err := parseStrictPort(tail[1:], raw)
	if err != nil {
		return zeroVal[netaddr.CanonicalHost](), 0, err
	}
	return ch, port, nil
}

func parseStrictPort(portStr, raw string) (uint16, error) {
	if portStr == "" || len(portStr) > 5 {
		return 0, invalidServerErr(raw)
	}
	for i := range len(portStr) {
		if portStr[i] < '0' || portStr[i] > '9' {
			return 0, invalidServerErr(raw)
		}
	}
	v, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || v == 0 {
		return 0, invalidServerErr(raw)
	}
	return uint16(v), nil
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

func hasWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func invalidServerErr(raw string) error {
	return domi18n.EF(ErrInvalidServer, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "dns_server"), domi18n.BoundStr("value", raw))
}

// IsValid 报告 ServerSpec 是否经过合法构造。
func (s ServerSpec) IsValid() bool {
	return s.valid && s.transport.IsValid() && s.host.IsValid() && s.port != 0
}
func (s ServerSpec) IsZero() bool { return !s.IsValid() }
func (s ServerSpec) Transport() TransportKind {
	return pickIf(s.IsValid(), s.transport, TransportInvalid)
}
func (s ServerSpec) Host() netaddr.CanonicalHost {
	return pickIf(s.IsValid(), s.host, zeroVal[netaddr.CanonicalHost]())
}
func (s ServerSpec) Port() uint16 { return pickIf(s.IsValid(), s.port, 0) }
func (s ServerSpec) SNI() string  { return pickIf(s.IsValid(), s.sni, "") }
func (s ServerSpec) Path() string { return pickIf(s.IsValid(), s.path, "") }
func (s ServerSpec) IsTLS() bool  { return s.IsValid() && s.transport.IsTLS() }

// IsLoopbackIP 报告服务器主机是否为环回 IP 字面量（127.0.0.0/8 或 ::1，供 trust_ad 传输门控判定）。
func (s ServerSpec) IsLoopbackIP() bool {
	if !s.IsValid() || !s.host.IsIP() {
		return false
	}
	addr, ok := s.host.Addr()
	return ok && addr.IsLoopback()
}

// Addr 若服务器主机为 IP 字面量则返回其 netip.Addr。
func (s ServerSpec) Addr() (netip.Addr, bool) {
	if !s.IsValid() {
		return netip.Addr{}, false
	}
	return s.host.Addr()
}

// DialAddress 返回规范化的 host:port（IPv6 带方括号），供底层 UDP/TCP/TLS 拨号使用。
func (s ServerSpec) DialAddress() string {
	if !s.IsValid() {
		return ""
	}
	if s.host.IsIPv6() {
		return "[" + s.host.String() + "]:" + strconv.Itoa(int(s.port))
	}
	return s.host.String() + ":" + strconv.Itoa(int(s.port))
}

// TLSServerName 返回 DoT/DoH 校验用的规范 ServerName（优先显式 #sni，否则回退服务器主机名/IP）。
func (s ServerSpec) TLSServerName() string {
	if !s.IsValid() {
		return ""
	}
	if s.sni != "" {
		return s.sni
	}
	return s.host.String()
}

// DoHURL 返回 DoH 服务器的规范 https:// 请求地址；非 DoH 或无效规格返回空串。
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

// String 返回确定性规范化文本表示（可直接往返 ParseServerSpec）。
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

// Equal 执行值语义相等判定；任一无效恒返回 false。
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
