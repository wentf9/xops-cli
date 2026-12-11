package netaddr

import (
	"cmp"
	"encoding"
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var (
	_ encoding.TextAppender    = HostPort{}
	_ encoding.TextMarshaler   = HostPort{}
	_ encoding.TextUnmarshaler = (*HostPort)(nil)
)

// HostPort requires an explicit port [1, 65535] with no protocol default (unlike Endpoint, which defaults to SSH port 22).
//
//xops:opaque
//xops:failclosed
type HostPort struct {
	host CanonicalHost
	port uint16
}

func NewHostPort(host CanonicalHost, port uint16) (HostPort, error) {
	if !host.IsValid() {
		return HostPort{}, domi18n.WrapSentinel(ErrInvalidHostPort, ErrInvalidHost)
	}
	if port == 0 {
		return HostPort{}, domi18n.WrapS(
			ErrInvalidHostPort,
			ErrInvalidPort,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "port"),
			domi18n.Int("value", int(port)),
			domi18n.Int("min", 1),
			domi18n.Int("max", 65535),
		)
	}
	return HostPort{host: host, port: port}, nil
}

func ParseHostPort(raw string) (HostPort, error) {
	if raw == "" {
		return HostPort{}, domi18n.EF(ErrInvalidHostPort, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "address"))
	}
	if hasForbiddenHostChar(raw) {
		return HostPort{}, domi18n.EF(ErrInvalidHostPort, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "address"))
	}
	if raw[0] == '[' {
		return parseBracketedHostPort(raw)
	}
	if strings.ContainsAny(raw, "[]") {
		return HostPort{}, domi18n.EF(ErrInvalidHostPort, domi18n.KeyNetaddrBracketsMalformed, domi18n.BoundStr("value", raw))
	}
	if strings.Count(raw, ":") != 1 {
		return HostPort{}, domi18n.EF(ErrInvalidHostPort, domi18n.KeyNetaddrHostPortFormat, domi18n.BoundStr("value", raw))
	}
	hostPart, portPart, _ := strings.Cut(raw, ":")
	return buildHostPort(hostPart, portPart)
}

func parseBracketedHostPort(raw string) (HostPort, error) {
	closeIdx := strings.IndexByte(raw, ']')
	if closeIdx < 2 {
		return HostPort{}, domi18n.EF(ErrInvalidHostPort, domi18n.KeyNetaddrBracketsMalformed, domi18n.BoundStr("value", raw))
	}
	hostPart := raw[:closeIdx+1]
	rest := raw[closeIdx+1:]
	if len(rest) < 2 || rest[0] != ':' {
		return HostPort{}, domi18n.EF(ErrInvalidHostPort, domi18n.KeyNetaddrHostPortFormat, domi18n.BoundStr("value", raw))
	}
	return buildHostPort(hostPart, rest[1:])
}

func buildHostPort(hostPart, portPart string) (HostPort, error) {
	host, err := ParseCanonicalHost(hostPart)
	if err != nil {
		return HostPort{}, domi18n.WrapSentinel(ErrInvalidHostPort, err)
	}
	port, err := ParsePort(portPart)
	if err != nil {
		return HostPort{}, domi18n.WrapSentinel(ErrInvalidHostPort, err)
	}
	return HostPort{host: host, port: port}, nil
}

func ParsePort(raw string) (uint16, error) {
	if raw == "" {
		return 0, domi18n.EF(ErrInvalidPort, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "port"))
	}
	if raw[0] == '0' {
		return 0, domi18n.EF(ErrInvalidPort, domi18n.KeyNetaddrPortFormat, domi18n.BoundStr("value", raw))
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, domi18n.EF(ErrInvalidPort, domi18n.KeyNetaddrPortFormat, domi18n.BoundStr("value", raw))
		}
	}
	v, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || v == 0 {
		return 0, domi18n.EF(ErrInvalidPort, domi18n.KeyNetaddrPortFormat, domi18n.BoundStr("value", raw))
	}
	return uint16(v), nil
}

func (hp HostPort) IsValid() bool {
	return hp.host.IsValid() && hp.port != 0
}

func (hp HostPort) IsZero() bool {
	return !hp.IsValid()
}

func (hp HostPort) Host() CanonicalHost {
	return hp.host
}

func (hp HostPort) Port() uint16 {
	if !hp.IsValid() {
		return 0
	}
	return hp.port
}

func (hp HostPort) String() string {
	if !hp.IsValid() {
		return ""
	}
	return hp.host.Bracketed() + ":" + strconv.FormatUint(uint64(hp.port), 10)
}

func (hp HostPort) Equal(other HostPort) bool {
	if !hp.IsValid() || !other.IsValid() {
		return false
	}
	return hp.port == other.port && hp.host.Equal(other.host)
}

func (hp HostPort) Compare(other HostPort) int {
	if !hp.IsValid() && !other.IsValid() {
		return 0
	}
	if !hp.IsValid() {
		return -1
	}
	if !other.IsValid() {
		return 1
	}
	if c := hp.host.Compare(other.host); c != 0 {
		return c
	}
	return cmp.Compare(hp.port, other.port)
}

func (hp HostPort) AppendText(b []byte) ([]byte, error) {
	if !hp.IsValid() {
		return nil, ErrInvalidHostPort
	}
	var err error
	if hp.host.IsIPv6() {
		b = append(b, '[')
		b, err = hp.host.AppendText(b)
		if err != nil {
			return nil, err
		}
		b = append(b, ']')
	} else {
		b, err = hp.host.AppendText(b)
		if err != nil {
			return nil, err
		}
	}
	b = append(b, ':')
	return strconv.AppendUint(b, uint64(hp.port), 10), nil
}

func (hp HostPort) MarshalText() ([]byte, error) {
	return hp.AppendText(nil)
}

func (hp *HostPort) UnmarshalText(text []byte) error {
	if hp == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseHostPort(string(text))
	if err != nil {
		*hp = HostPort{}
		return err
	}
	*hp = parsed
	return nil
}
