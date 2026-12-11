package netaddr

import (
	"encoding"
	"net/netip"
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var (
	_ encoding.TextAppender    = Endpoint{}
	_ encoding.TextMarshaler   = Endpoint{}
	_ encoding.TextUnmarshaler = (*Endpoint)(nil)
)

//xops:opaque
//xops:failclosed
type Endpoint struct {
	addr HostPort
}

func NewEndpoint(host CanonicalHost, port uint16) (Endpoint, error) {
	hp, err := NewHostPort(host, port)
	if err != nil {
		return Endpoint{}, domi18n.WrapSentinel(ErrInvalidEndpoint, err)
	}
	return Endpoint{addr: hp}, nil
}

func NewDefaultEndpoint(host CanonicalHost) (Endpoint, error) {
	return NewEndpoint(host, DefaultSSHPort)
}

func NewEndpointFromHostPort(hp HostPort) (Endpoint, error) {
	if !hp.IsValid() {
		return Endpoint{}, domi18n.WrapSentinel(ErrInvalidEndpoint, ErrInvalidHostPort)
	}
	return Endpoint{addr: hp}, nil
}

func ParseEndpoint(raw string) (Endpoint, error) {
	if raw == "" {
		return Endpoint{}, domi18n.EF(ErrInvalidEndpoint, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "endpoint"))
	}
	if hasForbiddenHostChar(raw) {
		return Endpoint{}, domi18n.EF(ErrInvalidEndpoint, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "endpoint"))
	}
	if raw[0] == '[' {
		return parseBracketedEndpoint(raw)
	}
	if strings.ContainsAny(raw, "[]") {
		return Endpoint{}, domi18n.EF(ErrInvalidEndpoint, domi18n.KeyNetaddrBracketsMalformed, domi18n.BoundStr("value", raw))
	}
	return parseUnbracketedEndpoint(raw)
}

func parseBracketedEndpoint(raw string) (Endpoint, error) {
	closeIdx := strings.IndexByte(raw, ']')
	if closeIdx < 2 {
		return Endpoint{}, domi18n.EF(ErrInvalidEndpoint, domi18n.KeyNetaddrBracketsMalformed, domi18n.BoundStr("value", raw))
	}
	hostPart := raw[:closeIdx+1]
	rest := raw[closeIdx+1:]
	if rest == "" {
		host, err := ParseCanonicalHost(hostPart)
		if err != nil {
			return Endpoint{}, domi18n.WrapSentinel(ErrInvalidEndpoint, err)
		}
		return NewDefaultEndpoint(host)
	}
	if rest[0] != ':' {
		return Endpoint{}, domi18n.EF(ErrInvalidEndpoint, domi18n.KeyNetaddrBracketsMalformed, domi18n.BoundStr("value", raw))
	}
	hp, err := buildHostPort(hostPart, rest[1:])
	if err != nil {
		return Endpoint{}, domi18n.WrapSentinel(ErrInvalidEndpoint, err)
	}
	return Endpoint{addr: hp}, nil
}

func parseUnbracketedEndpoint(raw string) (Endpoint, error) {
	switch strings.Count(raw, ":") {
	case 0:
		host, err := ParseCanonicalHost(raw)
		if err != nil {
			return Endpoint{}, domi18n.WrapSentinel(ErrInvalidEndpoint, err)
		}
		return NewDefaultEndpoint(host)
	case 1:
		hostPart, portPart, _ := strings.Cut(raw, ":")
		hp, err := buildHostPort(hostPart, portPart)
		if err != nil {
			return Endpoint{}, domi18n.WrapSentinel(ErrInvalidEndpoint, err)
		}
		return Endpoint{addr: hp}, nil
	default:
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.Is6() {
			return Endpoint{}, domi18n.EF(ErrInvalidEndpoint, domi18n.KeyNetaddrHostPortFormat, domi18n.BoundStr("value", raw))
		}
		host, err := CanonicalHostFromAddr(addr)
		if err != nil {
			return Endpoint{}, domi18n.WrapSentinel(ErrInvalidEndpoint, err)
		}
		return NewDefaultEndpoint(host)
	}
}

func (e Endpoint) IsValid() bool {
	return e.addr.IsValid()
}

func (e Endpoint) IsZero() bool {
	return !e.addr.IsValid()
}

func (e Endpoint) Host() CanonicalHost {
	return e.addr.Host()
}

func (e Endpoint) Port() uint16 {
	return e.addr.Port()
}

func (e Endpoint) HostPort() HostPort {
	return e.addr
}

func (e Endpoint) WithPort(port uint16) (Endpoint, error) {
	if !e.IsValid() {
		return Endpoint{}, domi18n.EF(ErrInvalidEndpoint, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "endpoint"))
	}
	return NewEndpoint(e.addr.Host(), port)
}

func (e Endpoint) String() string {
	return e.addr.String()
}

func (e Endpoint) KnownHostsKey() string {
	if !e.IsValid() {
		return ""
	}
	hostStr := e.addr.Host().String()
	if e.addr.Port() == DefaultSSHPort {
		return hostStr
	}
	return "[" + hostStr + "]:" + strconv.FormatUint(uint64(e.addr.Port()), 10)
}

func (e Endpoint) Equal(other Endpoint) bool {
	return e.addr.Equal(other.addr)
}

func (e Endpoint) HostEqual(other Endpoint) bool {
	if !e.IsValid() || !other.IsValid() {
		return false
	}
	return e.addr.Host().Equal(other.addr.Host())
}

func (e Endpoint) Compare(other Endpoint) int {
	return e.addr.Compare(other.addr)
}

func (e Endpoint) AppendText(b []byte) ([]byte, error) {
	if !e.IsValid() {
		return nil, ErrInvalidEndpoint
	}
	return e.addr.AppendText(b)
}

func (e Endpoint) MarshalText() ([]byte, error) {
	return e.AppendText(nil)
}

func (e *Endpoint) UnmarshalText(text []byte) error {
	if e == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseEndpoint(string(text))
	if err != nil {
		*e = Endpoint{}
		return err
	}
	*e = parsed
	return nil
}
