package x11

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

//xops:failclosed
type DisplayKind uint8

const (
	DisplayKindInvalid DisplayKind = iota
	DisplayKindUnixLocal
	DisplayKindUnixPath
	DisplayKindTCP
)

func (k DisplayKind) String() string {
	switch k {
	case DisplayKindUnixLocal:
		return "unix_local"
	case DisplayKindUnixPath:
		return "unix_path"
	case DisplayKindTCP:
		return "tcp"
	default:
		return "invalid"
	}
}

// Display holds a validated, parsed X11 $DISPLAY target.
//
//xops:opaque
//xops:failclosed
type Display struct {
	raw        string
	kind       DisplayKind
	host       string
	ip         algebraic.Option[netip.Addr]
	socketPath string
	displayNum uint32
	screenNum  uint32
	valid      bool
}

func (d Display) IsValid() bool {
	return d.valid && d.kind != DisplayKindInvalid && d.displayNum <= x11MaxDisplayNumber && d.screenNum <= x11MaxScreenNumber
}

func (d Display) IsZero() bool                     { return !d.IsValid() }
func (d Display) Raw() string                      { return algebraic.OrZero(d.IsValid(), d.raw) }
func (d Display) Kind() DisplayKind                { return algebraic.OrZero(d.IsValid(), d.kind) }
func (d Display) Host() string                     { return algebraic.OrZero(d.IsValid(), d.host) }
func (d Display) IP() algebraic.Option[netip.Addr] { return algebraic.OrZero(d.IsValid(), d.ip) }
func (d Display) SocketPath() string               { return algebraic.OrZero(d.IsValid(), d.socketPath) }
func (d Display) DisplayNumber() uint32            { return algebraic.OrZero(d.IsValid(), d.displayNum) }
func (d Display) ScreenNumber() uint32             { return algebraic.OrZero(d.IsValid(), d.screenNum) }

func (d Display) TCPPort() uint16 {
	if !d.IsValid() {
		return 0
	}
	return uint16(x11TCPBasePort + d.displayNum)
}

func (d Display) DisplayNumberString() string {
	if !d.IsValid() {
		return ""
	}
	return strconv.FormatUint(uint64(d.displayNum), 10)
}

func (d Display) unixSocketPath() string {
	if !d.IsValid() {
		return ""
	}
	switch d.kind {
	case DisplayKindUnixLocal:
		return fmt.Sprintf("/tmp/.X11-unix/X%d", d.displayNum)
	case DisplayKindUnixPath:
		return d.socketPath
	default:
		return ""
	}
}

// ParseDisplay parses and validates an X11 $DISPLAY string.
// Supported formats:
//   - Local Unix display: ":N", ":N.S", "unix:N", "unix:N.S"
//   - Absolute Unix socket path (e.g. macOS XQuartz): "/path/to/org.xquartz:N[.S]"
//   - TCP display: "host:N[.S]", "localhost:N[.S]", "127.0.0.1:N[.S]", "[::1]:N[.S]"
func ParseDisplay(raw string) (Display, error) {
	if raw == "" || len(raw) > maxDisplayBytes || hasDisplayForbiddenChar(raw) || strings.TrimSpace(raw) != raw {
		return Display{}, invalidDisplayErr()
	}
	switch raw[0] {
	case '/':
		return parseUnixPathDisplay(raw)
	case ':':
		return parseUnixLocalDisplay(raw, raw[1:])
	case '[':
		return parseBracketedIPv6Display(raw)
	default:
		return parseHostOrUnixDisplay(raw)
	}
}

func parseUnixPathDisplay(raw string) (Display, error) {
	if strings.HasPrefix(raw, "//") || strings.ContainsRune(raw, '\\') {
		return Display{}, invalidDisplayErr()
	}
	lastSlash := strings.LastIndexByte(raw, '/')
	colon := strings.LastIndexByte(raw, ':')
	if colon <= lastSlash {
		return Display{}, invalidDisplayErr()
	}
	rest := raw[colon+1:]
	dispNum, screenNum, hasScreen, err := parseDisplayAndScreen(rest)
	if err != nil {
		return Display{}, err
	}
	sockPath := raw
	if hasScreen {
		dot := strings.IndexByte(rest, '.')
		sockPath = raw[:colon+1+dot]
	}
	if hasUnsafeUnixPathSegment(sockPath) {
		return Display{}, invalidDisplayErr()
	}
	return Display{
		raw:        raw,
		kind:       DisplayKindUnixPath,
		socketPath: sockPath,
		displayNum: dispNum,
		screenNum:  screenNum,
		valid:      true,
	}, nil
}

func parseUnixLocalDisplay(raw, rest string) (Display, error) {
	dispNum, screenNum, _, err := parseDisplayAndScreen(rest)
	if err != nil {
		return Display{}, err
	}
	return Display{
		raw:        raw,
		kind:       DisplayKindUnixLocal,
		socketPath: fmt.Sprintf("/tmp/.X11-unix/X%d", dispNum),
		displayNum: dispNum,
		screenNum:  screenNum,
		valid:      true,
	}, nil
}

func parseBracketedIPv6Display(raw string) (Display, error) {
	closeIdx := strings.IndexByte(raw, ']')
	if closeIdx <= 1 || closeIdx+1 >= len(raw) || raw[closeIdx+1] != ':' {
		return Display{}, invalidDisplayErr()
	}
	ipText := raw[1:closeIdx]
	addr, err := netip.ParseAddr(ipText)
	if err != nil || !addr.Is6() || addr.Zone() != "" {
		return Display{}, invalidDisplayErr()
	}
	dispNum, screenNum, _, err := parseDisplayAndScreen(raw[closeIdx+2:])
	if err != nil {
		return Display{}, err
	}
	return Display{
		raw:        raw,
		kind:       DisplayKindTCP,
		host:       addr.String(),
		ip:         algebraic.Some(addr),
		displayNum: dispNum,
		screenNum:  screenNum,
		valid:      true,
	}, nil
}

func parseHostOrUnixDisplay(raw string) (Display, error) {
	if strings.ContainsFunc(raw, unicode.IsSpace) {
		return Display{}, invalidDisplayErr()
	}
	colon := strings.LastIndexByte(raw, ':')
	if colon <= 0 {
		return Display{}, invalidDisplayErr()
	}
	host := raw[:colon]
	rest := raw[colon+1:]
	if strings.ContainsRune(host, ':') {
		return Display{}, invalidDisplayErr()
	}
	if host == "unix" {
		return parseUnixLocalDisplay(raw, rest)
	}
	ipOpt, err := validateTCPDisplayHost(host)
	if err != nil {
		return Display{}, err
	}
	dispNum, screenNum, _, err := parseDisplayAndScreen(rest)
	if err != nil {
		return Display{}, err
	}
	return Display{
		raw:        raw,
		kind:       DisplayKindTCP,
		host:       host,
		ip:         ipOpt,
		displayNum: dispNum,
		screenNum:  screenNum,
		valid:      true,
	}, nil
}

func validateTCPDisplayHost(host string) (algebraic.Option[netip.Addr], error) {
	if host == "" || len(host) > 253 || host[0] == '-' || host[0] == '.' {
		return algebraic.None[netip.Addr](), invalidDisplayErr()
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.Is4() {
			return algebraic.None[netip.Addr](), invalidDisplayErr()
		}
		return algebraic.Some(addr), nil
	}
	if !isValidDisplayHostname(host) {
		return algebraic.None[netip.Addr](), invalidDisplayErr()
	}
	return algebraic.None[netip.Addr](), nil
}

func isValidDisplayHostname(host string) bool {
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" {
		return false
	}
	for label := range strings.SplitSeq(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			isDigit := c >= '0' && c <= '9'
			if !isAlpha && !isDigit && c != '-' {
				return false
			}
		}
	}
	return true
}

func parseDisplayAndScreen(rest string) (displayNum, screenNum uint32, hasScreen bool, err error) {
	if rest == "" {
		return 0, 0, false, invalidDisplayErr()
	}
	dispStr, screenStr, hasDot := strings.Cut(rest, ".")
	if hasDot && strings.ContainsRune(screenStr, '.') {
		return 0, 0, false, invalidDisplayErr()
	}
	dispNum, err := parseBoundedDisplayUint(dispStr, x11MaxDisplayNumber)
	if err != nil {
		return 0, 0, false, err
	}
	if !hasDot {
		return dispNum, 0, false, nil
	}
	scrNum, err := parseBoundedDisplayUint(screenStr, x11MaxScreenNumber)
	if err != nil {
		return 0, 0, false, err
	}
	return dispNum, scrNum, true, nil
}

func parseBoundedDisplayUint(s string, maxVal uint32) (uint32, error) {
	if s == "" || len(s) > 5 {
		return 0, invalidDisplayErr()
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, invalidDisplayErr()
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, invalidDisplayErr()
		}
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || uint32(v) > maxVal {
		return 0, invalidDisplayErr()
	}
	return uint32(v), nil
}

func hasDisplayForbiddenChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || isBidiFormatRune(r) {
			return true
		}
	}
	return false
}

func isBidiFormatRune(r rune) bool {
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c
}

func hasUnsafeUnixPathSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func invalidDisplayErr() error {
	return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "DISPLAY"))
}
