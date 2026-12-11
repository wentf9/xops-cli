package sshfmt

import (
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func ParseForwardFlagSpec(dir engine.ForwardDirection, raw string) (spec engine.ForwardSpec, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return spec, i18n.EF(clikit.ErrUsage, i18n.KeyCLIForwardEmpty)
	}
	if dir == engine.ForwardDynamic {
		if isUnixSocketSpec(trimmed) {
			return engine.NewTypedForwardSpec(engine.ForwardDynamic, engine.ForwardEndpointUnix, trimmed, engine.ForwardEndpointInvalid, "")
		}
		bindAddr, bErr := normalizeTCPBindAddr(trimmed)
		if bErr != nil {
			return spec, bErr
		}
		return engine.NewForwardSpec(engine.ForwardDynamic, bindAddr, "")
	}
	if dir != engine.ForwardLocal && dir != engine.ForwardRemote {
		return spec, i18n.EF(clikit.ErrUsage, i18n.KeyCLIForwardInvalidDir, i18n.Str("dir", dir.String()))
	}
	parts, pErr := splitForwardFields(trimmed)
	if pErr != nil {
		return spec, pErr
	}
	return buildLocalOrRemoteForwardSpec(dir, parts, trimmed)
}

func buildLocalOrRemoteForwardSpec(dir engine.ForwardDirection, parts []string, raw string) (spec engine.ForwardSpec, err error) {
	switch len(parts) {
	case 1:
		if dir == engine.ForwardRemote && !isUnixSocketSpec(parts[0]) {
			bindAddr, bErr := joinTCPHostPort("127.0.0.1", parts[0], true)
			if bErr != nil {
				return spec, i18n.WrapS(clikit.ErrUsage, bErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
			}
			return engine.NewTypedForwardSpec(engine.ForwardRemote, engine.ForwardEndpointTCP, bindAddr, engine.ForwardEndpointInvalid, "")
		}
		return spec, i18n.EF(clikit.ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
	case 2:
		return parseTwoPartForward(dir, parts, raw)
	case 3:
		return parseThreePartForward(dir, parts, raw)
	case 4:
		bindAddr, bErr := joinTCPHostPort(parts[0], parts[1], true)
		if bErr != nil {
			return spec, i18n.WrapS(clikit.ErrUsage, bErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		targetAddr, tErr := joinTCPHostPort(parts[2], parts[3], false)
		if tErr != nil {
			return spec, i18n.WrapS(clikit.ErrUsage, tErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		return engine.NewForwardSpec(dir, bindAddr, targetAddr)
	default:
		return spec, i18n.EF(clikit.ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
	}
}

func parseTwoPartForward(dir engine.ForwardDirection, parts []string, raw string) (spec engine.ForwardSpec, err error) {
	if isUnixSocketSpec(parts[0]) && isUnixSocketSpec(parts[1]) {
		return engine.NewTypedForwardSpec(dir, engine.ForwardEndpointUnix, parts[0], engine.ForwardEndpointUnix, parts[1])
	}
	if !isUnixSocketSpec(parts[0]) && isUnixSocketSpec(parts[1]) {
		bindAddr, bErr := joinTCPHostPort("127.0.0.1", parts[0], true)
		if bErr != nil {
			return spec, i18n.WrapS(clikit.ErrUsage, bErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		return engine.NewTypedForwardSpec(dir, engine.ForwardEndpointTCP, bindAddr, engine.ForwardEndpointUnix, parts[1])
	}
	if dir == engine.ForwardRemote && !isUnixSocketSpec(parts[0]) && !isUnixSocketSpec(parts[1]) {
		bindAddr, bErr := joinTCPHostPort(parts[0], parts[1], true)
		if bErr != nil {
			return spec, i18n.WrapS(clikit.ErrUsage, bErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		return engine.NewTypedForwardSpec(engine.ForwardRemote, engine.ForwardEndpointTCP, bindAddr, engine.ForwardEndpointInvalid, "")
	}
	return spec, i18n.EF(clikit.ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
}

func parseThreePartForward(dir engine.ForwardDirection, parts []string, raw string) (spec engine.ForwardSpec, err error) {
	switch {
	case isUnixSocketSpec(parts[0]):
		targetAddr, tErr := joinTCPHostPort(parts[1], parts[2], false)
		if tErr != nil {
			return spec, i18n.WrapS(clikit.ErrUsage, tErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		return engine.NewTypedForwardSpec(dir, engine.ForwardEndpointUnix, parts[0], engine.ForwardEndpointTCP, targetAddr)
	case isUnixSocketSpec(parts[2]):
		bindAddr, bErr := joinTCPHostPort(parts[0], parts[1], true)
		if bErr != nil {
			return spec, i18n.WrapS(clikit.ErrUsage, bErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		return engine.NewTypedForwardSpec(dir, engine.ForwardEndpointTCP, bindAddr, engine.ForwardEndpointUnix, parts[2])
	default:
		bindAddr, bErr := joinTCPHostPort("127.0.0.1", parts[0], true)
		if bErr != nil {
			return spec, i18n.WrapS(clikit.ErrUsage, bErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		targetAddr, tErr := joinTCPHostPort(parts[1], parts[2], false)
		if tErr != nil {
			return spec, i18n.WrapS(clikit.ErrUsage, tErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		return engine.NewForwardSpec(dir, bindAddr, targetAddr)
	}
}

func ParseTUNForwardSpec(mode engine.TUNMode, raw string) (spec engine.ForwardSpec, err error) {
	if !mode.IsValid() {
		mode = engine.TUNModePointToPoint
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return spec, i18n.EF(clikit.ErrUsage, i18n.KeyCLITUNEmpty)
	}
	localPart, remotePart, hasRemote := strings.Cut(trimmed, ":")
	if !hasRemote {
		remotePart = "any"
	}
	localUnit, lErr := parseTUNUnit(localPart)
	if lErr != nil {
		return spec, lErr
	}
	remoteUnit, rErr := parseTUNUnit(remotePart)
	if rErr != nil {
		return spec, rErr
	}
	tun, tErr := engine.NewTUNSpec(mode, localUnit, remoteUnit)
	if tErr != nil {
		return spec, i18n.WrapS(clikit.ErrUsage, tErr, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "-w"), i18n.BoundStr("value", raw))
	}
	return engine.NewForwardTUNSpec(tun)
}

func parseTUNUnit(raw string) (uint32, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "any") {
		return engine.TUNUnitAny, nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, i18n.EF(clikit.ErrUsage, i18n.KeyCLITUNInvalidUnit, i18n.BoundStr("value", raw))
	}
	return uint32(v), nil
}

func normalizeTCPBindAddr(raw string) (string, error) {
	parts, err := splitForwardFields(raw)
	if err != nil {
		return "", err
	}
	switch len(parts) {
	case 1:
		return joinTCPHostPort("127.0.0.1", parts[0], true)
	case 2:
		return joinTCPHostPort(parts[0], parts[1], true)
	default:
		return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
	}
}

func joinTCPHostPort(hostRaw, portRaw string, allowZeroPort bool) (string, error) {
	host := strings.TrimSpace(hostRaw)
	switch host {
	case "":
		host = "127.0.0.1"
	case "*":
		host = "0.0.0.0"
	}
	ch, err := netaddr.ParseCanonicalHost(host)
	if err != nil {
		return "", i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", hostRaw))
	}
	portTrim := strings.TrimSpace(portRaw)
	if allowZeroPort && portTrim == "0" {
		return ch.Bracketed() + ":0", nil
	}
	portNum, err := netaddr.ParsePort(portTrim)
	if err != nil {
		return "", i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIForwardInvalidPort, i18n.BoundStr("port", portRaw))
	}
	hp, err := netaddr.NewHostPort(ch, portNum)
	if err != nil {
		return "", err
	}
	return hp.String(), nil
}

func isUnixSocketSpec(s string) bool {
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "~/")
}

func splitForwardFields(raw string) ([]string, error) {
	var parts []string
	var cur strings.Builder
	inBracket := false
	for i := range len(raw) {
		ch := raw[i]
		switch ch {
		case '[':
			if inBracket {
				return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
			}
			inBracket = true
			cur.WriteByte(ch)
		case ']':
			if !inBracket {
				return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
			}
			inBracket = false
			cur.WriteByte(ch)
		case ':':
			if !inBracket {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteByte(ch)
		default:
			cur.WriteByte(ch)
		}
	}
	if inBracket {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
	}
	parts = append(parts, cur.String())
	return parts, nil
}
