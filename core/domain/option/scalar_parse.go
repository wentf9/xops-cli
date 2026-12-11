package option

import (
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

func parseEnumTable[T ~uint8](raw, field string, table map[string]T, baseErr error) (T, error) {
	if !hasForbiddenControlChar(raw) {
		if v, ok := table[strings.ToLower(strings.TrimSpace(raw))]; ok {
			return v, nil
		}
	}
	return 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", field), domi18n.BoundStr("value", raw))
}

func parseStrictHostKeyCheckingCode(raw string, baseErr error) (StrictHostKeyCheckingMode, error) {
	return parseEnumTable(raw, "strict_host_key_checking", map[string]StrictHostKeyCheckingMode{
		"yes": StrictHostKeyCheckingYes, "true": StrictHostKeyCheckingYes,
		"no": StrictHostKeyCheckingNo, "false": StrictHostKeyCheckingNo, "off": StrictHostKeyCheckingNo,
		"ask": StrictHostKeyCheckingAsk, "accept-new": StrictHostKeyCheckingAcceptNew,
	}, baseErr)
}

func parseOriginKindCode(raw string, baseErr error) (OriginKind, error) {
	if !hasForbiddenControlChar(raw) {
		if v, ok := map[string]OriginKind{
			"managed": OriginManaged, "ad_hoc": OriginAdHoc,
		}[strings.ToLower(strings.TrimSpace(raw))]; ok {
			return v, nil
		}
	}
	return OriginInvalid, domi18n.EF(baseErr, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "origin"), domi18n.BoundStr("value", raw))
}

func parseControlMasterCode(raw string, baseErr error) (ControlMasterMode, error) {
	return parseEnumTable(raw, "control_master", map[string]ControlMasterMode{
		"no": ControlMasterNo, "false": ControlMasterNo, "yes": ControlMasterYes,
		"true": ControlMasterYes, "ask": ControlMasterAsk, "auto": ControlMasterAuto, "autoask": ControlMasterAutoAsk,
	}, baseErr)
}

func parseAddressFamilyCode(raw string, baseErr error) (AddressFamily, error) {
	return parseEnumTable(raw, "address_family", map[string]AddressFamily{
		"any": AddressFamilyAny, "inet": AddressFamilyInet, "inet6": AddressFamilyInet6,
	}, baseErr)
}

func parseVerifyHostKeyDNSCode(raw string, baseErr error) (VerifyHostKeyDNSMode, error) {
	return parseEnumTable(raw, "verify_host_key_dns", map[string]VerifyHostKeyDNSMode{
		"no": VerifyHostKeyDNSNo, "false": VerifyHostKeyDNSNo,
		"yes": VerifyHostKeyDNSYes, "true": VerifyHostKeyDNSYes,
		"ask": VerifyHostKeyDNSAsk,
	}, baseErr)
}

func parseGatewayPortsCode(raw string, baseErr error) (GatewayPortsMode, error) {
	return parseEnumTable(raw, "gateway_ports", map[string]GatewayPortsMode{
		"no": GatewayPortsNo, "false": GatewayPortsNo,
		"yes": GatewayPortsYes, "true": GatewayPortsYes,
		"clientspecified": GatewayPortsClientSpecified,
	}, baseErr)
}

func parseTunnelCode(raw string, baseErr error) (TunnelMode, error) {
	return parseEnumTable(raw, "tunnel", map[string]TunnelMode{
		"no": TunnelNo, "false": TunnelNo,
		"point-to-point": TunnelPointToPoint, "ethernet": TunnelEthernet,
		"yes": TunnelYes, "true": TunnelYes,
	}, baseErr)
}

func parseRequestTTYCode(raw string, baseErr error) (RequestTTYMode, error) {
	return parseEnumTable(raw, "request_tty", map[string]RequestTTYMode{
		"no": RequestTTYNo, "false": RequestTTYNo,
		"yes": RequestTTYYes, "true": RequestTTYYes,
		"force": RequestTTYForce, "auto": RequestTTYAuto,
	}, baseErr)
}

func parseSessionTypeCode(raw string, baseErr error) (SessionTypeMode, error) {
	return parseEnumTable(raw, "session_type", map[string]SessionTypeMode{
		"default": SessionTypeDefault, "none": SessionTypeNone, "subsystem": SessionTypeSubsystem,
	}, baseErr)
}

func parseSSHBool(raw string, baseErr error) (bool, error) {
	if !hasForbiddenControlChar(raw) {
		if b, ok := map[string]bool{"yes": true, "true": true, "no": false, "false": false}[strings.ToLower(strings.TrimSpace(raw))]; ok {
			return b, nil
		}
	}
	return false, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "bool"), domi18n.BoundStr("value", raw))
}

func parseStrictPortNumber(raw string, baseErr error) (uint16, error) {
	v, err := parseStrictUint(raw, 1, 16, "port", baseErr)
	return uint16(v), err
}

func parseNonNegativeUint32(raw string, baseErr error) (uint32, error) {
	v, err := parseStrictUint(raw, 0, 32, "uint32", baseErr)
	return uint32(v), err
}

func parseStrictUint(raw string, minVal uint64, bits int, label string, baseErr error) (uint64, error) {
	if raw == "" || (raw[0] == '0' && (minVal > 0 || len(raw) > 1)) || !isAllASCIIDigits(raw) {
		return 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", label), domi18n.BoundStr("value", raw))
	}
	v, err := strconv.ParseUint(raw, 10, bits)
	if err != nil || v < minVal {
		return 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", label), domi18n.BoundStr("value", raw))
	}
	return v, nil
}

func validateUsername(raw string, baseErr error) error {
	if hasAnySpaceOrControl(raw) || raw == "" || len(raw) > maxTokenLen ||
		raw == "." || raw == ".." || raw[0] == '-' || strings.ContainsAny(raw, "@/:[]"+forbiddenHopShellChars) {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "username"), domi18n.BoundStr("value", raw))
	}
	return nil
}

func parseHostNameRaw(raw string, invalidOptErr, invalidPercentErr error) (string, error) {
	if hasAnySpaceOrControl(raw) || raw == "" || len(raw) > maxTokenLen || raw[0] == '-' {
		return "", domi18n.EF(invalidOptErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "hostname"), domi18n.BoundStr("value", raw))
	}
	if err := validateTemplateTokens(raw, "%h", false, invalidPercentErr); err != nil {
		return "", domi18n.WrapS(invalidOptErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "HostName"))
	}
	if strings.Contains(strings.ReplaceAll(raw, "%%", ""), "%h") {
		if _, err := netaddr.ParseCanonicalHost(strings.NewReplacer("%%", "%", "%h", "host").Replace(raw)); err != nil {
			return "", domi18n.WrapS(invalidOptErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "HostName"))
		}
		return raw, nil
	}
	ch, err := netaddr.ParseCanonicalHost(strings.ReplaceAll(raw, "%%", "%"))
	if err != nil {
		return "", domi18n.WrapSentinel(invalidOptErr, err)
	}
	return strings.ReplaceAll(ch.String(), "%", "%%"), nil
}
