package optparse

import (
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

func parseEnumTable(raw, field string, table map[string]uint8, baseErr error) (uint8, error) {
	if !HasForbiddenControlChar(raw) {
		if v, ok := table[strings.ToLower(strings.TrimSpace(raw))]; ok {
			return v, nil
		}
	}
	return 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", field), domi18n.BoundStr("value", raw))
}

// ParseStrictHostKeyCheckingCode 解析 StrictHostKeyChecking 枚举编码。
func ParseStrictHostKeyCheckingCode(raw string, baseErr error) (uint8, error) {
	return parseEnumTable(raw, "strict_host_key_checking", map[string]uint8{
		"yes": StrictHostKeyYes, "true": StrictHostKeyYes,
		"no": StrictHostKeyNo, "false": StrictHostKeyNo, "off": StrictHostKeyNo,
		"ask": StrictHostKeyAsk, "accept-new": StrictHostKeyAcceptNew,
	}, baseErr)
}

// ParseOriginKindCode 解析策略来源分类编码。
func ParseOriginKindCode(raw string, baseErr error) (uint8, error) {
	if !HasForbiddenControlChar(raw) {
		if v, ok := map[string]uint8{
			"managed": OriginManaged, "openssh_virtual": OriginOpenSSHVirtual,
			"openssh_derived": OriginOpenSSHDerived, "ad_hoc": OriginAdHoc,
		}[strings.ToLower(strings.TrimSpace(raw))]; ok {
			return v, nil
		}
	}
	return OriginInvalid, domi18n.EF(baseErr, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "origin"), domi18n.BoundStr("value", raw))
}

// ParseControlMasterCode 解析 ControlMaster 枚举编码。
func ParseControlMasterCode(raw string, baseErr error) (uint8, error) {
	return parseEnumTable(raw, "control_master", map[string]uint8{
		"no": ControlMasterNo, "false": ControlMasterNo, "yes": ControlMasterYes,
		"true": ControlMasterYes, "ask": ControlMasterAsk, "auto": ControlMasterAuto, "autoask": ControlMasterAutoAsk,
	}, baseErr)
}

// ParseAddressFamilyCode 解析 AddressFamily（any/inet/inet6）枚举编码。
func ParseAddressFamilyCode(raw string, baseErr error) (uint8, error) {
	return parseEnumTable(raw, "address_family", map[string]uint8{
		"any": AddressFamilyAny, "inet": AddressFamilyInet, "inet6": AddressFamilyInet6,
	}, baseErr)
}

// ParseVerifyHostKeyDNSCode 解析 VerifyHostKeyDNS（no/yes/ask）枚举编码。
func ParseVerifyHostKeyDNSCode(raw string, baseErr error) (uint8, error) {
	return parseEnumTable(raw, "verify_host_key_dns", map[string]uint8{
		"no": VerifyHostKeyDNSNo, "false": VerifyHostKeyDNSNo,
		"yes": VerifyHostKeyDNSYes, "true": VerifyHostKeyDNSYes,
		"ask": VerifyHostKeyDNSAsk,
	}, baseErr)
}

// ParseGatewayPortsCode 解析 GatewayPorts（no/yes/clientspecified）枚举编码。
func ParseGatewayPortsCode(raw string, baseErr error) (uint8, error) {
	return parseEnumTable(raw, "gateway_ports", map[string]uint8{
		"no": GatewayPortsNo, "false": GatewayPortsNo,
		"yes": GatewayPortsYes, "true": GatewayPortsYes,
		"clientspecified": GatewayPortsClientSpecified,
	}, baseErr)
}

// ParseTunnelCode 解析 Tunnel（no/point-to-point/ethernet/yes）枚举编码。
func ParseTunnelCode(raw string, baseErr error) (uint8, error) {
	return parseEnumTable(raw, "tunnel", map[string]uint8{
		"no": TunnelNo, "false": TunnelNo,
		"point-to-point": TunnelPointToPoint, "ethernet": TunnelEthernet,
		"yes": TunnelYes, "true": TunnelYes,
	}, baseErr)
}

// ParseRequestTTYCode 解析 RequestTTY（no/yes/force/auto）枚举编码。
func ParseRequestTTYCode(raw string, baseErr error) (uint8, error) {
	return parseEnumTable(raw, "request_tty", map[string]uint8{
		"no": RequestTTYNo, "false": RequestTTYNo,
		"yes": RequestTTYYes, "true": RequestTTYYes,
		"force": RequestTTYForce, "auto": RequestTTYAuto,
	}, baseErr)
}

// ParseSessionTypeCode 解析 SessionType（default/none/subsystem）枚举编码。
func ParseSessionTypeCode(raw string, baseErr error) (uint8, error) {
	return parseEnumTable(raw, "session_type", map[string]uint8{
		"default": SessionTypeDefault, "none": SessionTypeNone, "subsystem": SessionTypeSubsystem,
	}, baseErr)
}

// ParseCanonicalizeModeCode 解析 CanonicalizeHostname（no/false/yes/true/always）枚举编码。
func ParseCanonicalizeModeCode(raw string, baseErr error) (uint8, error) {
	return parseEnumTable(raw, "canonicalize_hostname", map[string]uint8{
		"no": CanonicalizeNo, "false": CanonicalizeNo,
		"yes": CanonicalizeYes, "true": CanonicalizeYes,
		"always": CanonicalizeAlways,
	}, baseErr)
}

// ParseCanonicalizeMaxDots 解析 CanonicalizeMaxDots 有界非负整数（0 <= v <= 64，禁止多余前导零）。
func ParseCanonicalizeMaxDots(raw string, baseErr error) (int, error) {
	v, err := ParseStrictUint(raw, 0, 16, "canonicalize_max_dots", baseErr)
	if err != nil {
		return 0, err
	}
	if v > MaxCanonicalizeMaxDots {
		return 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldRange, domi18n.Str("field", "canonicalize_max_dots"), domi18n.Uint64("value", v), domi18n.Int("min", 0), domi18n.Int("max", MaxCanonicalizeMaxDots))
	}
	return int(v), nil
}

// ParseSSHBool 解析 OpenSSH 布尔选项值（yes/true/no/false）。
func ParseSSHBool(raw string, baseErr error) (bool, error) {
	if !HasForbiddenControlChar(raw) {
		if b, ok := map[string]bool{"yes": true, "true": true, "no": false, "false": false}[strings.ToLower(strings.TrimSpace(raw))]; ok {
			return b, nil
		}
	}
	return false, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "bool"), domi18n.BoundStr("value", raw))
}

// ParseStrictPortNumber 解析严格十进制 TCP 端口号（[1, 65535]，禁止前导零）。
func ParseStrictPortNumber(raw string, baseErr error) (uint16, error) {
	v, err := ParseStrictUint(raw, 1, 16, "port", baseErr)
	return uint16(v), err
}

// ParseNonNegativeUint32 解析严格十进制非负 uint32（禁止多余前导零）。
func ParseNonNegativeUint32(raw string, baseErr error) (uint32, error) {
	v, err := ParseStrictUint(raw, 0, 32, "uint32", baseErr)
	return uint32(v), err
}

// ParseStrictUint 解析不带符号与多余前导零的十进制无符号整数。
func ParseStrictUint(raw string, minVal uint64, bits int, label string, baseErr error) (uint64, error) {
	if raw == "" || (raw[0] == '0' && (minVal > 0 || len(raw) > 1)) || !IsAllASCIIDigits(raw) {
		return 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", label), domi18n.BoundStr("value", raw))
	}
	v, err := strconv.ParseUint(raw, 10, bits)
	if err != nil || v < minVal {
		return 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", label), domi18n.BoundStr("value", raw))
	}
	return v, nil
}

// ValidateUsername 校验 SSH 用户名合法性（拒绝空白、控制字符、'.'/'..'、前导 '-' 与元字符）。
func ValidateUsername(raw string, baseErr error) error {
	if HasAnySpaceOrControl(raw) || raw == "" || len(raw) > MaxTokenLen ||
		raw == "." || raw == ".." || raw[0] == '-' || strings.ContainsAny(raw, "@/:[]"+ForbiddenHopShellChars) {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "username"), domi18n.BoundStr("value", raw))
	}
	return nil
}

// ParseHostNameRaw 按 OpenSSH 模板语法解析并规范化 HostName 原始值（字面 '%' 统一按 '%%' 规范化存储）。
func ParseHostNameRaw(raw string, invalidOptErr, invalidPercentErr error) (string, error) {
	if HasAnySpaceOrControl(raw) || raw == "" || len(raw) > MaxTokenLen || raw[0] == '-' {
		return "", domi18n.EF(invalidOptErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "hostname"), domi18n.BoundStr("value", raw))
	}
	if err := ValidateTemplateTokens(raw, "%h", false, invalidPercentErr); err != nil {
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
