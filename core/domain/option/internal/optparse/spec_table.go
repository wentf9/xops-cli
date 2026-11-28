package optparse

import (
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

// 选项分类、枚举状态与算子底层编码常量（唯一事实源，供父包 core/domain/option 单源派生）。
const (
	ClassInvalid uint8 = iota
	ClassTarget
	ClassMux
	ClassTransport
	ClassAuth
	ClassTrust
	ClassForward
	ClassSession
	ClassLocalExec
)

const (
	StrictHostKeyUnset uint8 = iota
	StrictHostKeyYes
	StrictHostKeyNo
	StrictHostKeyAsk
	StrictHostKeyAcceptNew
)

const (
	OriginInvalid uint8 = iota
	OriginManaged
	OriginOpenSSHVirtual
	OriginOpenSSHDerived
	OriginAdHoc
)

const (
	ControlMasterUnset uint8 = iota
	ControlMasterNo
	ControlMasterYes
	ControlMasterAsk
	ControlMasterAuto
	ControlMasterAutoAsk
)

const (
	ControlPathUnset uint8 = iota
	ControlPathDisabled
	ControlPathTemplate
	ControlPathLiteral
)

const (
	ControlPersistUnset uint8 = iota
	ControlPersistNo
	ControlPersistIndefinite
	ControlPersistTimeout
)

const (
	PathListUnset uint8 = iota
	PathListDisabled
	PathListSet
)

const (
	AlgoOpUnset uint8 = iota
	AlgoOpExact
	AlgoOpAppend
	AlgoOpRemove
	AlgoOpPrepend
)

const (
	AddressFamilyUnset uint8 = iota
	AddressFamilyAny
	AddressFamilyInet
	AddressFamilyInet6
)

const (
	VerifyHostKeyDNSUnset uint8 = iota
	VerifyHostKeyDNSNo
	VerifyHostKeyDNSYes
	VerifyHostKeyDNSAsk
)

const (
	IdentityAgentUnset uint8 = iota
	IdentityAgentDisabled
	IdentityAgentSSHAuthSock
	IdentityAgentEnvVar
	IdentityAgentPath
)

const (
	GatewayPortsUnset uint8 = iota
	GatewayPortsNo
	GatewayPortsYes
	GatewayPortsClientSpecified
)

const (
	TunnelUnset uint8 = iota
	TunnelNo
	TunnelPointToPoint
	TunnelEthernet
	TunnelYes
)

const (
	RequestTTYUnset uint8 = iota
	RequestTTYNo
	RequestTTYYes
	RequestTTYForce
	RequestTTYAuto
)

const (
	SessionTypeUnset uint8 = iota
	SessionTypeDefault
	SessionTypeNone
	SessionTypeSubsystem
)

const (
	EscapeCharUnset uint8 = iota
	EscapeCharDisabled
	EscapeCharByte
)

const (
	RemoteCmdUnset uint8 = iota
	RemoteCmdDisabled
	RemoteCmdSet
)

// SpecEntry 描述单条已注册 OpenSSH 选项的无状态元数据。
type SpecEntry struct {
	Key              string // 规范化 snake_case 键名
	OpenSSHName      string // 标准 OpenSSH ssh_config(5) 关键字
	Class            uint8  // 所属功能与安全分类编码
	WholeLineCommand bool   // 是否保留整行命令语义
}

// RegisteredSpecs 返回当前已注册的全部 52 项 OpenSSH 选项元数据表（无包级可变状态；故意排除 canonicalize_* 5 项）。
func RegisteredSpecs() [52]SpecEntry {
	return [52]SpecEntry{
		{"hostname", "HostName", ClassTarget, false},
		{"port", "Port", ClassTarget, false},
		{"user", "User", ClassTarget, false},
		{"proxy_jump", "ProxyJump", ClassTarget, false},
		{"proxy_command", "ProxyCommand", ClassTarget, true},
		{"control_master", "ControlMaster", ClassMux, false},
		{"control_path", "ControlPath", ClassMux, false},
		{"control_persist", "ControlPersist", ClassMux, false},
		{"address_family", "AddressFamily", ClassTransport, false},
		{"connect_timeout", "ConnectTimeout", ClassTransport, false},
		{"server_alive_interval", "ServerAliveInterval", ClassTransport, false},
		{"server_alive_count_max", "ServerAliveCountMax", ClassTransport, false},
		{"tcp_keep_alive", "TCPKeepAlive", ClassTransport, false},
		{"ciphers", "Ciphers", ClassTransport, false},
		{"macs", "MACs", ClassTransport, false},
		{"kex_algorithms", "KexAlgorithms", ClassTransport, false},
		{"host_key_algorithms", "HostKeyAlgorithms", ClassTransport, false},
		{"identity_file", "IdentityFile", ClassAuth, false},
		{"certificate_file", "CertificateFile", ClassAuth, false},
		{"identity_agent", "IdentityAgent", ClassAuth, false},
		{"pubkey_authentication", "PubkeyAuthentication", ClassAuth, false},
		{"password_authentication", "PasswordAuthentication", ClassAuth, false},
		{"kbd_interactive_authentication", "KbdInteractiveAuthentication", ClassAuth, false},
		{"identities_only", "IdentitiesOnly", ClassAuth, false},
		{"preferred_authentications", "PreferredAuthentications", ClassAuth, false},
		{"batch_mode", "BatchMode", ClassAuth, false},
		{"strict_host_key_checking", "StrictHostKeyChecking", ClassTrust, false},
		{"user_known_hosts_file", "UserKnownHostsFile", ClassTrust, false},
		{"global_known_hosts_file", "GlobalKnownHostsFile", ClassTrust, false},
		{"hash_known_hosts", "HashKnownHosts", ClassTrust, false},
		{"verify_host_key_dns", "VerifyHostKeyDNS", ClassTrust, false},
		{"forward_agent", "ForwardAgent", ClassForward, false},
		{"local_forward", "LocalForward", ClassForward, false},
		{"remote_forward", "RemoteForward", ClassForward, false},
		{"dynamic_forward", "DynamicForward", ClassForward, false},
		{"gateway_ports", "GatewayPorts", ClassForward, false},
		{"exit_on_forward_failure", "ExitOnForwardFailure", ClassForward, false},
		{"clear_all_forwardings", "ClearAllForwardings", ClassForward, false},
		{"stream_local_bind_unlink", "StreamLocalBindUnlink", ClassForward, false},
		{"stream_local_bind_mask", "StreamLocalBindMask", ClassForward, false},
		{"tunnel", "Tunnel", ClassForward, false},
		{"tunnel_device", "TunnelDevice", ClassForward, false},
		{"request_tty", "RequestTTY", ClassSession, false},
		{"send_env", "SendEnv", ClassSession, false},
		{"set_env", "SetEnv", ClassSession, false},
		{"remote_command", "RemoteCommand", ClassSession, true},
		{"escape_char", "EscapeChar", ClassSession, false},
		{"session_type", "SessionType", ClassSession, false},
		{"stdin_null", "StdinNull", ClassSession, false},
		{"fork_after_authentication", "ForkAfterAuthentication", ClassSession, false},
		{"permit_local_command", "PermitLocalCommand", ClassLocalExec, false},
		{"local_command", "LocalCommand", ClassLocalExec, true},
	}
}

// CanonicalKey 将 OpenSSH 指令名、兼容别名或 snake_case 键名归一化为已注册规范键名。
func CanonicalKey(raw string) (string, bool) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" || len(t) > 64 {
		return "", false
	}
	if strings.EqualFold(t, "ChallengeResponseAuthentication") || strings.EqualFold(t, "challenge_response_authentication") {
		return "kbd_interactive_authentication", true
	}
	for _, spec := range RegisteredSpecs() {
		if strings.EqualFold(t, spec.OpenSSHName) || strings.EqualFold(t, spec.Key) {
			return spec.Key, true
		}
	}
	return "", false
}

// LookupSpec 按规范键名查询已注册选项元数据。
func LookupSpec(key string) (SpecEntry, bool) {
	if key == "" {
		return SpecEntry{}, false
	}
	for _, spec := range RegisteredSpecs() {
		if spec.Key == key {
			return spec, true
		}
	}
	return SpecEntry{}, false
}

// DefaultCiphers、DefaultMACs、DefaultKexAlgorithms 与 DefaultHostKeyAlgorithms 返回现代安全默认算法列表副本。
func DefaultCiphers() []string {
	return []string{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"}
}
func DefaultMACs() []string {
	return []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512"}
}
func DefaultKexAlgorithms() []string {
	return []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group14-sha256"}
}
func DefaultHostKeyAlgorithms() []string {
	return []string{"ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256"}
}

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
