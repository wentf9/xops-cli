package optparse

import (
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

// 选项分类、枚举状态与算子编码常量，与父包 core/domain/option 对应枚举值严格一一对应。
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

// SpecEntry 描述单条已注册 OpenSSH 选项的无状态元数据。
type SpecEntry struct {
	Key              string // 规范化 snake_case 键名
	OpenSSHName      string // 标准 OpenSSH ssh_config(5) 关键字
	Class            uint8  // 所属功能与安全分类编码
	WholeLineCommand bool   // 是否保留整行命令语义
}

// RegisteredSpecs 返回当前已注册的全部 OpenSSH 选项元数据表（无包级可变状态）。
func RegisteredSpecs() [25]SpecEntry {
	return [25]SpecEntry{
		{"hostname", "HostName", ClassTarget, false},
		{"port", "Port", ClassTarget, false},
		{"user", "User", ClassTarget, false},
		{"proxy_jump", "ProxyJump", ClassTarget, false},
		{"proxy_command", "ProxyCommand", ClassTarget, true},
		{"control_master", "ControlMaster", ClassMux, false},
		{"control_path", "ControlPath", ClassMux, false},
		{"control_persist", "ControlPersist", ClassMux, false},
		{"connect_timeout", "ConnectTimeout", ClassTransport, false},
		{"server_alive_interval", "ServerAliveInterval", ClassTransport, false},
		{"server_alive_count_max", "ServerAliveCountMax", ClassTransport, false},
		{"ciphers", "Ciphers", ClassTransport, false},
		{"macs", "MACs", ClassTransport, false},
		{"kex_algorithms", "KexAlgorithms", ClassTransport, false},
		{"host_key_algorithms", "HostKeyAlgorithms", ClassTransport, false},
		{"identity_file", "IdentityFile", ClassAuth, false},
		{"certificate_file", "CertificateFile", ClassAuth, false},
		{"identities_only", "IdentitiesOnly", ClassAuth, false},
		{"batch_mode", "BatchMode", ClassAuth, false},
		{"strict_host_key_checking", "StrictHostKeyChecking", ClassTrust, false},
		{"user_known_hosts_file", "UserKnownHostsFile", ClassTrust, false},
		{"forward_agent", "ForwardAgent", ClassForward, false},
		{"send_env", "SendEnv", ClassSession, false},
		{"permit_local_command", "PermitLocalCommand", ClassLocalExec, false},
		{"local_command", "LocalCommand", ClassLocalExec, true},
	}
}

// CanonicalKey 将 OpenSSH 指令名或 snake_case 键名归一化为已注册规范键名。
func CanonicalKey(raw string) (string, bool) {
	t := strings.TrimSpace(raw)
	if !HasForbiddenControlChar(raw) && t != "" && len(t) <= 64 {
		for _, spec := range RegisteredSpecs() {
			if strings.EqualFold(t, spec.OpenSSHName) || strings.EqualFold(t, spec.Key) {
				return spec.Key, true
			}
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

// ParseStrictHostKeyCheckingCode 解析 StrictHostKeyChecking 枚举编码。
func ParseStrictHostKeyCheckingCode(raw string, baseErr error) (uint8, error) {
	if !HasForbiddenControlChar(raw) {
		if m, ok := map[string]uint8{
			"yes": StrictHostKeyYes, "true": StrictHostKeyYes,
			"no": StrictHostKeyNo, "false": StrictHostKeyNo, "off": StrictHostKeyNo,
			"ask": StrictHostKeyAsk, "accept-new": StrictHostKeyAcceptNew,
		}[strings.ToLower(strings.TrimSpace(raw))]; ok {
			return m, nil
		}
	}
	return StrictHostKeyUnset, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "strict_host_key_checking"), domi18n.BoundStr("value", raw))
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
	if !HasForbiddenControlChar(raw) {
		if m, ok := map[string]uint8{
			"no": ControlMasterNo, "false": ControlMasterNo, "yes": ControlMasterYes,
			"true": ControlMasterYes, "ask": ControlMasterAsk, "auto": ControlMasterAuto, "autoask": ControlMasterAutoAsk,
		}[strings.ToLower(strings.TrimSpace(raw))]; ok {
			return m, nil
		}
	}
	return ControlMasterUnset, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "control_master"), domi18n.BoundStr("value", raw))
}

// ParseSSHBool 解析 OpenSSH 布尔选项值（yes/true/no/false）。
func ParseSSHBool(raw string, baseErr error) (bool, error) {
	if b, ok := map[string]bool{"yes": true, "true": true, "no": false, "false": false}[strings.ToLower(strings.TrimSpace(raw))]; ok {
		return b, nil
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
