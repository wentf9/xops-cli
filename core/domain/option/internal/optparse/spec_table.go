package optparse

import "strings"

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

const (
	CanonicalizeUnset uint8 = iota
	CanonicalizeNo
	CanonicalizeYes
	CanonicalizeAlways
)

const (
	ForwardAgentUnset uint8 = iota
	ForwardAgentDisabled
	ForwardAgentDefault
	ForwardAgentCustomPath
)

const (
	// DefaultCanonicalizeMaxDots 为 OpenSSH 默认 CanonicalizeMaxDots（1）。
	DefaultCanonicalizeMaxDots = 1
	// MaxCanonicalizeMaxDots 为兼容旧配置的 CanonicalizeMaxDots 宽松上限（64）。
	MaxCanonicalizeMaxDots = 64
)

// SpecEntry 描述单条已注册 OpenSSH 选项的无状态元数据。
type SpecEntry struct {
	Key              string // 规范化 snake_case 键名
	OpenSSHName      string // 标准 OpenSSH ssh_config(5) 关键字
	Class            uint8  // 所属功能与安全分类编码
	WholeLineCommand bool   // 是否保留整行命令语义
}

// RegisteredSpecs 返回当前已注册的全部 57 项 OpenSSH 选项元数据表（无包级可变状态；含 5 项 canonicalize_* 选项）。
func RegisteredSpecs() [57]SpecEntry {
	return [57]SpecEntry{
		{"hostname", "HostName", ClassTarget, false},
		{"port", "Port", ClassTarget, false},
		{"user", "User", ClassTarget, false},
		{"proxy_jump", "ProxyJump", ClassTarget, false},
		{"proxy_command", "ProxyCommand", ClassTarget, true},
		{"canonicalize_hostname", "CanonicalizeHostname", ClassTarget, false},
		{"canonical_domains", "CanonicalDomains", ClassTarget, false},
		{"canonicalize_max_dots", "CanonicalizeMaxDots", ClassTarget, false},
		{"canonicalize_fallback_local", "CanonicalizeFallbackLocal", ClassTarget, false},
		{"canonicalize_permitted_cnames", "CanonicalizePermittedCNAMEs", ClassTarget, false},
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
