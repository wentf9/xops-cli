package legacyschema

import (
	"slices"
	"strings"
)

// 旧版 OpenSSH 全部 57 项规范 snake_case 键常量
// （核验自 feat/openssh-compatibility:core/ssh/ssh_options.go：
// 53 项 ssh_options 登记项（其中 48 项 v2 支持，5 项 canonicalize_* 已在 ADR-021 移除并在迁移期降级为非阻塞忽略告警）+
// 4 项目标级指令（port/user/hostname/proxy_jump），合计 57 项旧版识别项，其中 52 项 v2 原生支持）。
const (
	OptionControlMaster                = "control_master"
	OptionControlPath                  = "control_path"
	OptionControlPersist               = "control_persist"
	OptionAddressFamily                = "address_family"
	OptionConnectTimeout               = "connect_timeout"
	OptionServerAliveInterval          = "server_alive_interval"
	OptionServerAliveCountMax          = "server_alive_count_max"
	OptionTCPKeepAlive                 = "tcp_keep_alive"
	OptionStrictHostKeyChecking        = "strict_host_key_checking"
	OptionUserKnownHostsFile           = "user_known_hosts_file"
	OptionGlobalKnownHostsFile         = "global_known_hosts_file"
	OptionHashKnownHosts               = "hash_known_hosts"
	OptionVerifyHostKeyDNS             = "verify_host_key_dns"
	OptionCanonicalizeHostname         = "canonicalize_hostname"
	OptionCanonicalDomains             = "canonical_domains"
	OptionCanonicalizeMaxDots          = "canonicalize_max_dots"
	OptionCanonicalizeFallbackLocal    = "canonicalize_fallback_local"
	OptionCanonicalizePermittedCNAMEs  = "canonicalize_permitted_cnames"
	OptionIdentityFile                 = "identity_file"
	OptionCertificateFile              = "certificate_file"
	OptionIdentityAgent                = "identity_agent"
	OptionPubkeyAuthentication         = "pubkey_authentication"
	OptionPasswordAuthentication       = "password_authentication"
	OptionKbdInteractiveAuthentication = "kbd_interactive_authentication"
	OptionIdentitiesOnly               = "identities_only"
	OptionPreferredAuthentications     = "preferred_authentications"
	OptionBatchMode                    = "batch_mode"
	OptionHostKeyAlgorithms            = "host_key_algorithms"
	OptionCiphers                      = "ciphers"
	OptionMACs                         = "macs"
	OptionKexAlgorithms                = "kex_algorithms"
	OptionExitOnForwardFailure         = "exit_on_forward_failure"
	OptionClearAllForwardings          = "clear_all_forwardings"
	OptionForwardAgent                 = "forward_agent"
	OptionGatewayPorts                 = "gateway_ports"
	OptionStreamLocalBindUnlink        = "stream_local_bind_unlink"
	OptionStreamLocalBindMask          = "stream_local_bind_mask"
	OptionForkAfterAuthentication      = "fork_after_authentication"
	OptionStdinNull                    = "stdin_null"
	OptionSessionType                  = "session_type"
	OptionTunnel                       = "tunnel"
	OptionTunnelDevice                 = "tunnel_device"
	OptionRequestTTY                   = "request_tty"
	OptionSendEnv                      = "send_env"
	OptionSetEnv                       = "set_env"
	OptionRemoteCommand                = "remote_command"
	OptionEscapeChar                   = "escape_char"
	OptionLocalForward                 = "local_forward"
	OptionRemoteForward                = "remote_forward"
	OptionDynamicForward               = "dynamic_forward"
	OptionProxyCommand                 = "proxy_command"
	OptionLocalCommand                 = "local_command"
	OptionPermitLocalCommand           = "permit_local_command"

	// 4 项目标级 OpenSSH 指令（v2 OptionLayerDTO 原生支持，旧版配置通常写于 host/identity/node）。
	OptionPort      = "port"
	OptionUser      = "user"
	OptionHostName  = "hostname"
	OptionProxyJump = "proxy_jump"
)

// SSHOptionSpec 描述旧版全部 57 项 OpenSSH 选项之一的元数据与 v2 兼容分类。
type SSHOptionSpec struct {
	CanonicalKey    string
	OpenSSHName     string
	Aliases         []string
	SupportedInV2   bool
	Canonicalize    bool
	TargetDirective bool
	AllowList       bool
	MultiValue      bool
}

// AllLegacySSHOptionSpecs 返回全部 57 项旧版 OpenSSH 选项元数据的独立切片副本（零包级可变全局状态，单源事实表）。
func AllLegacySSHOptionSpecs() []SSHOptionSpec {
	return []SSHOptionSpec{
		{CanonicalKey: OptionControlMaster, OpenSSHName: "ControlMaster", SupportedInV2: true},
		{CanonicalKey: OptionControlPath, OpenSSHName: "ControlPath", SupportedInV2: true},
		{CanonicalKey: OptionControlPersist, OpenSSHName: "ControlPersist", SupportedInV2: true},
		{CanonicalKey: OptionAddressFamily, OpenSSHName: "AddressFamily", SupportedInV2: true},
		{CanonicalKey: OptionConnectTimeout, OpenSSHName: "ConnectTimeout", SupportedInV2: true},
		{CanonicalKey: OptionServerAliveInterval, OpenSSHName: "ServerAliveInterval", SupportedInV2: true},
		{CanonicalKey: OptionServerAliveCountMax, OpenSSHName: "ServerAliveCountMax", SupportedInV2: true},
		{CanonicalKey: OptionTCPKeepAlive, OpenSSHName: "TCPKeepAlive", SupportedInV2: true},
		{CanonicalKey: OptionStrictHostKeyChecking, OpenSSHName: "StrictHostKeyChecking", SupportedInV2: true},
		{CanonicalKey: OptionUserKnownHostsFile, OpenSSHName: "UserKnownHostsFile", SupportedInV2: true},
		{CanonicalKey: OptionGlobalKnownHostsFile, OpenSSHName: "GlobalKnownHostsFile", SupportedInV2: true},
		{CanonicalKey: OptionHashKnownHosts, OpenSSHName: "HashKnownHosts", SupportedInV2: true},
		{CanonicalKey: OptionVerifyHostKeyDNS, OpenSSHName: "VerifyHostKeyDNS", SupportedInV2: true},
		{CanonicalKey: OptionCanonicalizeHostname, OpenSSHName: "CanonicalizeHostname", SupportedInV2: false, Canonicalize: true},
		{CanonicalKey: OptionCanonicalDomains, OpenSSHName: "CanonicalDomains", SupportedInV2: false, Canonicalize: true},
		{CanonicalKey: OptionCanonicalizeMaxDots, OpenSSHName: "CanonicalizeMaxDots", SupportedInV2: false, Canonicalize: true},
		{CanonicalKey: OptionCanonicalizeFallbackLocal, OpenSSHName: "CanonicalizeFallbackLocal", SupportedInV2: false, Canonicalize: true},
		{CanonicalKey: OptionCanonicalizePermittedCNAMEs, OpenSSHName: "CanonicalizePermittedCNAMEs", SupportedInV2: false, Canonicalize: true},
		{CanonicalKey: OptionIdentityFile, OpenSSHName: "IdentityFile", SupportedInV2: true, MultiValue: true},
		{CanonicalKey: OptionCertificateFile, OpenSSHName: "CertificateFile", SupportedInV2: true, MultiValue: true},
		{CanonicalKey: OptionIdentityAgent, OpenSSHName: "IdentityAgent", SupportedInV2: true},
		{CanonicalKey: OptionPubkeyAuthentication, OpenSSHName: "PubkeyAuthentication", SupportedInV2: true},
		{CanonicalKey: OptionPasswordAuthentication, OpenSSHName: "PasswordAuthentication", SupportedInV2: true},
		{
			CanonicalKey:  OptionKbdInteractiveAuthentication,
			OpenSSHName:   "KbdInteractiveAuthentication",
			Aliases:       []string{"ChallengeResponseAuthentication", "challenge_response_authentication"},
			SupportedInV2: true,
		},
		{CanonicalKey: OptionIdentitiesOnly, OpenSSHName: "IdentitiesOnly", SupportedInV2: true},
		{CanonicalKey: OptionPreferredAuthentications, OpenSSHName: "PreferredAuthentications", SupportedInV2: true, AllowList: true},
		{CanonicalKey: OptionBatchMode, OpenSSHName: "BatchMode", SupportedInV2: true},
		{CanonicalKey: OptionHostKeyAlgorithms, OpenSSHName: "HostKeyAlgorithms", SupportedInV2: true, AllowList: true},
		{CanonicalKey: OptionCiphers, OpenSSHName: "Ciphers", SupportedInV2: true, AllowList: true},
		{CanonicalKey: OptionMACs, OpenSSHName: "MACs", SupportedInV2: true, AllowList: true},
		{CanonicalKey: OptionKexAlgorithms, OpenSSHName: "KexAlgorithms", SupportedInV2: true, AllowList: true},
		{CanonicalKey: OptionExitOnForwardFailure, OpenSSHName: "ExitOnForwardFailure", SupportedInV2: true},
		{CanonicalKey: OptionClearAllForwardings, OpenSSHName: "ClearAllForwardings", SupportedInV2: true},
		{CanonicalKey: OptionForwardAgent, OpenSSHName: "ForwardAgent", SupportedInV2: true},
		{CanonicalKey: OptionGatewayPorts, OpenSSHName: "GatewayPorts", SupportedInV2: true},
		{CanonicalKey: OptionStreamLocalBindUnlink, OpenSSHName: "StreamLocalBindUnlink", SupportedInV2: true},
		{CanonicalKey: OptionStreamLocalBindMask, OpenSSHName: "StreamLocalBindMask", SupportedInV2: true},
		{CanonicalKey: OptionForkAfterAuthentication, OpenSSHName: "ForkAfterAuthentication", SupportedInV2: true},
		{CanonicalKey: OptionStdinNull, OpenSSHName: "StdinNull", SupportedInV2: true},
		{CanonicalKey: OptionSessionType, OpenSSHName: "SessionType", SupportedInV2: true},
		{CanonicalKey: OptionTunnel, OpenSSHName: "Tunnel", SupportedInV2: true},
		{CanonicalKey: OptionTunnelDevice, OpenSSHName: "TunnelDevice", SupportedInV2: true},
		{CanonicalKey: OptionRequestTTY, OpenSSHName: "RequestTTY", SupportedInV2: true},
		{CanonicalKey: OptionSendEnv, OpenSSHName: "SendEnv", SupportedInV2: true, MultiValue: true},
		{CanonicalKey: OptionSetEnv, OpenSSHName: "SetEnv", SupportedInV2: true, MultiValue: true},
		{CanonicalKey: OptionRemoteCommand, OpenSSHName: "RemoteCommand", SupportedInV2: true},
		{CanonicalKey: OptionEscapeChar, OpenSSHName: "EscapeChar", SupportedInV2: true},
		{CanonicalKey: OptionLocalForward, OpenSSHName: "LocalForward", SupportedInV2: true, MultiValue: true},
		{CanonicalKey: OptionRemoteForward, OpenSSHName: "RemoteForward", SupportedInV2: true, MultiValue: true},
		{CanonicalKey: OptionDynamicForward, OpenSSHName: "DynamicForward", SupportedInV2: true, MultiValue: true},
		{CanonicalKey: OptionProxyCommand, OpenSSHName: "ProxyCommand", SupportedInV2: true},
		{CanonicalKey: OptionLocalCommand, OpenSSHName: "LocalCommand", SupportedInV2: true},
		{CanonicalKey: OptionPermitLocalCommand, OpenSSHName: "PermitLocalCommand", SupportedInV2: true},
		{CanonicalKey: OptionPort, OpenSSHName: "Port", SupportedInV2: true, TargetDirective: true},
		{CanonicalKey: OptionUser, OpenSSHName: "User", SupportedInV2: true, TargetDirective: true},
		{CanonicalKey: OptionHostName, OpenSSHName: "HostName", SupportedInV2: true, TargetDirective: true},
		{CanonicalKey: OptionProxyJump, OpenSSHName: "ProxyJump", SupportedInV2: true, TargetDirective: true},
	}
}

// CanonicalizeOptionKeys 返回 5 项 canonicalize_* 规范键副本。
func CanonicalizeOptionKeys() []string {
	return []string{
		OptionCanonicalDomains,
		OptionCanonicalizeFallbackLocal,
		OptionCanonicalizeHostname,
		OptionCanonicalizeMaxDots,
		OptionCanonicalizePermittedCNAMEs,
	}
}

// IsCanonicalizeOption 报告任意写法的 OpenSSH 选项名是否属于 5 项 canonicalize_* 选项。
func IsCanonicalizeOption(key string) bool {
	spec, ok := LookupLegacySSHOption(key)
	return ok && spec.Canonicalize
}

// LookupLegacySSHOption 按大小写不敏感方式在单源 57 项规格表中查找旧版 OpenSSH 选项元数据
// （支持规范 snake_case、OpenSSH PascalCase 与旧版别名如 ChallengeResponseAuthentication）。
func LookupLegacySSHOption(key string) (SSHOptionSpec, bool) {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return SSHOptionSpec{}, false
	}
	for _, spec := range AllLegacySSHOptionSpecs() {
		if matchSSHOptionName(spec, trimmed) {
			return spec, true
		}
	}
	return SSHOptionSpec{}, false
}

func matchSSHOptionName(spec SSHOptionSpec, name string) bool {
	if strings.EqualFold(spec.CanonicalKey, name) || strings.EqualFold(spec.OpenSSHName, name) {
		return true
	}
	return slices.ContainsFunc(spec.Aliases, func(alias string) bool {
		return strings.EqualFold(alias, name)
	})
}
