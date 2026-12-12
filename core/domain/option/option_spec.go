package option

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

type (
	//xops:failclosed
	OptionClass uint8
	//xops:failclosed
	OptionKey string
	//xops:failclosed
	StrictHostKeyCheckingMode uint8
	//xops:failclosed
	AddressFamily uint8
	//xops:failclosed
	VerifyHostKeyDNSMode uint8
	//xops:failclosed
	GatewayPortsMode uint8
	//xops:failclosed
	TunnelMode uint8
	//xops:failclosed
	RequestTTYMode uint8
	//xops:failclosed
	SessionTypeMode uint8
)

const (
	OptionClassInvalid OptionClass = iota
	OptionClassTarget
	OptionClassMux
	OptionClassTransport
	OptionClassAuth
	OptionClassTrust
	OptionClassForward
	OptionClassSession
	OptionClassLocalExec
)

const (
	StrictHostKeyCheckingUnset StrictHostKeyCheckingMode = iota
	StrictHostKeyCheckingYes
	StrictHostKeyCheckingNo
	StrictHostKeyCheckingAsk
	StrictHostKeyCheckingAcceptNew
)

const (
	AddressFamilyUnset AddressFamily = iota
	AddressFamilyAny
	AddressFamilyInet
	AddressFamilyInet6
)

const (
	VerifyHostKeyDNSUnset VerifyHostKeyDNSMode = iota
	VerifyHostKeyDNSNo
	VerifyHostKeyDNSYes
	VerifyHostKeyDNSAsk
)

const (
	GatewayPortsUnset GatewayPortsMode = iota
	GatewayPortsNo
	GatewayPortsYes
	GatewayPortsClientSpecified
)

const (
	TunnelUnset TunnelMode = iota
	TunnelNo
	TunnelPointToPoint
	TunnelEthernet
	TunnelYes
)

const (
	RequestTTYUnset RequestTTYMode = iota
	RequestTTYNo
	RequestTTYYes
	RequestTTYForce
	RequestTTYAuto
)

const (
	SessionTypeUnset SessionTypeMode = iota
	SessionTypeDefault
	SessionTypeNone
	SessionTypeSubsystem
)

const (
	OptionKeyInvalid                OptionKey = ""
	KeyHostName                     OptionKey = "hostname"
	KeyPort                         OptionKey = "port"
	KeyUser                         OptionKey = "user"
	KeyProxyJump                    OptionKey = "proxy_jump"
	KeyProxyCommand                 OptionKey = "proxy_command"
	KeyControlMaster                OptionKey = "control_master"
	KeyControlPath                  OptionKey = "control_path"
	KeyControlPersist               OptionKey = "control_persist"
	KeyAddressFamily                OptionKey = "address_family"
	KeyConnectTimeout               OptionKey = "connect_timeout"
	KeyServerAliveInterval          OptionKey = "server_alive_interval"
	KeyServerAliveCountMax          OptionKey = "server_alive_count_max"
	KeyTCPKeepAlive                 OptionKey = "tcp_keep_alive"
	KeyCiphers                      OptionKey = "ciphers"
	KeyMACs                         OptionKey = "macs"
	KeyKexAlgorithms                OptionKey = "kex_algorithms"
	KeyHostKeyAlgorithms            OptionKey = "host_key_algorithms"
	KeyIdentityFile                 OptionKey = "identity_file"
	KeyCertificateFile              OptionKey = "certificate_file"
	KeyIdentityAgent                OptionKey = "identity_agent"
	KeyPubkeyAuthentication         OptionKey = "pubkey_authentication"
	KeyPasswordAuthentication       OptionKey = "password_authentication"
	KeyKbdInteractiveAuthentication OptionKey = "kbd_interactive_authentication"
	KeyIdentitiesOnly               OptionKey = "identities_only"
	KeyPreferredAuthentications     OptionKey = "preferred_authentications"
	KeyBatchMode                    OptionKey = "batch_mode"
	KeyStrictHostKeyChecking        OptionKey = "strict_host_key_checking"
	KeyUserKnownHostsFile           OptionKey = "user_known_hosts_file"
	KeyGlobalKnownHostsFile         OptionKey = "global_known_hosts_file"
	KeyHashKnownHosts               OptionKey = "hash_known_hosts"
	KeyVerifyHostKeyDNS             OptionKey = "verify_host_key_dns"
	KeyForwardAgent                 OptionKey = "forward_agent"
	KeyForwardX11                   OptionKey = "forward_x11"
	KeyForwardX11Trusted            OptionKey = "forward_x11_trusted"
	KeyForwardX11Timeout            OptionKey = "forward_x11_timeout"
	KeyXAuthLocation                OptionKey = "xauth_location"
	KeyLocalForward                 OptionKey = "local_forward"
	KeyRemoteForward                OptionKey = "remote_forward"
	KeyDynamicForward               OptionKey = "dynamic_forward"
	KeyGatewayPorts                 OptionKey = "gateway_ports"
	KeyExitOnForwardFailure         OptionKey = "exit_on_forward_failure"
	KeyClearAllForwardings          OptionKey = "clear_all_forwardings"
	KeyStreamLocalBindUnlink        OptionKey = "stream_local_bind_unlink"
	KeyStreamLocalBindMask          OptionKey = "stream_local_bind_mask"
	KeyTunnel                       OptionKey = "tunnel"
	KeyTunnelDevice                 OptionKey = "tunnel_device"
	KeyRequestTTY                   OptionKey = "request_tty"
	KeySendEnv                      OptionKey = "send_env"
	KeySetEnv                       OptionKey = "set_env"
	KeyRemoteCommand                OptionKey = "remote_command"
	KeyEscapeChar                   OptionKey = "escape_char"
	KeySessionType                  OptionKey = "session_type"
	KeyStdinNull                    OptionKey = "stdin_null"
	KeyForkAfterAuthentication      OptionKey = "fork_after_authentication"
	KeyPermitLocalCommand           OptionKey = "permit_local_command"
	KeyLocalCommand                 OptionKey = "local_command"
)

type OptionSpec struct {
	Key              OptionKey
	OpenSSHName      string
	Class            OptionClass
	WholeLineCommand bool
}

func registeredOptionSpecsArray() [56]OptionSpec {
	return [56]OptionSpec{
		{KeyHostName, "HostName", OptionClassTarget, false},
		{KeyPort, "Port", OptionClassTarget, false},
		{KeyUser, "User", OptionClassTarget, false},
		{KeyProxyJump, "ProxyJump", OptionClassTarget, false},
		{KeyProxyCommand, "ProxyCommand", OptionClassTarget, true},
		{KeyControlMaster, "ControlMaster", OptionClassMux, false},
		{KeyControlPath, "ControlPath", OptionClassMux, false},
		{KeyControlPersist, "ControlPersist", OptionClassMux, false},
		{KeyAddressFamily, "AddressFamily", OptionClassTransport, false},
		{KeyConnectTimeout, "ConnectTimeout", OptionClassTransport, false},
		{KeyServerAliveInterval, "ServerAliveInterval", OptionClassTransport, false},
		{KeyServerAliveCountMax, "ServerAliveCountMax", OptionClassTransport, false},
		{KeyTCPKeepAlive, "TCPKeepAlive", OptionClassTransport, false},
		{KeyCiphers, "Ciphers", OptionClassTransport, false},
		{KeyMACs, "MACs", OptionClassTransport, false},
		{KeyKexAlgorithms, "KexAlgorithms", OptionClassTransport, false},
		{KeyHostKeyAlgorithms, "HostKeyAlgorithms", OptionClassTransport, false},
		{KeyIdentityFile, "IdentityFile", OptionClassAuth, false},
		{KeyCertificateFile, "CertificateFile", OptionClassAuth, false},
		{KeyIdentityAgent, "IdentityAgent", OptionClassAuth, false},
		{KeyPubkeyAuthentication, "PubkeyAuthentication", OptionClassAuth, false},
		{KeyPasswordAuthentication, "PasswordAuthentication", OptionClassAuth, false},
		{KeyKbdInteractiveAuthentication, "KbdInteractiveAuthentication", OptionClassAuth, false},
		{KeyIdentitiesOnly, "IdentitiesOnly", OptionClassAuth, false},
		{KeyPreferredAuthentications, "PreferredAuthentications", OptionClassAuth, false},
		{KeyBatchMode, "BatchMode", OptionClassAuth, false},
		{KeyStrictHostKeyChecking, "StrictHostKeyChecking", OptionClassTrust, false},
		{KeyUserKnownHostsFile, "UserKnownHostsFile", OptionClassTrust, false},
		{KeyGlobalKnownHostsFile, "GlobalKnownHostsFile", OptionClassTrust, false},
		{KeyHashKnownHosts, "HashKnownHosts", OptionClassTrust, false},
		{KeyVerifyHostKeyDNS, "VerifyHostKeyDNS", OptionClassTrust, false},
		{KeyForwardAgent, "ForwardAgent", OptionClassForward, false},
		{KeyForwardX11, "ForwardX11", OptionClassForward, false},
		{KeyForwardX11Trusted, "ForwardX11Trusted", OptionClassForward, false},
		{KeyForwardX11Timeout, "ForwardX11Timeout", OptionClassForward, false},
		{KeyXAuthLocation, "XAuthLocation", OptionClassForward, false},
		{KeyLocalForward, "LocalForward", OptionClassForward, false},
		{KeyRemoteForward, "RemoteForward", OptionClassForward, false},
		{KeyDynamicForward, "DynamicForward", OptionClassForward, false},
		{KeyGatewayPorts, "GatewayPorts", OptionClassForward, false},
		{KeyExitOnForwardFailure, "ExitOnForwardFailure", OptionClassForward, false},
		{KeyClearAllForwardings, "ClearAllForwardings", OptionClassForward, false},
		{KeyStreamLocalBindUnlink, "StreamLocalBindUnlink", OptionClassForward, false},
		{KeyStreamLocalBindMask, "StreamLocalBindMask", OptionClassForward, false},
		{KeyTunnel, "Tunnel", OptionClassForward, false},
		{KeyTunnelDevice, "TunnelDevice", OptionClassForward, false},
		{KeyRequestTTY, "RequestTTY", OptionClassSession, false},
		{KeySendEnv, "SendEnv", OptionClassSession, false},
		{KeySetEnv, "SetEnv", OptionClassSession, false},
		{KeyRemoteCommand, "RemoteCommand", OptionClassSession, true},
		{KeyEscapeChar, "EscapeChar", OptionClassSession, false},
		{KeySessionType, "SessionType", OptionClassSession, false},
		{KeyStdinNull, "StdinNull", OptionClassSession, false},
		{KeyForkAfterAuthentication, "ForkAfterAuthentication", OptionClassSession, false},
		{KeyPermitLocalCommand, "PermitLocalCommand", OptionClassLocalExec, false},
		{KeyLocalCommand, "LocalCommand", OptionClassLocalExec, true},
	}
}

func RegisteredOptionSpecs() []OptionSpec {
	specs := registeredOptionSpecsArray()
	return specs[:]
}

func CanonicalOptionKey(raw string) (OptionKey, bool) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" || len(t) > 64 {
		return OptionKeyInvalid, false
	}
	if strings.EqualFold(t, "ChallengeResponseAuthentication") || strings.EqualFold(t, "challenge_response_authentication") {
		return KeyKbdInteractiveAuthentication, true
	}
	for _, spec := range registeredOptionSpecsArray() {
		if strings.EqualFold(t, spec.OpenSSHName) || strings.EqualFold(t, string(spec.Key)) {
			return spec.Key, true
		}
	}
	return OptionKeyInvalid, false
}

func LookupOptionSpec(key OptionKey) (OptionSpec, bool) {
	if key == OptionKeyInvalid {
		return OptionSpec{}, false
	}
	for _, spec := range registeredOptionSpecsArray() {
		if spec.Key == key {
			return spec, true
		}
	}
	return OptionSpec{}, false
}

func (k OptionKey) IsValid() bool { _, ok := LookupOptionSpec(k); return ok }
func (k OptionKey) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, string(k), k.IsValid(), ErrUnknownOption)
}
func (k OptionKey) MarshalText() ([]byte, error)  { return k.AppendText(nil) }
func (k *OptionKey) UnmarshalText(t []byte) error { return um(k, t, parseOptionKey) }
func parseOptionKey(s string) (OptionKey, error) {
	if key, ok := CanonicalOptionKey(s); ok {
		return key, nil
	}
	return OptionKeyInvalid, domi18n.EF(ErrUnknownOption, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "option"), domi18n.BoundStr("value", s))
}

func ParseStrictHostKeyChecking(s string) (StrictHostKeyCheckingMode, error) {
	return parseStrictHostKeyCheckingCode(s, ErrInvalidOption)
}
func (m StrictHostKeyCheckingMode) IsSet() bool {
	return m >= StrictHostKeyCheckingYes && m <= StrictHostKeyCheckingAcceptNew
}
func (m StrictHostKeyCheckingMode) String() string {
	return enumName(uint8(m), "yes", "no", "ask", "accept-new")
}
func (m StrictHostKeyCheckingMode) AppendText(b []byte) ([]byte, error) { return appEnum(b, m) }
func (m StrictHostKeyCheckingMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *StrictHostKeyCheckingMode) UnmarshalText(t []byte) error {
	return um(m, t, ParseStrictHostKeyChecking)
}

func ParseAddressFamily(s string) (AddressFamily, error) {
	return parseAddressFamilyCode(s, ErrInvalidOption)
}
func (f AddressFamily) IsSet() bool                         { return f >= AddressFamilyAny && f <= AddressFamilyInet6 }
func (f AddressFamily) String() string                      { return enumName(uint8(f), "any", "inet", "inet6") }
func (f AddressFamily) AppendText(b []byte) ([]byte, error) { return appEnum(b, f) }
func (f AddressFamily) MarshalText() ([]byte, error)        { return f.AppendText(nil) }
func (f *AddressFamily) UnmarshalText(t []byte) error       { return um(f, t, ParseAddressFamily) }

func ParseVerifyHostKeyDNS(s string) (VerifyHostKeyDNSMode, error) {
	return parseVerifyHostKeyDNSCode(s, ErrInvalidOption)
}
func (m VerifyHostKeyDNSMode) IsSet() bool {
	return m >= VerifyHostKeyDNSNo && m <= VerifyHostKeyDNSAsk
}
func (m VerifyHostKeyDNSMode) String() string                      { return enumName(uint8(m), "no", "yes", "ask") }
func (m VerifyHostKeyDNSMode) AppendText(b []byte) ([]byte, error) { return appEnum(b, m) }
func (m VerifyHostKeyDNSMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *VerifyHostKeyDNSMode) UnmarshalText(t []byte) error       { return um(m, t, ParseVerifyHostKeyDNS) }

func ParseGatewayPorts(s string) (GatewayPortsMode, error) {
	return parseGatewayPortsCode(s, ErrInvalidOption)
}
func (m GatewayPortsMode) IsSet() bool {
	return m >= GatewayPortsNo && m <= GatewayPortsClientSpecified
}
func (m GatewayPortsMode) String() string {
	return enumName(uint8(m), "no", "yes", "clientspecified")
}
func (m GatewayPortsMode) AppendText(b []byte) ([]byte, error) { return appEnum(b, m) }
func (m GatewayPortsMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *GatewayPortsMode) UnmarshalText(t []byte) error       { return um(m, t, ParseGatewayPorts) }

func ParseTunnelMode(s string) (TunnelMode, error) {
	return parseTunnelCode(s, ErrInvalidOption)
}
func (m TunnelMode) IsSet() bool { return m >= TunnelNo && m <= TunnelYes }
func (m TunnelMode) String() string {
	return enumName(uint8(m), "no", "point-to-point", "ethernet", "yes")
}
func (m TunnelMode) AppendText(b []byte) ([]byte, error) { return appEnum(b, m) }
func (m TunnelMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *TunnelMode) UnmarshalText(t []byte) error       { return um(m, t, ParseTunnelMode) }

func ParseRequestTTYMode(s string) (RequestTTYMode, error) {
	return parseRequestTTYCode(s, ErrInvalidOption)
}
func (m RequestTTYMode) IsSet() bool   { return m >= RequestTTYNo && m <= RequestTTYAuto }
func (m RequestTTYMode) IsValid() bool { return m.IsSet() }
func (m RequestTTYMode) IsZero() bool  { return m == RequestTTYUnset }
func (m RequestTTYMode) String() string {
	return enumName(uint8(m), "no", "yes", "force", "auto")
}
func (m RequestTTYMode) AppendText(b []byte) ([]byte, error) { return appEnum(b, m) }
func (m RequestTTYMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *RequestTTYMode) UnmarshalText(t []byte) error       { return um(m, t, ParseRequestTTYMode) }

func ParseSessionTypeMode(s string) (SessionTypeMode, error) {
	return parseSessionTypeCode(s, ErrInvalidOption)
}
func (m SessionTypeMode) IsSet() bool { return m >= SessionTypeDefault && m <= SessionTypeSubsystem }
func (m SessionTypeMode) String() string {
	return enumName(uint8(m), "default", "none", "subsystem")
}
func (m SessionTypeMode) AppendText(b []byte) ([]byte, error) { return appEnum(b, m) }
func (m SessionTypeMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *SessionTypeMode) UnmarshalText(t []byte) error       { return um(m, t, ParseSessionTypeMode) }

type textToken struct {
	raw   string
	valid bool
}

func (t textToken) IsValid() bool  { return t.valid }
func (t textToken) IsZero() bool   { return !t.valid }
func (t textToken) String() string { return t.raw }
func (t textToken) app(b []byte, err error) ([]byte, error) {
	return appendValidText(b, t.raw, t.valid, err)
}

//xops:opaque
//xops:failclosed
type Username struct{ textToken }

func ParseUsername(raw string) (Username, error) {
	err := validateUsername(raw, ErrInvalidOption)
	if err != nil {
		return Username{}, err
	}
	return Username{textToken{raw, true}}, nil
}
func (u Username) Equal(o Username) bool               { return u.valid && o.valid && u.raw == o.raw }
func (u Username) AppendText(b []byte) ([]byte, error) { return u.app(b, ErrInvalidOption) }
func (u Username) MarshalText() ([]byte, error)        { return u.AppendText(nil) }
func (u *Username) UnmarshalText(t []byte) error       { return um(u, t, ParseUsername) }

//xops:opaque
//xops:failclosed
type HostNameSpec struct{ textToken }

func ParseHostNameSpec(raw string) (HostNameSpec, error) {
	norm, err := parseHostNameRaw(raw, ErrInvalidOption, ErrInvalidPercentInput)
	if err != nil {
		return HostNameSpec{}, err
	}
	return HostNameSpec{textToken{norm, true}}, nil
}

func HostNameSpecFromHost(host netaddr.CanonicalHost) (HostNameSpec, error) {
	if !host.IsValid() {
		return HostNameSpec{}, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "hostname"))
	}
	return HostNameSpec{textToken{strings.ReplaceAll(host.String(), "%", "%%"), true}}, nil
}

//xops:opaque
//xops:failclosed
type OriginalHostSpec struct {
	textToken
	canon algebraic.Option[netaddr.CanonicalHost]
}

func ParseOriginalHost(raw string) (OriginalHostSpec, error) {
	h, canon, err := parseOriginalHostRaw(raw, ErrInvalidEndpoint)
	if err != nil {
		return OriginalHostSpec{}, err
	}
	return OriginalHostSpec{textToken{h, true}, canon}, nil
}
func ParseManagedOriginalHost(raw string) (OriginalHostSpec, error) {
	h, canon, err := parseOriginalHostRaw(raw, ErrInvalidEndpoint)
	if err != nil {
		return OriginalHostSpec{}, err
	}
	return OriginalHostSpec{textToken{h, true}, canon}, nil
}
func OriginalHostFromCanonical(host netaddr.CanonicalHost) (OriginalHostSpec, error) {
	if !host.IsValid() {
		return OriginalHostSpec{}, ErrInvalidEndpoint
	}
	return OriginalHostSpec{textToken{host.String(), true}, algebraic.Some(host)}, nil
}

func (h OriginalHostSpec) Equal(o OriginalHostSpec) bool                { return h.valid && o.valid && h.raw == o.raw }
func (h OriginalHostSpec) CanonicalHost() (netaddr.CanonicalHost, bool) { return h.canon.Get() }
func (h OriginalHostSpec) AppendText(b []byte) ([]byte, error)          { return h.app(b, ErrInvalidEndpoint) }
func (h OriginalHostSpec) MarshalText() ([]byte, error)                 { return h.AppendText(nil) }
func (h *OriginalHostSpec) UnmarshalText(t []byte) error                { return um(h, t, ParseOriginalHost) }

func (h HostNameSpec) ResolveHost(origHost netaddr.CanonicalHost) (z netaddr.CanonicalHost, err error) {
	orig, err := OriginalHostFromCanonical(origHost)
	if err != nil {
		return z, ErrInvalidOption
	}
	return h.ResolveHostFor(orig)
}
func (h HostNameSpec) ResolveHostFor(origHost OriginalHostSpec) (z netaddr.CanonicalHost, err error) {
	if !h.valid || !origHost.valid {
		return z, ErrInvalidOption
	}
	return netaddr.ParseCanonicalHost(strings.NewReplacer("%%", "%", "%h", origHost.raw).Replace(h.raw))
}
func (h HostNameSpec) Equal(o HostNameSpec) bool           { return h.valid && o.valid && h.raw == o.raw }
func (h HostNameSpec) AppendText(b []byte) ([]byte, error) { return h.app(b, ErrInvalidOption) }
func (h HostNameSpec) MarshalText() ([]byte, error)        { return h.AppendText(nil) }
func (h *HostNameSpec) UnmarshalText(t []byte) error       { return um(h, t, ParseHostNameSpec) }

func DefaultCiphers() []string {
	return []string{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"}
}
func DefaultMACs() []string {
	return []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512"}
}
func DefaultKexAlgorithms() []string {
	return []string{
		"mlkem768x25519-sha256",
		"sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group14-sha256",
	}
}
func DefaultHostKeyAlgorithms() []string {
	return []string{
		"ssh-ed25519-cert-v01@openssh.com",
		"ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"ecdsa-sha2-nistp384-cert-v01@openssh.com",
		"ecdsa-sha2-nistp521-cert-v01@openssh.com",
		"rsa-sha2-512-cert-v01@openssh.com",
		"rsa-sha2-256-cert-v01@openssh.com",
		"ssh-ed25519",
		"ecdsa-sha2-nistp256",
		"ecdsa-sha2-nistp384",
		"ecdsa-sha2-nistp521",
		"rsa-sha2-512",
		"rsa-sha2-256",
	}
}
