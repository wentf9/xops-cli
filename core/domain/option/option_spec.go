package option

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

// OptionClass、OptionKey 与各项 OpenSSH 强类型枚举（零值失败关闭，全部由 optparse 单一事实源派生）。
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
	OptionClassInvalid   OptionClass = OptionClass(optparse.ClassInvalid)
	OptionClassTarget    OptionClass = OptionClass(optparse.ClassTarget)
	OptionClassMux       OptionClass = OptionClass(optparse.ClassMux)
	OptionClassTransport OptionClass = OptionClass(optparse.ClassTransport)
	OptionClassAuth      OptionClass = OptionClass(optparse.ClassAuth)
	OptionClassTrust     OptionClass = OptionClass(optparse.ClassTrust)
	OptionClassForward   OptionClass = OptionClass(optparse.ClassForward)
	OptionClassSession   OptionClass = OptionClass(optparse.ClassSession)
	OptionClassLocalExec OptionClass = OptionClass(optparse.ClassLocalExec)

	StrictHostKeyCheckingUnset     StrictHostKeyCheckingMode = StrictHostKeyCheckingMode(optparse.StrictHostKeyUnset)
	StrictHostKeyCheckingYes       StrictHostKeyCheckingMode = StrictHostKeyCheckingMode(optparse.StrictHostKeyYes)
	StrictHostKeyCheckingNo        StrictHostKeyCheckingMode = StrictHostKeyCheckingMode(optparse.StrictHostKeyNo)
	StrictHostKeyCheckingAsk       StrictHostKeyCheckingMode = StrictHostKeyCheckingMode(optparse.StrictHostKeyAsk)
	StrictHostKeyCheckingAcceptNew StrictHostKeyCheckingMode = StrictHostKeyCheckingMode(optparse.StrictHostKeyAcceptNew)

	AddressFamilyUnset AddressFamily = AddressFamily(optparse.AddressFamilyUnset)
	AddressFamilyAny   AddressFamily = AddressFamily(optparse.AddressFamilyAny)
	AddressFamilyInet  AddressFamily = AddressFamily(optparse.AddressFamilyInet)
	AddressFamilyInet6 AddressFamily = AddressFamily(optparse.AddressFamilyInet6)

	VerifyHostKeyDNSUnset VerifyHostKeyDNSMode = VerifyHostKeyDNSMode(optparse.VerifyHostKeyDNSUnset)
	VerifyHostKeyDNSNo    VerifyHostKeyDNSMode = VerifyHostKeyDNSMode(optparse.VerifyHostKeyDNSNo)
	VerifyHostKeyDNSYes   VerifyHostKeyDNSMode = VerifyHostKeyDNSMode(optparse.VerifyHostKeyDNSYes)
	VerifyHostKeyDNSAsk   VerifyHostKeyDNSMode = VerifyHostKeyDNSMode(optparse.VerifyHostKeyDNSAsk)

	GatewayPortsUnset           GatewayPortsMode = GatewayPortsMode(optparse.GatewayPortsUnset)
	GatewayPortsNo              GatewayPortsMode = GatewayPortsMode(optparse.GatewayPortsNo)
	GatewayPortsYes             GatewayPortsMode = GatewayPortsMode(optparse.GatewayPortsYes)
	GatewayPortsClientSpecified GatewayPortsMode = GatewayPortsMode(optparse.GatewayPortsClientSpecified)

	TunnelUnset        TunnelMode = TunnelMode(optparse.TunnelUnset)
	TunnelNo           TunnelMode = TunnelMode(optparse.TunnelNo)
	TunnelPointToPoint TunnelMode = TunnelMode(optparse.TunnelPointToPoint)
	TunnelEthernet     TunnelMode = TunnelMode(optparse.TunnelEthernet)
	TunnelYes          TunnelMode = TunnelMode(optparse.TunnelYes)

	RequestTTYUnset RequestTTYMode = RequestTTYMode(optparse.RequestTTYUnset)
	RequestTTYNo    RequestTTYMode = RequestTTYMode(optparse.RequestTTYNo)
	RequestTTYYes   RequestTTYMode = RequestTTYMode(optparse.RequestTTYYes)
	RequestTTYForce RequestTTYMode = RequestTTYMode(optparse.RequestTTYForce)
	RequestTTYAuto  RequestTTYMode = RequestTTYMode(optparse.RequestTTYAuto)

	SessionTypeUnset     SessionTypeMode = SessionTypeMode(optparse.SessionTypeUnset)
	SessionTypeDefault   SessionTypeMode = SessionTypeMode(optparse.SessionTypeDefault)
	SessionTypeNone      SessionTypeMode = SessionTypeMode(optparse.SessionTypeNone)
	SessionTypeSubsystem SessionTypeMode = SessionTypeMode(optparse.SessionTypeSubsystem)
)

const (
	OptionKeyInvalid                OptionKey = ""
	KeyHostName                     OptionKey = "hostname"
	KeyPort                         OptionKey = "port"
	KeyUser                         OptionKey = "user"
	KeyProxyJump                    OptionKey = "proxy_jump"
	KeyProxyCommand                 OptionKey = "proxy_command"
	KeyCanonicalizeHostname         OptionKey = "canonicalize_hostname"
	KeyCanonicalDomains             OptionKey = "canonical_domains"
	KeyCanonicalizeMaxDots          OptionKey = "canonicalize_max_dots"
	KeyCanonicalizeFallbackLocal    OptionKey = "canonicalize_fallback_local"
	KeyCanonicalizePermittedCNAMEs  OptionKey = "canonicalize_permitted_cnames"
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

// OptionSpec 描述单个已注册 OpenSSH 选项的元数据。
type OptionSpec struct {
	Key              OptionKey   // 规范化 snake_case 键名
	OpenSSHName      string      // 标准 OpenSSH ssh_config(5) 关键字
	Class            OptionClass // 所属安全与功能分类
	WholeLineCommand bool        // 指示值保留整行命令语义
}

// RegisteredOptionSpecs 返回当前已注册的全部 57 项 OpenSSH 选项元数据副本。
func RegisteredOptionSpecs() []OptionSpec {
	raw := optparse.RegisteredSpecs()
	out := make([]OptionSpec, len(raw))
	for i, e := range raw {
		out[i] = OptionSpec{OptionKey(e.Key), e.OpenSSHName, OptionClass(e.Class), e.WholeLineCommand}
	}
	return out
}

// CanonicalOptionKey 与 LookupOptionSpec 提供已注册 OpenSSH 选项的归一化与元数据查询。
func CanonicalOptionKey(raw string) (OptionKey, bool) {
	k, ok := optparse.CanonicalKey(raw)
	return OptionKey(k), ok
}
func LookupOptionSpec(key OptionKey) (OptionSpec, bool) {
	e, ok := optparse.LookupSpec(string(key))
	return pickIf(ok, OptionSpec{OptionKey(e.Key), e.OpenSSHName, OptionClass(e.Class), e.WholeLineCommand}, OptionSpec{}), ok
}

// OptionKey 校验与文本编解码方法。
func (k OptionKey) IsValid() bool { _, ok := LookupOptionSpec(k); return ok }
func (k OptionKey) AppendText(b []byte) ([]byte, error) {
	return optparse.AppendValidText(b, string(k), k.IsValid(), ErrUnknownOption)
}
func (k OptionKey) MarshalText() ([]byte, error)  { return k.AppendText(nil) }
func (k *OptionKey) UnmarshalText(t []byte) error { return um(k, t, parseOptionKey) }
func parseOptionKey(s string) (OptionKey, error) {
	if key, ok := CanonicalOptionKey(s); ok {
		return key, nil
	}
	return OptionKeyInvalid, domi18n.EF(ErrUnknownOption, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "option"), domi18n.BoundStr("value", s))
}
func pe[T ~uint8](s string, fn func(string, error) (uint8, error)) (T, error) {
	c, err := fn(s, ErrInvalidOption)
	return T(c), err
}

// ParseStrictHostKeyChecking、ParseAddressFamily、ParseVerifyHostKeyDNS、ParseGatewayPorts、
// ParseTunnelMode、ParseRequestTTYMode 与 ParseSessionTypeMode 解析各强类型 OpenSSH 枚举（零值失败关闭）。
func ParseStrictHostKeyChecking(s string) (StrictHostKeyCheckingMode, error) {
	return pe[StrictHostKeyCheckingMode](s, optparse.ParseStrictHostKeyCheckingCode)
}
func (m StrictHostKeyCheckingMode) IsSet() bool {
	return m >= StrictHostKeyCheckingYes && m <= StrictHostKeyCheckingAcceptNew
}
func (m StrictHostKeyCheckingMode) String() string {
	return optparse.EnumName(uint8(m), "yes", "no", "ask", "accept-new")
}
func (m StrictHostKeyCheckingMode) AppendText(b []byte) ([]byte, error) { return appEnum(b, m) }
func (m StrictHostKeyCheckingMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *StrictHostKeyCheckingMode) UnmarshalText(t []byte) error {
	return um(m, t, ParseStrictHostKeyChecking)
}

func ParseAddressFamily(s string) (AddressFamily, error) {
	return pe[AddressFamily](s, optparse.ParseAddressFamilyCode)
}
func (f AddressFamily) IsSet() bool                         { return f >= AddressFamilyAny && f <= AddressFamilyInet6 }
func (f AddressFamily) String() string                      { return optparse.EnumName(uint8(f), "any", "inet", "inet6") }
func (f AddressFamily) AppendText(b []byte) ([]byte, error) { return appEnum(b, f) }
func (f AddressFamily) MarshalText() ([]byte, error)        { return f.AppendText(nil) }
func (f *AddressFamily) UnmarshalText(t []byte) error       { return um(f, t, ParseAddressFamily) }

func ParseVerifyHostKeyDNS(s string) (VerifyHostKeyDNSMode, error) {
	return pe[VerifyHostKeyDNSMode](s, optparse.ParseVerifyHostKeyDNSCode)
}
func (m VerifyHostKeyDNSMode) IsSet() bool {
	return m >= VerifyHostKeyDNSNo && m <= VerifyHostKeyDNSAsk
}
func (m VerifyHostKeyDNSMode) String() string                      { return optparse.EnumName(uint8(m), "no", "yes", "ask") }
func (m VerifyHostKeyDNSMode) AppendText(b []byte) ([]byte, error) { return appEnum(b, m) }
func (m VerifyHostKeyDNSMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *VerifyHostKeyDNSMode) UnmarshalText(t []byte) error       { return um(m, t, ParseVerifyHostKeyDNS) }

func ParseGatewayPorts(s string) (GatewayPortsMode, error) {
	return pe[GatewayPortsMode](s, optparse.ParseGatewayPortsCode)
}
func (m GatewayPortsMode) IsSet() bool {
	return m >= GatewayPortsNo && m <= GatewayPortsClientSpecified
}
func (m GatewayPortsMode) String() string {
	return optparse.EnumName(uint8(m), "no", "yes", "clientspecified")
}
func (m GatewayPortsMode) AppendText(b []byte) ([]byte, error) { return appEnum(b, m) }
func (m GatewayPortsMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *GatewayPortsMode) UnmarshalText(t []byte) error       { return um(m, t, ParseGatewayPorts) }

func ParseTunnelMode(s string) (TunnelMode, error) {
	return pe[TunnelMode](s, optparse.ParseTunnelCode)
}
func (m TunnelMode) IsSet() bool { return m >= TunnelNo && m <= TunnelYes }
func (m TunnelMode) String() string {
	return optparse.EnumName(uint8(m), "no", "point-to-point", "ethernet", "yes")
}
func (m TunnelMode) AppendText(b []byte) ([]byte, error) { return appEnum(b, m) }
func (m TunnelMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *TunnelMode) UnmarshalText(t []byte) error       { return um(m, t, ParseTunnelMode) }

func ParseRequestTTYMode(s string) (RequestTTYMode, error) {
	return pe[RequestTTYMode](s, optparse.ParseRequestTTYCode)
}
func (m RequestTTYMode) IsSet() bool { return m >= RequestTTYNo && m <= RequestTTYAuto }
func (m RequestTTYMode) String() string {
	return optparse.EnumName(uint8(m), "no", "yes", "force", "auto")
}
func (m RequestTTYMode) AppendText(b []byte) ([]byte, error) { return appEnum(b, m) }
func (m RequestTTYMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *RequestTTYMode) UnmarshalText(t []byte) error       { return um(m, t, ParseRequestTTYMode) }

func ParseSessionTypeMode(s string) (SessionTypeMode, error) {
	return pe[SessionTypeMode](s, optparse.ParseSessionTypeCode)
}
func (m SessionTypeMode) IsSet() bool { return m >= SessionTypeDefault && m <= SessionTypeSubsystem }
func (m SessionTypeMode) String() string {
	return optparse.EnumName(uint8(m), "default", "none", "subsystem")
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
	return optparse.AppendValidText(b, t.raw, t.valid, err)
}

// Username 表示经严格校验的 SSH 用户名值对象；零值恒无效。
//
//xops:opaque
//xops:failclosed
type Username struct{ textToken }

// ParseUsername 校验 SSH 用户名（拒绝空白、控制字符、'.'/'..'、'/'、':'、'['、']'、'@'、前导 '-' 与 Shell 元字符）。
func ParseUsername(raw string) (Username, error) {
	err := optparse.ValidateUsername(raw, ErrInvalidOption)
	return pickIf(err == nil, Username{textToken{raw, true}}, Username{}), err
}
func (u Username) Equal(o Username) bool               { return u.valid && o.valid && u.raw == o.raw }
func (u Username) AppendText(b []byte) ([]byte, error) { return u.app(b, ErrInvalidOption) }
func (u Username) MarshalText() ([]byte, error)        { return u.AppendText(nil) }
func (u *Username) UnmarshalText(t []byte) error       { return um(u, t, ParseUsername) }

// HostNameSpec 表示 OpenSSH HostName 指令值（规范字面主机或 %h 模板，字面 '%' 统一按 '%%' 规范化存储）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type HostNameSpec struct{ textToken }

// ParseHostNameSpec 按 OpenSSH 模板语法解析 HostName（仅允许 %% 与 %h；含 %h 时探针校验，字面主机经 % -> %% 规范存储）。
func ParseHostNameSpec(raw string) (HostNameSpec, error) {
	norm, err := optparse.ParseHostNameRaw(raw, ErrInvalidOption, ErrInvalidPercentInput)
	return pickIf(err == nil, HostNameSpec{textToken{norm, true}}, HostNameSpec{}), err
}

// HostNameSpecFromHost 由已校验字面 netaddr.CanonicalHost 构造 HostNameSpec（% -> %% 规范存储，保证带区 IPv6 双射往返）。
func HostNameSpecFromHost(host netaddr.CanonicalHost) (HostNameSpec, error) {
	if !host.IsValid() {
		return HostNameSpec{}, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "hostname"))
	}
	return HostNameSpec{textToken{strings.ReplaceAll(host.String(), "%", "%%"), true}}, nil
}

// OriginalHostSpec 表示经严格校验的 SSH 原始主机名、IP 或 OpenSSH Host 别名（供 %n 展开与审计留痕）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type OriginalHostSpec struct {
	textToken
	canon algebraic.Option[netaddr.CanonicalHost]
}

// ParseOriginalHost、ParseManagedOriginalHost 与 OriginalHostFromCanonical 构造原始主机/别名值对象。
func ParseOriginalHost(raw string) (OriginalHostSpec, error) {
	h, canon, err := optparse.ParseOriginalHostRaw(raw, ErrInvalidEndpoint)
	return pickIf(err == nil, OriginalHostSpec{textToken{h, true}, canon}, OriginalHostSpec{}), err
}
func ParseManagedOriginalHost(raw string) (OriginalHostSpec, error) {
	h, canon, err := optparse.ParseManagedOriginalHostRaw(raw, ErrInvalidEndpoint)
	return pickIf(err == nil, OriginalHostSpec{textToken{h, true}, canon}, OriginalHostSpec{}), err
}
func OriginalHostFromCanonical(host netaddr.CanonicalHost) (OriginalHostSpec, error) {
	if !host.IsValid() {
		return OriginalHostSpec{}, ErrInvalidEndpoint
	}
	return OriginalHostSpec{textToken{host.String(), true}, algebraic.Some(host)}, nil
}

// OriginalHostSpec 只读访问器与文本编解码方法。
func (h OriginalHostSpec) Equal(o OriginalHostSpec) bool                { return h.valid && o.valid && h.raw == o.raw }
func (h OriginalHostSpec) CanonicalHost() (netaddr.CanonicalHost, bool) { return h.canon.Get() }
func (h OriginalHostSpec) AppendText(b []byte) ([]byte, error)          { return h.app(b, ErrInvalidEndpoint) }
func (h OriginalHostSpec) MarshalText() ([]byte, error)                 { return h.AppendText(nil) }
func (h *OriginalHostSpec) UnmarshalText(t []byte) error                { return um(h, t, ParseOriginalHost) }

// ResolveHost 与 ResolveHostFor 基于规范主机或 OpenSSH 别名展开 HostNameSpec 为 netaddr.CanonicalHost。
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

// DefaultCiphers、DefaultMACs、DefaultKexAlgorithms 与 DefaultHostKeyAlgorithms 返回现代安全默认算法列表副本。
func DefaultCiphers() []string           { return optparse.DefaultCiphers() }
func DefaultMACs() []string              { return optparse.DefaultMACs() }
func DefaultKexAlgorithms() []string     { return optparse.DefaultKexAlgorithms() }
func DefaultHostKeyAlgorithms() []string { return optparse.DefaultHostKeyAlgorithms() }
