package plan

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
)

type proxyRouteWire struct{ route option.ProxyRoute }

func (p proxyRouteWire) IsZero() bool {
	return p.route == nil || option.EqualProxyRoute(p.route, option.NewProxyUnset())
}
func (p proxyRouteWire) MarshalJSONTo(enc *jsontext.Encoder) error {
	return option.MarshalProxyRouteTo(enc, p.route)
}
func (p *proxyRouteWire) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	r, err := option.UnmarshalProxyRouteFrom(dec)
	if err != nil {
		p.route = nil
		return err
	}
	p.route = r
	return nil
}

type localCmdWire struct {
	cmd algebraic.Option[option.SanitizedCmd]
}

func (l localCmdWire) IsZero() bool { return l.cmd.IsNone() }
func (l localCmdWire) MarshalJSONTo(enc *jsontext.Encoder) error {
	c, ok := l.cmd.Get()
	if !ok {
		return enc.WriteToken(jsontext.Null)
	}
	if !c.IsValid() {
		return ErrInvalidTransportPolicy
	}
	return jsonv2.MarshalEncode(enc, c.String())
}
func (l *localCmdWire) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if l == nil || dec == nil {
		return ErrNilReceiver
	}
	l.cmd = algebraic.None[option.SanitizedCmd]()
	if dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		return err
	}
	var raw string
	if err := jsonv2.UnmarshalDecode(dec, &raw); err != nil {
		return err
	}
	c, err := option.NewLocalSanitizedCmd(raw)
	if err != nil {
		return domi18n.WrapSentinel(ErrInvalidTransportPolicy, err)
	}
	l.cmd = algebraic.Some(c)
	return nil
}

type transportPolicyWire struct {
	Ciphers                      []string                                           `json:"ciphers"`
	MACs                         []string                                           `json:"macs"`
	KexAlgorithms                []string                                           `json:"kex_algorithms"`
	HostKeyAlgorithms            []string                                           `json:"host_key_algorithms"`
	AddressFamily                algebraic.Option[option.AddressFamily]             `json:"address_family"`
	TCPKeepAlive                 algebraic.Option[bool]                             `json:"tcp_keep_alive"`
	StrictHostKeyChecking        algebraic.Option[option.StrictHostKeyCheckingMode] `json:"strict_host_key_checking"`
	UserKnownHostsFiles          option.KnownHostsList                              `json:"user_known_hosts_files,omitzero"`
	GlobalKnownHostsFiles        option.KnownHostsList                              `json:"global_known_hosts_files,omitzero"`
	HashKnownHosts               bool                                               `json:"hash_known_hosts,omitzero"`
	VerifyHostKeyDNS             algebraic.Option[option.VerifyHostKeyDNSMode]      `json:"verify_host_key_dns"`
	IdentityFiles                option.PathList                                    `json:"identity_files,omitzero"`
	CertificateFiles             option.PathList                                    `json:"certificate_files,omitzero"`
	IdentityAgent                algebraic.Option[option.IdentityAgentSpec]         `json:"identity_agent,omitzero"`
	PubkeyAuthentication         algebraic.Option[bool]                             `json:"pubkey_authentication"`
	PasswordAuthentication       algebraic.Option[bool]                             `json:"password_authentication"`
	KbdInteractiveAuthentication algebraic.Option[bool]                             `json:"kbd_interactive_authentication"`
	IdentitiesOnly               bool                                               `json:"identities_only,omitzero"`
	PreferredAuthentications     algebraic.Option[option.PreferredAuthList]         `json:"preferred_authentications,omitzero"`
	BatchMode                    bool                                               `json:"batch_mode,omitzero"`
	ForwardAgent                 bool                                               `json:"forward_agent,omitzero"`
	ConnectTimeout               algebraic.Option[algebraic.Duration]               `json:"connect_timeout,omitzero"`
	ServerAliveInterval          algebraic.Option[algebraic.Duration]               `json:"server_alive_interval"`
	ServerAliveCountMax          algebraic.Option[uint32]                           `json:"server_alive_count_max"`
	ProxyRoute                   proxyRouteWire                                     `json:"proxy_route,omitzero"`
	ControlPolicy                option.ControlPolicy                               `json:"control_policy,omitzero"`
	SendEnv                      option.EnvFilter                                   `json:"send_env,omitzero"`
	PermitLocalCommand           bool                                               `json:"permit_local_command,omitzero"`
	LocalCommand                 localCmdWire                                       `json:"local_command,omitzero"`
}

// MarshalJSONTo 实现 TransportPolicySpec 的 json/v2 确定性编码。
func (t TransportPolicySpec) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !t.IsValid() {
		return ErrInvalidTransportPolicy
	}
	return jsonv2.MarshalEncode(enc, transportPolicyWire{
		Ciphers: t.ciphers, MACs: t.macs, KexAlgorithms: t.kexAlgorithms, HostKeyAlgorithms: t.hostKeyAlgorithms,
		AddressFamily:                algebraic.Some(t.addressFamily),
		TCPKeepAlive:                 algebraic.Some(t.tcpKeepAlive),
		StrictHostKeyChecking:        algebraic.Some(t.strictHostKeyChecking),
		UserKnownHostsFiles:          t.userKnownHostsFiles,
		GlobalKnownHostsFiles:        t.globalKnownHostsFiles,
		HashKnownHosts:               t.hashKnownHosts,
		VerifyHostKeyDNS:             algebraic.Some(t.verifyHostKeyDNS),
		IdentityFiles:                t.identityFiles,
		CertificateFiles:             t.certificateFiles,
		IdentityAgent:                t.identityAgent,
		PubkeyAuthentication:         algebraic.Some(t.pubkeyAuthentication),
		PasswordAuthentication:       algebraic.Some(t.passwordAuthentication),
		KbdInteractiveAuthentication: algebraic.Some(t.kbdInteractiveAuthentication),
		IdentitiesOnly:               t.identitiesOnly,
		PreferredAuthentications:     t.preferredAuthentications,
		BatchMode:                    t.batchMode,
		ForwardAgent:                 t.forwardAgent,
		ConnectTimeout:               t.connectTimeout,
		ServerAliveInterval:          algebraic.Some(t.serverAliveInterval),
		ServerAliveCountMax:          algebraic.Some(t.serverAliveCountMax),
		ProxyRoute:                   proxyRouteWire{t.proxyRoute},
		ControlPolicy:                t.controlPolicy,
		SendEnv:                      t.sendEnv,
		PermitLocalCommand:           t.permitLocalCommand,
		LocalCommand:                 localCmdWire{t.localCommand},
	})
}

// UnmarshalJSONFrom 实现 TransportPolicySpec 的失败关闭 json/v2 解码。
func (t *TransportPolicySpec) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(t, dec, ErrInvalidTransportPolicy, decodeTransportPolicyWire)
}

func decodeTransportPolicyWire(w transportPolicyWire) (TransportPolicySpec, error) {
	req, err := extractRequiredTransportFields(w)
	if err != nil {
		return TransportPolicySpec{}, err
	}
	if err := validateTransportWireConstraints(w, req.sal); err != nil {
		return TransportPolicySpec{}, err
	}
	lc, err := validateLocalCommandWire(w.PermitLocalCommand, w.LocalCommand.cmd)
	if err != nil {
		return TransportPolicySpec{}, err
	}
	return TransportPolicySpec{
		ciphers: slices.Clone(w.Ciphers), macs: slices.Clone(w.MACs),
		kexAlgorithms: slices.Clone(w.KexAlgorithms), hostKeyAlgorithms: slices.Clone(w.HostKeyAlgorithms),
		addressFamily: req.af, tcpKeepAlive: req.tcpKA,
		strictHostKeyChecking: req.shkc, userKnownHostsFiles: w.UserKnownHostsFiles,
		globalKnownHostsFiles: w.GlobalKnownHostsFiles, hashKnownHosts: w.HashKnownHosts,
		verifyHostKeyDNS: req.vhkDNS, identityFiles: w.IdentityFiles, certificateFiles: w.CertificateFiles,
		identityAgent: w.IdentityAgent, pubkeyAuthentication: req.pubAuth,
		passwordAuthentication: req.pwAuth, kbdInteractiveAuthentication: req.kbdAuth,
		identitiesOnly: w.IdentitiesOnly, preferredAuthentications: w.PreferredAuthentications,
		batchMode: w.BatchMode, forwardAgent: w.ForwardAgent,
		connectTimeout: w.ConnectTimeout, serverAliveInterval: req.sal, serverAliveCountMax: req.sacm,
		proxyRoute: option.ComposeProxyRoute(w.ProxyRoute.route, nil), controlPolicy: w.ControlPolicy,
		sendEnv: w.SendEnv, permitLocalCommand: w.PermitLocalCommand, localCommand: lc, valid: true,
	}, nil
}

type requiredTransportFields struct {
	af      option.AddressFamily
	tcpKA   bool
	shkc    option.StrictHostKeyCheckingMode
	vhkDNS  option.VerifyHostKeyDNSMode
	pubAuth bool
	pwAuth  bool
	kbdAuth bool
	sal     algebraic.Duration
	sacm    uint32
}

func extractRequiredTransportFields(w transportPolicyWire) (requiredTransportFields, error) {
	af, okAF := w.AddressFamily.Get()
	tcpKA, okKA := w.TCPKeepAlive.Get()
	shkc, okS := w.StrictHostKeyChecking.Get()
	vhkDNS, okDNS := w.VerifyHostKeyDNS.Get()
	pubAuth, okPub := w.PubkeyAuthentication.Get()
	pwAuth, okPW := w.PasswordAuthentication.Get()
	kbdAuth, okKbd := w.KbdInteractiveAuthentication.Get()
	sal, okA := w.ServerAliveInterval.Get()
	sacm, okC := w.ServerAliveCountMax.Get()
	if !okAF || !okKA || !okS || !okDNS || !okPub || !okPW || !okKbd || !okA || !okC ||
		!af.IsSet() || !shkc.IsSet() || !vhkDNS.IsSet() ||
		len(w.Ciphers) == 0 || len(w.MACs) == 0 || len(w.KexAlgorithms) == 0 || len(w.HostKeyAlgorithms) == 0 {
		return requiredTransportFields{}, domi18n.EF(ErrInvalidTransportPolicy, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", "transport_policy"))
	}
	return requiredTransportFields{af, tcpKA, shkc, vhkDNS, pubAuth, pwAuth, kbdAuth, sal, sacm}, nil
}

func validateTransportWireConstraints(w transportPolicyWire, sal algebraic.Duration) error {
	if sal.IsNegative() {
		return domi18n.EF(ErrInvalidTransportPolicy, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "server_alive_interval"))
	}
	if ct, ok := w.ConnectTimeout.Get(); ok && ct.IsNegative() {
		return domi18n.EF(ErrInvalidTransportPolicy, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "connect_timeout"))
	}
	if ia, ok := w.IdentityAgent.Get(); ok && !ia.IsValid() {
		return domi18n.EF(ErrInvalidTransportPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "identity_agent"))
	}
	if pa, ok := w.PreferredAuthentications.Get(); ok && !pa.IsValid() {
		return domi18n.EF(ErrInvalidTransportPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "preferred_authentications"))
	}
	if err := option.ValidateProxyRoute(w.ProxyRoute.route); err != nil {
		return domi18n.WrapSentinel(ErrInvalidTransportPolicy, err)
	}
	for _, list := range [4][]string{w.Ciphers, w.MACs, w.KexAlgorithms, w.HostKeyAlgorithms} {
		if err := validateExactAlgoList(list); err != nil {
			return err
		}
	}
	return nil
}

// validateExactAlgoList 复用 core/domain/option 的唯一规范算法解析器校验解码后的精确算法列表：
// 拒绝空项、逗号、空白、通配符、增删前缀（+/-/^）、非 ASCII 与重复算法名。
func validateExactAlgoList(list []string) error {
	if len(list) == 0 {
		return domi18n.EF(ErrInvalidTransportPolicy, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "algorithms"))
	}
	for _, item := range list {
		if item == "" || strings.ContainsRune(item, ',') || strings.ContainsFunc(item, unicode.IsSpace) {
			return domi18n.EF(ErrInvalidTransportPolicy, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "algorithm"), domi18n.BoundStr("value", item))
		}
	}
	pol, err := option.ParseAlgoPolicy(strings.Join(list, ","))
	if err != nil || !pol.IsExact() || !slices.Equal(pol.Tokens(), list) {
		return domi18n.EF(ErrInvalidTransportPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "algorithms"))
	}
	return nil
}

func validateLocalCommandWire(permit bool, opt algebraic.Option[option.SanitizedCmd]) (algebraic.Option[option.SanitizedCmd], error) {
	if !permit {
		return algebraic.None[option.SanitizedCmd](), nil
	}
	if c, ok := opt.Get(); ok && !c.IsValid() {
		return algebraic.None[option.SanitizedCmd](), domi18n.EF(ErrInvalidTransportPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_command"))
	}
	return opt, nil
}
