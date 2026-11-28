package option

import (
	"cmp"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

type (
	pathListJSON struct {
		State      string      `json:"state"`
		Items      []PathEntry `json:"items,omitzero"`
		Terminated bool        `json:"terminated,omitzero"`
	}
	proxyRouteJSON struct {
		Kind        string      `json:"kind"`
		Scope       string      `json:"scope,omitzero"`
		Hops        []HopTarget `json:"hops,omitzero"`
		Command     string      `json:"command,omitzero"`
		ShadowedCmd string      `json:"shadowed_cmd,omitzero"`
		ShadowedOff bool        `json:"shadowed_disabled,omitzero"`
	}
	effectivePolicyJSON struct {
		Origin            OriginKind       `json:"origin"`
		Endpoint          netaddr.Endpoint `json:"endpoint"`
		OriginalHost      OriginalHostSpec `json:"original_host"`
		Options           OptionLayer      `json:"options"`
		Ciphers           []string         `json:"ciphers"`
		MACs              []string         `json:"macs"`
		KexAlgorithms     []string         `json:"kex_algorithms"`
		HostKeyAlgorithms []string         `json:"host_key_algorithms"`
	}
)

func mNull(enc *jsontext.Encoder, unset, valid bool, badErr error, wire any) error {
	return optparse.MarshalNullOrWire(enc, unset, valid, badErr, wire)
}
func marshalPathJSON(enc *jsontext.Encoder, st PathListState, items []PathEntry, term bool) error {
	return mNull(enc, st == PathListUnset, st == PathListDisabled || st == PathListSet, ErrInvalidPathList,
		pathListJSON{pickIf(st == PathListDisabled, "disabled", "set"), items, term})
}
func decodePathWire(w pathListJSON, allowTerm bool) (PathListState, []PathEntry, error) {
	code, err := optparse.DecodePathStateCode(w.State, len(w.Items), w.Terminated, allowTerm, ErrInvalidPathList)
	if err != nil || code != optparse.PathListSet {
		return PathListState(code), nil, err
	}
	dedup, err := dedupPathEntries(w.Items)
	return PathListSet, dedup, err
}

// MarshalJSONTo 与 UnmarshalJSONFrom 实现全部容器选项值对象的 json/v2 确定性编解码。
func (p PathList) MarshalJSONTo(e *jsontext.Encoder) error {
	return marshalPathJSON(e, p.state, p.items, p.Terminated())
}
func (p *PathList) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(p, d, UnsetPathList, decPathList)
}
func decPathList(w pathListJSON) (PathList, error) {
	st, items, err := decodePathWire(w, true)
	return PathList{pathSetBase{st, items}, st == PathListDisabled || w.Terminated}, err
}
func (k KnownHostsList) MarshalJSONTo(e *jsontext.Encoder) error {
	return marshalPathJSON(e, k.state, k.items, false)
}
func (k *KnownHostsList) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(k, d, UnsetKnownHostsList, decKHList)
}
func decKHList(w pathListJSON) (KnownHostsList, error) {
	st, items, err := decodePathWire(w, false)
	return KnownHostsList{pathSetBase{st, items}}, err
}
func (p AlgoPolicy) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, p.op == AlgoOpUnset, p.op.IsSet(), ErrInvalidAlgoPolicy, optparse.AlgoPolicyWire{Op: p.op.String(), Tokens: p.tokens})
}
func (p *AlgoPolicy) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(p, d, UnsetAlgoPolicy, decAlgoWire)
}
func (f EnvFilter) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, f.IsUnset(), true, ErrInvalidEnvFilter, optparse.EnvFilterWire{Clear: f.clear, Added: f.added})
}
func (f *EnvFilter) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(f, d, UnsetEnvFilter, decEnvFilterWire)
}
func (c ControlPolicy) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, c.IsUnset(), true, ErrInvalidControlPolicy, optparse.ControlPolicyWire{Master: c.Master().String(), Path: c.path.String(), LiteralPath: c.path.IsLiteral(), Persist: c.persist.String()})
}
func (c *ControlPolicy) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(c, d, UnsetControlPolicy, decCtrlWire)
}
func (l ForwardList) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, l.IsUnset(), l.allValid(true), ErrInvalidOption, l.RawItems())
}
func (l *ForwardList) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(l, d, UnsetForwardList, ParseRemoteForwardList)
}
func (l DynamicForwardList) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, l.IsUnset(), l.allValid(), ErrInvalidOption, l.RawItems())
}
func (l *DynamicForwardList) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(l, d, UnsetDynamicForwardList, ParseDynamicForwardList)
}
func (s EnvSet) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, s.IsUnset(), s.allValid(), ErrInvalidOption, s.pairs)
}
func (s *EnvSet) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(s, d, UnsetEnvSet, decEnvSetWire)
}
func decEnvSetWire(w []optparse.EnvAssignmentData) (EnvSet, error) {
	norm, err := optparse.ValidateEnvSetPairs(w, ErrInvalidOption)
	return EnvSet{norm}, err
}
func decAlgoWire(w optparse.AlgoPolicyWire) (AlgoPolicy, error) {
	opCode, err := optparse.DecodeAlgoOpCode(w.Op, len(w.Tokens), ErrInvalidAlgoPolicy)
	if err != nil || opCode == optparse.AlgoOpUnset {
		return UnsetAlgoPolicy(), err
	}
	tokens, err := optparse.ValidateAlgoSlice(w.Tokens, opCode == optparse.AlgoOpRemove, ErrInvalidAlgoPolicy)
	return AlgoPolicy{op: AlgoOp(opCode), tokens: tokens}, err
}
func decEnvFilterWire(w optparse.EnvFilterWire) (EnvFilter, error) {
	clearSet, added, err := optparse.DecodeEnvFilterLists(w.Clear, w.Added, ErrInvalidEnvFilter)
	return pickIf(err == nil, EnvFilter{clearSet, added}, UnsetEnvFilter()), err
}
func decCtrlWire(w optparse.ControlPolicyWire) (ControlPolicy, error) {
	if w.LiteralPath && (w.Path == "" || optparse.IsNoneKeyword(strings.TrimSpace(w.Path))) {
		return UnsetControlPolicy(), domi18n.EF(ErrInvalidControlPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "literal_path"))
	}
	m, errM := optparse.DecodeOpt(w.Master, ParseControlMasterMode)
	p, errP := optparse.DecodeOpt(w.Path, func(s string) (ControlPathSpec, error) { return parseControlPathInternal(s, w.LiteralPath) })
	per, errPer := optparse.DecodeOpt(w.Persist, ParseControlPersist)
	return UnsetControlPolicy().WithMaster(m).WithPath(p).WithPersist(per), cmp.Or(errM, errP, errPer)
}

// MarshalProxyRouteTo 与 UnmarshalProxyRouteFrom 为封闭接口 ProxyRoute 提供多态 json/v2 确定性编解码（失败严格返回 (nil, err)）。
func MarshalProxyRouteTo(enc *jsontext.Encoder, route ProxyRoute) error {
	if enc == nil {
		return ErrNilReceiver
	}
	pair, ok := toProxyPair(route)
	if !ok {
		return ErrInvalidProxyRoute
	}
	if pair.jumpKind == proxyJumpSlotUnset {
		return enc.WriteToken(jsontext.Null)
	}
	w := proxyRouteJSON{Kind: "disabled", Scope: pickIf(pair.cmdSlot == proxyCmdSlotUnset, "jump_only", "all")}
	if pair.jumpKind == proxyJumpSlotActive {
		w = proxyRouteJSON{Kind: "jump", Hops: pair.hops.Slice(), ShadowedCmd: pair.cmdVal.String(), ShadowedOff: pair.cmdSlot == proxyCmdSlotDisabled}
	} else if pair.cmdSlot == proxyCmdSlotActive {
		w = proxyRouteJSON{Kind: "command", Command: pair.cmdVal.String()}
	}
	return jsonv2.MarshalEncode(enc, w)
}
func UnmarshalProxyRouteFrom(dec *jsontext.Decoder) (ProxyRoute, error) {
	if dec == nil {
		return nil, ErrNilReceiver
	}
	var f proxyRouteField
	if err := f.UnmarshalJSONFrom(dec); err != nil {
		return nil, err
	}
	return f.route, nil
}

// MarshalJSONTo 为四个具体 ProxyRoute 变体提供值接收者 json/v2 编码（无效零值失败关闭）。
func (u ProxyUnset) MarshalJSONTo(e *jsontext.Encoder) error       { return MarshalProxyRouteTo(e, &u) }
func (d ProxyDisabled) MarshalJSONTo(e *jsontext.Encoder) error    { return MarshalProxyRouteTo(e, &d) }
func (j ProxyJumpChain) MarshalJSONTo(e *jsontext.Encoder) error   { return MarshalProxyRouteTo(e, &j) }
func (c ProxyCommandSpec) MarshalJSONTo(e *jsontext.Encoder) error { return MarshalProxyRouteTo(e, &c) }

type proxyRouteField struct{ route ProxyRoute }

func unsetPRField() proxyRouteField    { return proxyRouteField{NewProxyUnset()} }
func (p proxyRouteField) IsZero() bool { return EqualProxyRoute(p.route, NewProxyUnset()) }
func (p proxyRouteField) MarshalJSONTo(e *jsontext.Encoder) error {
	return MarshalProxyRouteTo(e, p.route)
}
func (p *proxyRouteField) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(p, d, unsetPRField, decPRWire)
}
func decPRWire(w proxyRouteJSON) (proxyRouteField, error) {
	hasJump := len(w.Hops) > 0 || w.ShadowedCmd != "" || w.ShadowedOff
	switch {
	case w.Kind == "unset" && !hasJump && w.Scope == "" && w.Command == "":
		return proxyRouteField{NewProxyUnset()}, nil
	case w.Kind == "disabled" && !hasJump && w.Command == "":
		if r, ok := map[string]*ProxyDisabled{"jump_only": NewProxyJumpDisabled(), "": NewProxyDisabled(), "all": NewProxyDisabled()}[w.Scope]; ok {
			return proxyRouteField{r}, nil
		}
	case w.Kind == "jump" && w.Scope == "" && w.Command == "":
		r, err := decodeProxyJumpWire(w)
		return proxyRouteField{r}, err
	case w.Kind == "command" && !hasJump && w.Scope == "":
		cmd, err := NewProxySanitizedCmd(w.Command)
		return proxyRouteField{&ProxyCommandSpec{cmd}}, err
	}
	return proxyRouteField{}, domi18n.EF(ErrInvalidProxyRoute, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "proxy_route"), domi18n.BoundStr("value", w.Kind))
}
func decodeProxyJumpWire(w proxyRouteJSON) (ProxyRoute, error) {
	ne, err := algebraic.NonEmptyFromSlice(w.Hops)
	if err != nil {
		return nil, wrapProxyErr(err)
	}
	jc, err := NewProxyJumpChain(ne)
	if err != nil || (w.ShadowedOff && w.ShadowedCmd != "") {
		return nil, ErrInvalidProxyRoute
	}
	if w.ShadowedOff {
		jc.cmdSlot = proxyCmdSlotDisabled
	} else if w.ShadowedCmd != "" {
		if jc.cmdValue, err = NewProxySanitizedCmd(w.ShadowedCmd); err != nil {
			return nil, err
		}
		jc.cmdSlot = proxyCmdSlotActive
	}
	return jc, nil
}

type optionLayerJSON struct {
	HostName                     algebraic.FirstWins[HostNameSpec]              `json:"hostname,omitzero"`
	Port                         algebraic.FirstWins[uint16]                    `json:"port,omitzero"`
	User                         algebraic.FirstWins[Username]                  `json:"user,omitzero"`
	Proxy                        proxyRouteField                                `json:"proxy,omitzero"`
	Control                      ControlPolicy                                  `json:"control,omitzero"`
	AddressFamily                algebraic.FirstWins[AddressFamily]             `json:"address_family,omitzero"`
	ConnectTimeout               algebraic.FirstWins[algebraic.Duration]        `json:"connect_timeout,omitzero"`
	ServerAliveInterval          algebraic.FirstWins[algebraic.Duration]        `json:"server_alive_interval,omitzero"`
	ServerAliveCountMax          algebraic.FirstWins[uint32]                    `json:"server_alive_count_max,omitzero"`
	TCPKeepAlive                 algebraic.FirstWins[bool]                      `json:"tcp_keep_alive,omitzero"`
	Ciphers                      AlgoPolicy                                     `json:"ciphers,omitzero"`
	MACs                         AlgoPolicy                                     `json:"macs,omitzero"`
	KexAlgorithms                AlgoPolicy                                     `json:"kex_algorithms,omitzero"`
	HostKeyAlgorithms            AlgoPolicy                                     `json:"host_key_algorithms,omitzero"`
	IdentityFiles                PathList                                       `json:"identity_files,omitzero"`
	CertificateFiles             PathList                                       `json:"certificate_files,omitzero"`
	IdentityAgent                algebraic.FirstWins[IdentityAgentSpec]         `json:"identity_agent,omitzero"`
	PubkeyAuthentication         algebraic.FirstWins[bool]                      `json:"pubkey_authentication,omitzero"`
	PasswordAuthentication       algebraic.FirstWins[bool]                      `json:"password_authentication,omitzero"`
	KbdInteractiveAuthentication algebraic.FirstWins[bool]                      `json:"kbd_interactive_authentication,omitzero"`
	IdentitiesOnly               algebraic.FirstWins[bool]                      `json:"identities_only,omitzero"`
	PreferredAuthentications     algebraic.FirstWins[PreferredAuthList]         `json:"preferred_authentications,omitzero"`
	BatchMode                    algebraic.FirstWins[bool]                      `json:"batch_mode,omitzero"`
	StrictHostKeyChecking        algebraic.FirstWins[StrictHostKeyCheckingMode] `json:"strict_host_key_checking,omitzero"`
	UserKnownHostsFiles          KnownHostsList                                 `json:"user_known_hosts_files,omitzero"`
	GlobalKnownHostsFiles        KnownHostsList                                 `json:"global_known_hosts_files,omitzero"`
	HashKnownHosts               algebraic.FirstWins[bool]                      `json:"hash_known_hosts,omitzero"`
	VerifyHostKeyDNS             algebraic.FirstWins[VerifyHostKeyDNSMode]      `json:"verify_host_key_dns,omitzero"`
	ForwardAgent                 algebraic.FirstWins[bool]                      `json:"forward_agent,omitzero"`
	LocalForwards                ForwardList                                    `json:"local_forwards,omitzero"`
	RemoteForwards               ForwardList                                    `json:"remote_forwards,omitzero"`
	DynamicForwards              DynamicForwardList                             `json:"dynamic_forwards,omitzero"`
	GatewayPorts                 algebraic.FirstWins[GatewayPortsMode]          `json:"gateway_ports,omitzero"`
	ExitOnForwardFailure         algebraic.FirstWins[bool]                      `json:"exit_on_forward_failure,omitzero"`
	ClearAllForwardings          algebraic.FirstWins[bool]                      `json:"clear_all_forwardings,omitzero"`
	StreamLocalBindUnlink        algebraic.FirstWins[bool]                      `json:"stream_local_bind_unlink,omitzero"`
	StreamLocalBindMask          algebraic.FirstWins[StreamLocalBindMask]       `json:"stream_local_bind_mask,omitzero"`
	Tunnel                       algebraic.FirstWins[TunnelMode]                `json:"tunnel,omitzero"`
	TunnelDevice                 algebraic.FirstWins[TunnelDeviceSpec]          `json:"tunnel_device,omitzero"`
	RequestTTY                   algebraic.FirstWins[RequestTTYMode]            `json:"request_tty,omitzero"`
	SendEnv                      EnvFilter                                      `json:"send_env,omitzero"`
	SetEnv                       EnvSet                                         `json:"set_env,omitzero"`
	RemoteCommand                algebraic.FirstWins[RemoteCommandSpec]         `json:"remote_command,omitzero"`
	EscapeChar                   algebraic.FirstWins[EscapeCharSpec]            `json:"escape_char,omitzero"`
	SessionType                  algebraic.FirstWins[SessionTypeMode]           `json:"session_type,omitzero"`
	StdinNull                    algebraic.FirstWins[bool]                      `json:"stdin_null,omitzero"`
	ForkAfterAuthentication      algebraic.FirstWins[bool]                      `json:"fork_after_authentication,omitzero"`
	PermitLocalCommand           algebraic.FirstWins[bool]                      `json:"permit_local_command,omitzero"`
	LocalCommand                 algebraic.FirstWins[SanitizedCmd]              `json:"local_command,omitzero"`
}

// MarshalJSONTo 与 UnmarshalJSONFrom 实现 OptionLayer 与 EffectivePolicy 的 encoding/json/v2 确定性编解码。
func (l OptionLayer) MarshalJSONTo(enc *jsontext.Encoder) error {
	if err := l.Validate(); err != nil {
		return err
	}
	return jsonv2.MarshalEncode(enc, optionLayerJSON{
		l.host, l.port, l.user, proxyRouteField{l.proxy}, l.ctrl, l.af, l.ct, l.sai, l.sacm, l.ka,
		l.ciph, l.macs, l.kex, l.hka, l.ids, l.certs, l.ag, l.pk, l.pw, l.ki, l.idOnly, l.pref, l.batch,
		l.shk, l.ukh, l.gkh, l.hkh, l.dns, l.sf.fa, l.sf.lf, l.sf.rf, l.sf.df, l.sf.gp, l.sf.eoff, l.sf.caf,
		l.sf.slbu, l.sf.slbm, l.sf.tun, l.sf.tdev, l.sf.tty, l.sf.send, l.sf.set, l.sf.rcmd, l.sf.esc,
		l.sf.st, l.sf.sn, l.sf.faa, l.sf.plc, l.sf.lcmd,
	})
}
func (l *OptionLayer) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unJSON(l, dec, UnsetOptionLayer, func(w optionLayerJSON) (OptionLayer, error) {
		out := OptionLayer{
			w.HostName, w.Port, w.User, w.Proxy.route, w.Control, w.AddressFamily, w.ConnectTimeout,
			w.ServerAliveInterval, w.ServerAliveCountMax, w.TCPKeepAlive, w.Ciphers, w.MACs, w.KexAlgorithms, w.HostKeyAlgorithms,
			w.IdentityFiles, w.CertificateFiles, w.IdentityAgent, w.PubkeyAuthentication, w.PasswordAuthentication, w.KbdInteractiveAuthentication,
			w.IdentitiesOnly, w.PreferredAuthentications, w.BatchMode, w.StrictHostKeyChecking, w.UserKnownHostsFiles, w.GlobalKnownHostsFiles,
			w.HashKnownHosts, w.VerifyHostKeyDNS,
			sessionFwdLayer{
				w.ForwardAgent, w.LocalForwards, w.RemoteForwards, w.DynamicForwards, w.GatewayPorts,
				w.ExitOnForwardFailure, w.ClearAllForwardings, w.StreamLocalBindUnlink, w.StreamLocalBindMask,
				w.Tunnel, w.TunnelDevice, w.RequestTTY, w.SendEnv, w.SetEnv, w.RemoteCommand, w.EscapeChar,
				w.SessionType, w.StdinNull, w.ForkAfterAuthentication, w.PermitLocalCommand, w.LocalCommand,
			},
		}
		return out, out.Validate()
	})
}
func (p EffectivePolicy) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !p.v {
		return ErrInvalidOrigin
	}
	return jsonv2.MarshalEncode(enc, effectivePolicyJSON{p.origin, p.endpoint, p.originalHost, p.o, p.ciphers, p.macs, p.kexAlgorithms, p.hostKeyAlgos})
}
func (p *EffectivePolicy) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if p != nil && dec != nil && dec.PeekKind() == 'n' {
		*p = EffectivePolicy{}
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		return ErrInvalidOrigin
	}
	return unJSON(p, dec, func() EffectivePolicy { return EffectivePolicy{} }, decodeEffectivePolicyWire)
}
func decodeEffectivePolicyWire(w effectivePolicyJSON) (EffectivePolicy, error) {
	switch {
	case !w.Origin.IsValid():
		return EffectivePolicy{}, ErrInvalidOrigin
	case !w.Endpoint.IsValid() || !w.OriginalHost.IsValid():
		return EffectivePolicy{}, ErrInvalidEndpoint
	case w.Options.Validate() != nil:
		return EffectivePolicy{}, w.Options.Validate()
	}
	sets, err := optparse.ValidateAlgoSets([4][]string{w.Ciphers, w.MACs, w.KexAlgorithms, w.HostKeyAlgorithms}, ErrInvalidAlgoPolicy, ErrEmptyAlgorithmList)
	if err != nil {
		return EffectivePolicy{}, err
	}
	opts := applyEffectiveGates(w.Options.clone())
	return EffectivePolicy{w.Origin, w.Endpoint, w.OriginalHost, opts, sets[0], sets[1], sets[2], sets[3], true}, nil
}
