package option

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option/optval"
)

// canonicalizeLayer 聚合全部 5 项 Canonicalize*（OptionClassTarget）选项，
// 便于 OriginManaged 钳位与中间跳剥离时 O(1) 一次性归零，杜绝漏剥。
type canonicalizeLayer struct {
	mode    algebraic.FirstWins[CanonicalizeMode]
	domains CanonicalDomains
	maxDots algebraic.FirstWins[int]
	fbLocal algebraic.FirstWins[bool]
	cnames  CanonicalizePermittedCNAMEs
}

// sessionFwdLayer 聚合全部 OptionClassForward、OptionClassSession 与 OptionClassLocalExec 字段，
// 使中间跳 INV-D2 剥离可通过结构体零值重置 O(1) 一次性收口，杜绝漏剥。
type sessionFwdLayer struct {
	fa        algebraic.FirstWins[ForwardAgentSpec]
	lf, rf    ForwardList
	df        DynamicForwardList
	gp        algebraic.FirstWins[GatewayPortsMode]
	eoff, caf algebraic.FirstWins[bool]
	slbu      algebraic.FirstWins[bool]
	slbm      algebraic.FirstWins[StreamLocalBindMask]
	tun       algebraic.FirstWins[TunnelMode]
	tdev      algebraic.FirstWins[TunnelDeviceSpec]
	tty       algebraic.FirstWins[RequestTTYMode]
	send      EnvFilter
	set       EnvSet
	rcmd      algebraic.FirstWins[RemoteCommandSpec]
	esc       algebraic.FirstWins[EscapeCharSpec]
	st        algebraic.FirstWins[SessionTypeMode]
	sn, faa   algebraic.FirstWins[bool]
	plc       algebraic.FirstWins[bool]
	lcmd      algebraic.FirstWins[SanitizedCmd]
}

// OptionLayer 表示四层 OpenSSH 选项总幺半群 (OptionLayer, Compose, Unset) 的不可变层值对象（覆盖 57 项选项）。
// 零值代表单位元 UnsetOptionLayer；Compose 按正交分量复合，严格满足结合律与双侧单位元律。
//
//xops:opaque
//xops:failclosed
type OptionLayer struct {
	host       algebraic.FirstWins[HostNameSpec]
	port       algebraic.FirstWins[uint16]
	user       algebraic.FirstWins[Username]
	proxy      ProxyRoute
	ctrl       ControlPolicy
	af         algebraic.FirstWins[AddressFamily]
	ct, sai    algebraic.FirstWins[algebraic.Duration]
	sacm       algebraic.FirstWins[uint32]
	ka         algebraic.FirstWins[bool]
	ciph, macs AlgoPolicy
	kex, hka   AlgoPolicy
	ids, certs PathList
	ag         algebraic.FirstWins[IdentityAgentSpec]
	pk, pw, ki algebraic.FirstWins[bool]
	idOnly     algebraic.FirstWins[bool]
	pref       algebraic.FirstWins[PreferredAuthList]
	batch      algebraic.FirstWins[bool]
	shk        algebraic.FirstWins[StrictHostKeyCheckingMode]
	ukh, gkh   KnownHostsList
	hkh        algebraic.FirstWins[bool]
	dns        algebraic.FirstWins[VerifyHostKeyDNSMode]
	canon      canonicalizeLayer
	sf         sessionFwdLayer
}

// UnsetOptionLayer 返回总幺半群单位元（全未设置零值）。
func UnsetOptionLayer() OptionLayer { return OptionLayer{} }

func setFW[T any](dst *algebraic.FirstWins[T], v T, ok bool) {
	if ok {
		*dst = algebraic.NewFirstWins(v)
	}
}
func fw[T any](l *OptionLayer, d *algebraic.FirstWins[T], v T, ok bool) OptionLayer {
	setFW(d, v, ok)
	return *l
}
func fb[T any](l *OptionLayer, d *algebraic.FirstWins[T], v T) OptionLayer {
	*d = algebraic.NewFirstWins(v)
	return *l
}
func fv[T interface{ IsValid() bool }](l *OptionLayer, d *algebraic.FirstWins[T], v T) OptionLayer {
	return fw(l, d, v, v.IsValid())
}
func fe[T interface{ IsSet() bool }](l *OptionLayer, d *algebraic.FirstWins[T], v T) OptionLayer {
	return fw(l, d, v, v.IsSet())
}
func fd(l *OptionLayer, d *algebraic.FirstWins[algebraic.Duration], v algebraic.Duration) OptionLayer {
	return fw(l, d, v, !v.IsNegative())
}
func sc[T interface{ clone() T }](l *OptionLayer, d *T, v T) OptionLayer  { *d = v.clone(); return *l }
func scC[T interface{ Clone() T }](l *OptionLayer, d *T, v T) OptionLayer { *d = v.Clone(); return *l }

// OptionLayer 不可变构造器链：所有 With* 返回新副本，绝不修改接收者。
func (l OptionLayer) WithHostName(h HostNameSpec) OptionLayer             { return fv(&l, &l.host, h) }
func (l OptionLayer) WithPort(p uint16) OptionLayer                       { return fw(&l, &l.port, p, p != 0) }
func (l OptionLayer) WithUser(u Username) OptionLayer                     { return fv(&l, &l.user, u) }
func (l OptionLayer) WithProxyRoute(r ProxyRoute) OptionLayer             { l.proxy = r; return l }
func (l OptionLayer) WithControlPolicy(c ControlPolicy) OptionLayer       { l.ctrl = c; return l }
func (l OptionLayer) WithAddressFamily(f AddressFamily) OptionLayer       { return fe(&l, &l.af, f) }
func (l OptionLayer) WithConnectTimeout(d algebraic.Duration) OptionLayer { return fd(&l, &l.ct, d) }
func (l OptionLayer) WithServerAliveInterval(d algebraic.Duration) OptionLayer {
	return fd(&l, &l.sai, d)
}
func (l OptionLayer) WithServerAliveCountMax(n uint32) OptionLayer        { return fb(&l, &l.sacm, n) }
func (l OptionLayer) WithTCPKeepAlive(v bool) OptionLayer                 { return fb(&l, &l.ka, v) }
func (l OptionLayer) WithCiphers(p AlgoPolicy) OptionLayer                { return sc(&l, &l.ciph, p) }
func (l OptionLayer) WithMACs(p AlgoPolicy) OptionLayer                   { return sc(&l, &l.macs, p) }
func (l OptionLayer) WithKexAlgorithms(p AlgoPolicy) OptionLayer          { return sc(&l, &l.kex, p) }
func (l OptionLayer) WithHostKeyAlgorithms(p AlgoPolicy) OptionLayer      { return sc(&l, &l.hka, p) }
func (l OptionLayer) WithIdentityFiles(p PathList) OptionLayer            { return sc(&l, &l.ids, p) }
func (l OptionLayer) WithCertificateFiles(p PathList) OptionLayer         { return sc(&l, &l.certs, p) }
func (l OptionLayer) WithIdentityAgent(a IdentityAgentSpec) OptionLayer   { return fv(&l, &l.ag, a) }
func (l OptionLayer) WithPubkeyAuthentication(v bool) OptionLayer         { return fb(&l, &l.pk, v) }
func (l OptionLayer) WithPasswordAuthentication(v bool) OptionLayer       { return fb(&l, &l.pw, v) }
func (l OptionLayer) WithKbdInteractiveAuthentication(v bool) OptionLayer { return fb(&l, &l.ki, v) }
func (l OptionLayer) WithIdentitiesOnly(v bool) OptionLayer               { return fb(&l, &l.idOnly, v) }
func (l OptionLayer) WithPreferredAuthentications(p PreferredAuthList) OptionLayer {
	return fv(&l, &l.pref, p.Clone())
}
func (l OptionLayer) WithBatchMode(v bool) OptionLayer { return fb(&l, &l.batch, v) }
func (l OptionLayer) WithStrictHostKeyChecking(m StrictHostKeyCheckingMode) OptionLayer {
	return fe(&l, &l.shk, m)
}
func (l OptionLayer) WithUserKnownHostsFiles(p KnownHostsList) OptionLayer { return sc(&l, &l.ukh, p) }
func (l OptionLayer) WithGlobalKnownHostsFiles(p KnownHostsList) OptionLayer {
	return sc(&l, &l.gkh, p)
}
func (l OptionLayer) WithHashKnownHosts(v bool) OptionLayer { return fb(&l, &l.hkh, v) }
func (l OptionLayer) WithVerifyHostKeyDNS(m VerifyHostKeyDNSMode) OptionLayer {
	return fe(&l, &l.dns, m)
}
func (l OptionLayer) WithForwardAgent(v bool) OptionLayer {
	return fb(&l, &l.sf.fa, optval.ForwardAgentFromBool(v))
}
func (l OptionLayer) WithForwardAgentSpec(f ForwardAgentSpec) OptionLayer { return fv(&l, &l.sf.fa, f) }
func (l OptionLayer) WithCanonicalizeHostname(m CanonicalizeMode) OptionLayer {
	return fe(&l, &l.canon.mode, m)
}
func (l OptionLayer) WithCanonicalDomains(d CanonicalDomains) OptionLayer {
	return scC(&l, &l.canon.domains, d)
}
func (l OptionLayer) WithCanonicalizeMaxDots(n int) OptionLayer {
	return fw(&l, &l.canon.maxDots, n, n >= 0 && n <= MaxCanonicalizeMaxDots)
}
func (l OptionLayer) WithCanonicalizeFallbackLocal(v bool) OptionLayer {
	return fb(&l, &l.canon.fbLocal, v)
}
func (l OptionLayer) WithCanonicalizePermittedCNAMEs(c CanonicalizePermittedCNAMEs) OptionLayer {
	return scC(&l, &l.canon.cnames, c)
}
func (l OptionLayer) WithLocalForwards(f ForwardList) OptionLayer  { return scC(&l, &l.sf.lf, f) }
func (l OptionLayer) WithRemoteForwards(f ForwardList) OptionLayer { return scC(&l, &l.sf.rf, f) }
func (l OptionLayer) WithDynamicForwards(f DynamicForwardList) OptionLayer {
	return scC(&l, &l.sf.df, f)
}
func (l OptionLayer) WithGatewayPorts(m GatewayPortsMode) OptionLayer { return fe(&l, &l.sf.gp, m) }
func (l OptionLayer) WithExitOnForwardFailure(v bool) OptionLayer     { return fb(&l, &l.sf.eoff, v) }
func (l OptionLayer) WithClearAllForwardings(v bool) OptionLayer      { return fb(&l, &l.sf.caf, v) }
func (l OptionLayer) WithStreamLocalBindUnlink(v bool) OptionLayer    { return fb(&l, &l.sf.slbu, v) }
func (l OptionLayer) WithStreamLocalBindMask(m StreamLocalBindMask) OptionLayer {
	return fv(&l, &l.sf.slbm, m)
}
func (l OptionLayer) WithTunnel(m TunnelMode) OptionLayer               { return fe(&l, &l.sf.tun, m) }
func (l OptionLayer) WithTunnelDevice(d TunnelDeviceSpec) OptionLayer   { return fv(&l, &l.sf.tdev, d) }
func (l OptionLayer) WithRequestTTY(m RequestTTYMode) OptionLayer       { return fe(&l, &l.sf.tty, m) }
func (l OptionLayer) WithSendEnv(f EnvFilter) OptionLayer               { return scC(&l, &l.sf.send, f) }
func (l OptionLayer) WithSetEnv(s EnvSet) OptionLayer                   { return scC(&l, &l.sf.set, s) }
func (l OptionLayer) WithRemoteCommand(c RemoteCommandSpec) OptionLayer { return fv(&l, &l.sf.rcmd, c) }
func (l OptionLayer) WithEscapeChar(e EscapeCharSpec) OptionLayer       { return fv(&l, &l.sf.esc, e) }
func (l OptionLayer) WithSessionType(m SessionTypeMode) OptionLayer     { return fe(&l, &l.sf.st, m) }
func (l OptionLayer) WithStdinNull(v bool) OptionLayer                  { return fb(&l, &l.sf.sn, v) }
func (l OptionLayer) WithForkAfterAuthentication(v bool) OptionLayer    { return fb(&l, &l.sf.faa, v) }
func (l OptionLayer) WithPermitLocalCommand(v bool) OptionLayer         { return fb(&l, &l.sf.plc, v) }
func (l OptionLayer) WithLocalCommand(c SanitizedCmd) OptionLayer       { return fv(&l, &l.sf.lcmd, c) }

// OptionLayer 只读访问器（容器字段返回防御性拷贝，Proxy 永不返回 nil）。
func (l OptionLayer) HostName() algebraic.Option[HostNameSpec]             { return l.host.ToOption() }
func (l OptionLayer) Port() algebraic.Option[uint16]                       { return l.port.ToOption() }
func (l OptionLayer) User() algebraic.Option[Username]                     { return l.user.ToOption() }
func (l OptionLayer) Control() ControlPolicy                               { return l.ctrl }
func (l OptionLayer) AddressFamily() algebraic.Option[AddressFamily]       { return l.af.ToOption() }
func (l OptionLayer) ConnectTimeout() algebraic.Option[algebraic.Duration] { return l.ct.ToOption() }
func (l OptionLayer) ServerAliveInterval() algebraic.Option[algebraic.Duration] {
	return l.sai.ToOption()
}
func (l OptionLayer) ServerAliveCountMax() algebraic.Option[uint32]        { return l.sacm.ToOption() }
func (l OptionLayer) TCPKeepAlive() algebraic.Option[bool]                 { return l.ka.ToOption() }
func (l OptionLayer) Ciphers() AlgoPolicy                                  { return l.ciph.clone() }
func (l OptionLayer) MACs() AlgoPolicy                                     { return l.macs.clone() }
func (l OptionLayer) KexAlgorithms() AlgoPolicy                            { return l.kex.clone() }
func (l OptionLayer) HostKeyAlgorithms() AlgoPolicy                        { return l.hka.clone() }
func (l OptionLayer) IdentityFiles() PathList                              { return l.ids.clone() }
func (l OptionLayer) CertificateFiles() PathList                           { return l.certs.clone() }
func (l OptionLayer) IdentityAgent() algebraic.Option[IdentityAgentSpec]   { return l.ag.ToOption() }
func (l OptionLayer) PubkeyAuthentication() algebraic.Option[bool]         { return l.pk.ToOption() }
func (l OptionLayer) PasswordAuthentication() algebraic.Option[bool]       { return l.pw.ToOption() }
func (l OptionLayer) KbdInteractiveAuthentication() algebraic.Option[bool] { return l.ki.ToOption() }
func (l OptionLayer) IdentitiesOnly() algebraic.Option[bool]               { return l.idOnly.ToOption() }
func (l OptionLayer) BatchMode() algebraic.Option[bool]                    { return l.batch.ToOption() }
func (l OptionLayer) StrictHostKeyChecking() algebraic.Option[StrictHostKeyCheckingMode] {
	return l.shk.ToOption()
}
func (l OptionLayer) UserKnownHostsFiles() KnownHostsList    { return l.ukh.clone() }
func (l OptionLayer) GlobalKnownHostsFiles() KnownHostsList  { return l.gkh.clone() }
func (l OptionLayer) HashKnownHosts() algebraic.Option[bool] { return l.hkh.ToOption() }
func (l OptionLayer) VerifyHostKeyDNS() algebraic.Option[VerifyHostKeyDNSMode] {
	return l.dns.ToOption()
}
func (l OptionLayer) ForwardAgent() algebraic.Option[bool] {
	if f, ok := l.sf.fa.Get(); ok {
		return algebraic.Some(f.IsEnabled())
	}
	return algebraic.None[bool]()
}
func (l OptionLayer) ForwardAgentSpec() algebraic.Option[ForwardAgentSpec] { return l.sf.fa.ToOption() }
func (l OptionLayer) CanonicalizeHostname() algebraic.Option[CanonicalizeMode] {
	return l.canon.mode.ToOption()
}
func (l OptionLayer) CanonicalDomains() CanonicalDomains         { return l.canon.domains.Clone() }
func (l OptionLayer) CanonicalizeMaxDots() algebraic.Option[int] { return l.canon.maxDots.ToOption() }
func (l OptionLayer) CanonicalizeFallbackLocal() algebraic.Option[bool] {
	return l.canon.fbLocal.ToOption()
}
func (l OptionLayer) CanonicalizePermittedCNAMEs() CanonicalizePermittedCNAMEs {
	return l.canon.cnames.Clone()
}
func (l OptionLayer) LocalForwards() ForwardList                       { return l.sf.lf.Clone() }
func (l OptionLayer) RemoteForwards() ForwardList                      { return l.sf.rf.Clone() }
func (l OptionLayer) DynamicForwards() DynamicForwardList              { return l.sf.df.Clone() }
func (l OptionLayer) GatewayPorts() algebraic.Option[GatewayPortsMode] { return l.sf.gp.ToOption() }
func (l OptionLayer) ExitOnForwardFailure() algebraic.Option[bool]     { return l.sf.eoff.ToOption() }
func (l OptionLayer) ClearAllForwardings() algebraic.Option[bool]      { return l.sf.caf.ToOption() }
func (l OptionLayer) StreamLocalBindUnlink() algebraic.Option[bool]    { return l.sf.slbu.ToOption() }
func (l OptionLayer) StreamLocalBindMask() algebraic.Option[StreamLocalBindMask] {
	return l.sf.slbm.ToOption()
}
func (l OptionLayer) Tunnel() algebraic.Option[TunnelMode]               { return l.sf.tun.ToOption() }
func (l OptionLayer) TunnelDevice() algebraic.Option[TunnelDeviceSpec]   { return l.sf.tdev.ToOption() }
func (l OptionLayer) RequestTTY() algebraic.Option[RequestTTYMode]       { return l.sf.tty.ToOption() }
func (l OptionLayer) SendEnv() EnvFilter                                 { return l.sf.send.Clone() }
func (l OptionLayer) SetEnv() EnvSet                                     { return l.sf.set.Clone() }
func (l OptionLayer) RemoteCommand() algebraic.Option[RemoteCommandSpec] { return l.sf.rcmd.ToOption() }
func (l OptionLayer) EscapeChar() algebraic.Option[EscapeCharSpec]       { return l.sf.esc.ToOption() }
func (l OptionLayer) SessionType() algebraic.Option[SessionTypeMode]     { return l.sf.st.ToOption() }
func (l OptionLayer) StdinNull() algebraic.Option[bool]                  { return l.sf.sn.ToOption() }
func (l OptionLayer) ForkAfterAuthentication() algebraic.Option[bool]    { return l.sf.faa.ToOption() }
func (l OptionLayer) PermitLocalCommand() algebraic.Option[bool]         { return l.sf.plc.ToOption() }
func (l OptionLayer) LocalCommand() algebraic.Option[SanitizedCmd]       { return l.sf.lcmd.ToOption() }
func (l OptionLayer) IsUnset() bool                                      { return l.Equal(UnsetOptionLayer()) }
func (l OptionLayer) IsZero() bool                                       { return l.IsUnset() }
func (l OptionLayer) Proxy() ProxyRoute {
	return pickIf[ProxyRoute](l.proxy == nil, NewProxyUnset(), l.proxy)
}
func (l OptionLayer) PreferredAuthentications() algebraic.Option[PreferredAuthList] {
	if v, ok := l.pref.Get(); ok {
		return algebraic.Some(v.Clone())
	}
	return algebraic.None[PreferredAuthList]()
}
