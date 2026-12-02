package option

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
	"github.com/wentf9/xops-cli/core/domain/option/optval"
)

// OriginKind 标识目标连接的来源分类（与 inventory.NodeOrigin 语义同构而零循环依赖）；零值 OriginInvalid 失败关闭。
//
//xops:failclosed
type OriginKind uint8

const (
	OriginInvalid OriginKind = OriginKind(optparse.OriginInvalid) // 未初始化/非法来源（零值失败关闭）
	OriginManaged OriginKind = OriginKind(optparse.OriginManaged) // XOps 托管资产节点（config.yaml 持久化托管）
	OriginAdHoc   OriginKind = OriginKind(optparse.OriginAdHoc)   // 临时 user@host 或未持久化派生会话
)

// ParseOriginKind 解析二态策略来源分类文本（managed / ad_hoc），严格拒绝控制与格式字符。
func ParseOriginKind(raw string) (OriginKind, error) {
	code, err := optparse.ParseOriginKindCode(raw, ErrInvalidOrigin)
	return OriginKind(code), err
}
func (o OriginKind) IsValid() bool { return o == OriginManaged || o == OriginAdHoc }

// IsPersistedInventory 报告来源类别是否为持久化存储于 config.yaml 的受管资产节点（仅 OriginManaged），
// 作为全仓护栏、别名、批量执行、SCP 去重与探测回写的单一权威判定源。
func (o OriginKind) IsPersistedInventory() bool {
	return o == OriginManaged
}
func (o OriginKind) String() string {
	return optparse.EnumName(uint8(o), "managed", "ad_hoc")
}
func (o OriginKind) AppendText(b []byte) ([]byte, error) {
	return optparse.AppendValidText(b, o.String(), o.IsValid(), ErrInvalidOrigin)
}
func (o OriginKind) MarshalText() ([]byte, error)  { return o.AppendText(nil) }
func (o *OriginKind) UnmarshalText(t []byte) error { return um(o, t, ParseOriginKind) }

// DefaultServerAliveCountMax 是 OpenSSH 默认保活探测最大允许丢失次数。
const DefaultServerAliveCountMax uint32 = 3

func defaultBindMask() StreamLocalBindMask {
	return optval.DefaultStreamLocalBindMaskSpec()
}

// DefaultOptionLayer 返回内置安全默认兜底层（位于四槽 cli/node/profile/global 之后，对齐 OpenSSH 默认值）。
func DefaultOptionLayer() OptionLayer {
	return UnsetOptionLayer().WithControlPolicy(UnsetControlPolicy().WithMaster(ControlMasterNo)).
		WithAddressFamily(AddressFamilyAny).WithServerAliveInterval(algebraic.ZeroDuration()).
		WithServerAliveCountMax(DefaultServerAliveCountMax).WithTCPKeepAlive(true).
		WithPubkeyAuthentication(true).WithPasswordAuthentication(true).WithKbdInteractiveAuthentication(true).
		WithIdentitiesOnly(false).WithBatchMode(false).
		WithStrictHostKeyChecking(StrictHostKeyCheckingAsk).WithHashKnownHosts(false).WithVerifyHostKeyDNS(VerifyHostKeyDNSNo).
		WithForwardAgent(false).WithGatewayPorts(GatewayPortsNo).WithExitOnForwardFailure(false).
		WithClearAllForwardings(false).WithStreamLocalBindUnlink(false).WithStreamLocalBindMask(defaultBindMask()).
		WithTunnel(TunnelNo).WithTunnelDevice(DefaultTunnelDeviceSpec()).
		WithRequestTTY(RequestTTYAuto).WithEscapeChar(DefaultEscapeCharSpec()).WithSessionType(SessionTypeDefault).
		WithStdinNull(false).WithForkAfterAuthentication(false).WithPermitLocalCommand(false)
}

// EffectivePolicy 表示经唯一纯求解入口 ResolveEffectivePolicy* 计算得到的不可变生效策略快照；零值恒无效。
//
//xops:opaque
//xops:failclosed
type EffectivePolicy struct {
	origin                                     OriginKind
	endpoint                                   netaddr.Endpoint
	originalHost                               OriginalHostSpec
	o                                          OptionLayer
	ciphers, macs, kexAlgorithms, hostKeyAlgos []string
	v                                          bool
}

// ResolveEffectivePolicy 为全平面共用的纯四槽配置策略求解入口（ADR-021）。
// 优先级固定为：
//   - OriginManaged：cliOpts > nodeOpts > profileOpts > globalOpts > DefaultOptionLayer()；
//   - OriginAdHoc：cliOpts > Unset（校验后钳位忽略 nodeOpts） > profileOpts > globalOpts > DefaultOptionLayer()。
func ResolveEffectivePolicy(origin OriginKind, endpoint netaddr.Endpoint, cliOpts, nodeOpts, profileOpts, globalOpts OptionLayer) (EffectivePolicy, error) {
	if !origin.IsValid() {
		return EffectivePolicy{}, ErrInvalidOrigin
	}
	if !endpoint.IsValid() {
		return EffectivePolicy{}, ErrInvalidEndpoint
	}
	origHost := OriginalHostSpec{textToken{endpoint.Host().String(), true}, algebraic.Some(endpoint.Host())}
	return ResolveEffectivePolicyWithOriginalHost(origin, origHost, endpoint.Port(), cliOpts, nodeOpts, profileOpts, globalOpts)
}

// ResolveEffectivePolicyWithOriginalHost 支持以经校验的原始目标或非 RFC1123 符号别名（%n）执行纯四槽策略求解。
// 全部四个输入层均先经 Validate 失败关闭校验；OriginAdHoc 固定将 nodeOpts 槽位钳位为 UnsetOptionLayer()。
func ResolveEffectivePolicyWithOriginalHost(origin OriginKind, originalHost OriginalHostSpec, defaultPort uint16, cliOpts, nodeOpts, profileOpts, globalOpts OptionLayer) (EffectivePolicy, error) {
	if !origin.IsValid() {
		return EffectivePolicy{}, ErrInvalidOrigin
	}
	if !originalHost.IsValid() || defaultPort == 0 {
		return EffectivePolicy{}, ErrInvalidEndpoint
	}
	for _, layer := range [4]OptionLayer{cliOpts, nodeOpts, profileOpts, globalOpts} {
		if err := layer.Validate(); err != nil {
			return EffectivePolicy{}, err
		}
	}
	if origin == OriginAdHoc {
		nodeOpts = UnsetOptionLayer()
	}
	merged := applyEffectiveGates(FoldOptionLayers(cliOpts, nodeOpts, profileOpts, globalOpts, DefaultOptionLayer()))
	resolvedEP, err := resolveEffectiveEndpoint(originalHost, defaultPort, merged)
	if err != nil {
		return EffectivePolicy{}, err
	}
	algos, err := applyAlgoPolicies(
		[4]AlgoPolicy{merged.ciph, merged.macs, merged.kex, merged.hka},
		[4][]string{DefaultCiphers(), DefaultMACs(), DefaultKexAlgorithms(), DefaultHostKeyAlgorithms()},
	)
	if err != nil {
		return EffectivePolicy{}, err
	}
	return EffectivePolicy{origin, resolvedEP, originalHost, merged, algos[0], algos[1], algos[2], algos[3], true}, nil
}

func applyEffectiveGates(merged OptionLayer) OptionLayer {
	if !merged.sf.plc.OrElse(false) {
		merged.sf.lcmd = algebraic.UnsetFirstWins[SanitizedCmd]()
	}
	if merged.sf.caf.OrElse(false) {
		merged.sf.lf, merged.sf.rf, merged.sf.df = UnsetForwardList(), UnsetForwardList(), UnsetDynamicForwardList()
	}
	return merged
}
func applyAlgoPolicies(policies [4]AlgoPolicy, defaults [4][]string) ([4][]string, error) {
	var out [4][]string
	for i := range policies {
		var err error
		if out[i], err = policies[i].Apply(defaults[i]); err != nil {
			return out, err
		}
	}
	return out, nil
}
func resolveEffectiveEndpoint(origHost OriginalHostSpec, defaultPort uint16, merged OptionLayer) (netaddr.Endpoint, error) {
	var zero netaddr.Endpoint
	var host netaddr.CanonicalHost
	var err error
	if spec, ok := merged.host.Get(); ok {
		host, err = spec.ResolveHostFor(origHost)
	} else {
		host, err = netaddr.ParseCanonicalHost(origHost.String())
	}
	if err != nil {
		return zero, domi18n.WrapSentinel(ErrInvalidEndpoint, err)
	}
	ep, err := netaddr.NewEndpoint(host, merged.port.OrElse(defaultPort))
	if err != nil {
		return zero, domi18n.WrapSentinel(ErrInvalidEndpoint, err)
	}
	return ep, nil
}

// ForIntermediateHop 返回按 INV-D2 剥离全部 Forward/Session/LocalExec 选项后的中间跳生效策略副本。
func (p EffectivePolicy) ForIntermediateHop() EffectivePolicy {
	if !p.v {
		return EffectivePolicy{}
	}
	return EffectivePolicy{
		p.origin, p.endpoint, p.originalHost, p.o.StripIntermediateHopOptions(),
		slices.Clone(p.ciphers), slices.Clone(p.macs), slices.Clone(p.kexAlgorithms), slices.Clone(p.hostKeyAlgos), true,
	}
}
func vo[T any](ok bool, f algebraic.FirstWins[T], def T) T {
	var z T
	return pickIf(ok, f.OrElse(def), z)
}

// EffectivePolicy 只读访问器（切片均返回防御性副本；无效零值一律失败关闭；未授权 LocalCommand 与被 ClearAllForwardings 清空的转发恒归零）。
func (p EffectivePolicy) IsValid() bool                    { return p.v }
func (p EffectivePolicy) Origin() OriginKind               { return p.origin }
func (p EffectivePolicy) Endpoint() netaddr.Endpoint       { return p.endpoint }
func (p EffectivePolicy) OriginalHost() OriginalHostSpec   { return p.originalHost }
func (p EffectivePolicy) Options() OptionLayer             { return p.o.clone() }
func (p EffectivePolicy) User() algebraic.Option[Username] { return p.o.user.ToOption() }
func (p EffectivePolicy) Proxy() ProxyRoute                { return p.o.Proxy() }
func (p EffectivePolicy) Control() ControlPolicy           { return p.o.ctrl }
func (p EffectivePolicy) AddressFamily() AddressFamily     { return vo(p.v, p.o.af, AddressFamilyAny) }
func (p EffectivePolicy) ConnectTimeout() algebraic.Option[algebraic.Duration] {
	return p.o.ct.ToOption()
}
func (p EffectivePolicy) ServerAliveInterval() algebraic.Duration {
	return p.o.sai.OrElse(algebraic.ZeroDuration())
}
func (p EffectivePolicy) ServerAliveCountMax() uint32 {
	return vo(p.v, p.o.sacm, DefaultServerAliveCountMax)
}
func (p EffectivePolicy) TCPKeepAlive() bool          { return p.v && p.o.ka.OrElse(true) }
func (p EffectivePolicy) Ciphers() []string           { return slices.Clone(p.ciphers) }
func (p EffectivePolicy) MACs() []string              { return slices.Clone(p.macs) }
func (p EffectivePolicy) KexAlgorithms() []string     { return slices.Clone(p.kexAlgorithms) }
func (p EffectivePolicy) HostKeyAlgorithms() []string { return slices.Clone(p.hostKeyAlgos) }
func (p EffectivePolicy) IdentityFiles() PathList     { return p.o.ids.clone() }
func (p EffectivePolicy) CertificateFiles() PathList  { return p.o.certs.clone() }
func (p EffectivePolicy) IdentityAgent() algebraic.Option[IdentityAgentSpec] {
	return p.o.ag.ToOption()
}
func (p EffectivePolicy) PubkeyAuthentication() bool         { return p.v && p.o.pk.OrElse(true) }
func (p EffectivePolicy) PasswordAuthentication() bool       { return p.v && p.o.pw.OrElse(true) }
func (p EffectivePolicy) KbdInteractiveAuthentication() bool { return p.v && p.o.ki.OrElse(true) }
func (p EffectivePolicy) IdentitiesOnly() bool               { return p.o.idOnly.OrElse(false) }
func (p EffectivePolicy) PreferredAuthentications() algebraic.Option[PreferredAuthList] {
	return p.o.PreferredAuthentications()
}
func (p EffectivePolicy) BatchMode() bool { return p.o.batch.OrElse(false) }
func (p EffectivePolicy) StrictHostKeyChecking() StrictHostKeyCheckingMode {
	return p.o.shk.OrElse(StrictHostKeyCheckingAsk)
}
func (p EffectivePolicy) UserKnownHostsFiles() KnownHostsList   { return p.o.ukh.clone() }
func (p EffectivePolicy) GlobalKnownHostsFiles() KnownHostsList { return p.o.gkh.clone() }
func (p EffectivePolicy) HashKnownHosts() bool                  { return p.o.hkh.OrElse(false) }
func (p EffectivePolicy) VerifyHostKeyDNS() VerifyHostKeyDNSMode {
	return vo(p.v, p.o.dns, VerifyHostKeyDNSNo)
}
func (p EffectivePolicy) ForwardAgent() bool {
	return p.v && p.o.sf.fa.OrElse(DisabledForwardAgent()).IsEnabled()
}
func (p EffectivePolicy) ForwardAgentSpec() ForwardAgentSpec {
	return vo(p.v, p.o.sf.fa, DisabledForwardAgent())
}
func (p EffectivePolicy) LocalForwards() ForwardList {
	return pickIf(p.v && !p.ClearAllForwardings(), p.o.sf.lf.Clone(), UnsetForwardList())
}
func (p EffectivePolicy) RemoteForwards() ForwardList {
	return pickIf(p.v && !p.ClearAllForwardings(), p.o.sf.rf.Clone(), UnsetForwardList())
}
func (p EffectivePolicy) DynamicForwards() DynamicForwardList {
	return pickIf(p.v && !p.ClearAllForwardings(), p.o.sf.df.Clone(), UnsetDynamicForwardList())
}
func (p EffectivePolicy) GatewayPorts() GatewayPortsMode { return vo(p.v, p.o.sf.gp, GatewayPortsNo) }
func (p EffectivePolicy) ExitOnForwardFailure() bool     { return p.o.sf.eoff.OrElse(false) }
func (p EffectivePolicy) ClearAllForwardings() bool      { return p.o.sf.caf.OrElse(false) }
func (p EffectivePolicy) StreamLocalBindUnlink() bool    { return p.o.sf.slbu.OrElse(false) }
func (p EffectivePolicy) StreamLocalBindMask() StreamLocalBindMask {
	return vo(p.v, p.o.sf.slbm, defaultBindMask())
}
func (p EffectivePolicy) Tunnel() TunnelMode { return vo(p.v, p.o.sf.tun, TunnelNo) }
func (p EffectivePolicy) TunnelDevice() TunnelDeviceSpec {
	return vo(p.v, p.o.sf.tdev, DefaultTunnelDeviceSpec())
}
func (p EffectivePolicy) RequestTTY() RequestTTYMode { return vo(p.v, p.o.sf.tty, RequestTTYAuto) }
func (p EffectivePolicy) SendEnv() EnvFilter         { return p.o.SendEnv() }
func (p EffectivePolicy) SetEnv() EnvSet             { return p.o.SetEnv() }
func (p EffectivePolicy) RemoteCommand() algebraic.Option[RemoteCommandSpec] {
	return p.o.sf.rcmd.ToOption()
}
func (p EffectivePolicy) EscapeChar() EscapeCharSpec {
	return vo(p.v, p.o.sf.esc, DefaultEscapeCharSpec())
}
func (p EffectivePolicy) SessionType() SessionTypeMode  { return vo(p.v, p.o.sf.st, SessionTypeDefault) }
func (p EffectivePolicy) StdinNull() bool               { return p.o.sf.sn.OrElse(false) }
func (p EffectivePolicy) ForkAfterAuthentication() bool { return p.o.sf.faa.OrElse(false) }
func (p EffectivePolicy) PermitLocalCommand() bool      { return p.o.sf.plc.OrElse(false) }
func (p EffectivePolicy) LocalCommand() algebraic.Option[SanitizedCmd] {
	return pickIf(p.PermitLocalCommand(), p.o.sf.lcmd.ToOption(), algebraic.None[SanitizedCmd]())
}

// PercentC 基于已求解策略（Endpoint、生效 User 与活跃 ProxyJump 末跳主机名 %j）计算 OpenSSH %C 哈希。
func (p EffectivePolicy) PercentC(localHost, fallbackUser string) (string, error) {
	if !p.v {
		return "", ErrInvalidEndpoint
	}
	user := fallbackUser
	if u, ok := p.User().Get(); ok {
		user = u.String()
	}
	jumpHost, err := formatActiveJumpForPercentC(p.Proxy())
	if err != nil {
		return "", err
	}
	return ComputeConnectionHash(localHost, p.endpoint.Host().String(), p.endpoint.Port(), user, jumpHost)
}
func formatActiveJumpForPercentC(route ProxyRoute) (string, error) {
	switch v := route.(type) {
	case nil, *ProxyUnset, *ProxyDisabled, *ProxyCommandSpec:
		return "", nil
	case *ProxyJumpChain:
		if !v.IsValid() {
			return "", ErrInvalidProxyRoute
		}
		hops := v.hops.Slice()
		return hops[len(hops)-1].Host(), nil
	default:
		return "", ErrInvalidProxyRoute
	}
}

// Equal 判断两个有效 EffectivePolicy 是否完全相等（无效零值永不相等）。
func (p EffectivePolicy) Equal(o EffectivePolicy) bool {
	return p.v && o.v && p.origin == o.origin &&
		p.endpoint.Equal(o.endpoint) && p.originalHost.Equal(o.originalHost) && p.o.Equal(o.o) &&
		slices.Equal(p.ciphers, o.ciphers) && slices.Equal(p.macs, o.macs) &&
		slices.Equal(p.kexAlgorithms, o.kexAlgorithms) && slices.Equal(p.hostKeyAlgos, o.hostKeyAlgos)
}
