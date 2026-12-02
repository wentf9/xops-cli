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
	OriginInvalid        OriginKind = OriginKind(optparse.OriginInvalid)        // 未初始化/非法来源（零值失败关闭）
	OriginManaged        OriginKind = OriginKind(optparse.OriginManaged)        // XOps 托管资产节点（按 INV-D2 仅对 t4 执行安全裁剪）
	OriginOpenSSHVirtual OriginKind = OriginKind(optparse.OriginOpenSSHVirtual) // ~/.ssh/config 只读虚拟节点（完整应用 t4）
	OriginOpenSSHDerived OriginKind = OriginKind(optparse.OriginOpenSSHDerived) // 纯 OpenSSH Host 派生节点（完整应用 t4）
	OriginAdHoc          OriginKind = OriginKind(optparse.OriginAdHoc)          // 临时 user@host 或未持久化派生会话（默认/MCP 按 INV-D2 裁剪 t4；显式 CLI 置 AllowFullAdHocTier4=true 时完整继承 t4）
)

// ParseOriginKind 解析规范策略来源分类文本，严格拒绝控制与格式字符。
func ParseOriginKind(raw string) (OriginKind, error) {
	code, err := optparse.ParseOriginKindCode(raw, ErrInvalidOrigin)
	return OriginKind(code), err
}
func (o OriginKind) IsValid() bool { return o >= OriginManaged && o <= OriginAdHoc }
func (o OriginKind) AllowsFullOpenSSHConfig() bool {
	return o == OriginOpenSSHVirtual || o == OriginOpenSSHDerived
}

// IsPersistedInventory 报告来源类别是否为持久化存储于 config.yaml 的受管资产节点（OriginManaged 或 OriginOpenSSHDerived），
// 作为全仓护栏、别名、批量执行、SCP 去重与探测回写的单一权威判定源。
func (o OriginKind) IsPersistedInventory() bool {
	return o == OriginManaged || o == OriginOpenSSHDerived
}
func (o OriginKind) String() string {
	return optparse.EnumName(uint8(o), "managed", "openssh_virtual", "openssh_derived", "ad_hoc")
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

// DefaultOptionLayer 返回内置安全默认兜底层（位于四层 t1..t4 之后，对齐 OpenSSH 默认值）。
func DefaultOptionLayer() OptionLayer {
	return UnsetOptionLayer().WithControlPolicy(UnsetControlPolicy().WithMaster(ControlMasterNo)).
		WithCanonicalizeHostname(CanonicalizeNo).WithCanonicalizeMaxDots(DefaultCanonicalizeMaxDots).
		WithCanonicalizeFallbackLocal(true).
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

// PolicyResolveOptions 控制四层 OpenSSH 策略求解的显式安全开关（零值失败关闭）。
type PolicyResolveOptions struct {
	// AllowFullAdHocTier4 仅在显式 CLI OriginAdHoc 路径置 true，允许 OriginAdHoc 完整继承 Tier-4；
	// 零值 false（默认，MCP 与保守路径）维持 OriginAdHoc 的 INV-D2 安全裁剪，且对 OriginManaged 永不生效。
	AllowFullAdHocTier4 bool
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

// ResolveEffectivePolicy 与 ResolveEffectivePolicyWithOptions 为全平面共用的纯四层 OpenSSH 策略求解入口。
// 优先级固定为 t1（CLI） > t2（托管节点） > t3（XOps 全局配置） > t4（OpenSSH ~/.ssh/config） + DefaultOptionLayer()；
// ResolveEffectivePolicy 默认 AllowFullAdHocTier4=false，对 OriginManaged 显式钳位禁用主机规范化。
func ResolveEffectivePolicy(origin OriginKind, endpoint netaddr.Endpoint, t1, t2, t3, t4 OptionLayer) (EffectivePolicy, error) {
	return ResolveEffectivePolicyWithOptions(origin, endpoint, t1, t2, t3, t4, PolicyResolveOptions{})
}

// ResolveEffectivePolicyWithOptions 在显式 PolicyResolveOptions 约束下执行四层策略求解。
func ResolveEffectivePolicyWithOptions(origin OriginKind, endpoint netaddr.Endpoint, t1, t2, t3, t4 OptionLayer, opts PolicyResolveOptions) (EffectivePolicy, error) {
	if !origin.IsValid() {
		return EffectivePolicy{}, ErrInvalidOrigin
	}
	if !endpoint.IsValid() {
		return EffectivePolicy{}, ErrInvalidEndpoint
	}
	origHost := OriginalHostSpec{textToken{endpoint.Host().String(), true}, algebraic.Some(endpoint.Host())}
	return ResolveEffectivePolicyWithOriginalHostOptions(origin, origHost, endpoint.Port(), t1, t2, t3, t4, opts)
}

// ResolveEffectivePolicyWithOriginalHost 支持以经校验的 OpenSSH 别名（如 "prod_db"）作为 OriginalHost（%n）执行默认求解。
func ResolveEffectivePolicyWithOriginalHost(origin OriginKind, originalHost OriginalHostSpec, defaultPort uint16, t1, t2, t3, t4 OptionLayer) (EffectivePolicy, error) {
	return ResolveEffectivePolicyWithOriginalHostOptions(origin, originalHost, defaultPort, t1, t2, t3, t4, PolicyResolveOptions{})
}

// ResolveEffectivePolicyWithOriginalHostOptions 在保留 OpenSSH 别名（%n）的同时应用双态 OriginAdHoc 求解开关。
func ResolveEffectivePolicyWithOriginalHostOptions(origin OriginKind, originalHost OriginalHostSpec, defaultPort uint16, t1, t2, t3, t4 OptionLayer, opts PolicyResolveOptions) (EffectivePolicy, error) {
	if !origin.IsValid() {
		return EffectivePolicy{}, ErrInvalidOrigin
	}
	if !originalHost.IsValid() || defaultPort == 0 {
		return EffectivePolicy{}, ErrInvalidEndpoint
	}
	for _, layer := range [4]OptionLayer{t1, t2, t3, t4} {
		if err := layer.Validate(); err != nil {
			return EffectivePolicy{}, err
		}
	}
	if !allowsFullTier4(origin, opts) {
		t4 = t4.FilterForNonOpenSSHOrigin()
	}
	// OriginManaged 仅当节点自身 Tier-2（node.options）显式开启 CanonicalizeHostname（yes/always）时放行规范化；
	// Tier-1 CLI、Tier-3 全局与 Tier-4 ~/.ssh/config 绝不隐式开启托管节点域名规范化。
	t2Canon, hasT2Canon := t2.CanonicalizeHostname().Get()
	allowManagedCanon := hasT2Canon && t2Canon.IsEnabled()
	merged := applyEffectiveGates(origin, allowManagedCanon, FoldOptionLayers(t1, t2, t3, t4, DefaultOptionLayer()))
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

func allowsFullTier4(origin OriginKind, opts PolicyResolveOptions) bool {
	return origin.AllowsFullOpenSSHConfig() || (origin == OriginAdHoc && opts.AllowFullAdHocTier4)
}

func applyEffectiveGates(origin OriginKind, allowManagedCanon bool, merged OptionLayer) OptionLayer {
	// OriginManaged 严禁由 Tier-1 CLI、Tier-3 全局 options 或 Tier-4 ~/.ssh/config 隐式开启 CanonicalizeHostname，
	// 仅当节点自身 Tier-2（node.options）显式开启且生效模式仍为启用时放行规范化，否则全部 Canonicalize* 字段钳位归零。
	if origin == OriginManaged && (!allowManagedCanon || !merged.canon.mode.OrElse(CanonicalizeNo).IsEnabled()) {
		merged.canon = DefaultOptionLayer().canon
	}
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

// ForIntermediateHop 返回按 INV-D2 剥离全部 Forward/Session/LocalExec 与 Canonicalize* 主机规范化选项后的中间跳生效策略副本。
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
func (p EffectivePolicy) CanonicalizeHostname() CanonicalizeMode {
	return vo(p.v, p.o.canon.mode, CanonicalizeNo)
}
func (p EffectivePolicy) CanonicalDomains() CanonicalDomains {
	return pickIf(p.v, p.o.canon.domains.Clone(), UnsetCanonicalDomains())
}
func (p EffectivePolicy) CanonicalizeMaxDots() int {
	return vo(p.v, p.o.canon.maxDots, DefaultCanonicalizeMaxDots)
}
func (p EffectivePolicy) CanonicalizeFallbackLocal() bool {
	return p.v && p.o.canon.fbLocal.OrElse(true)
}
func (p EffectivePolicy) CanonicalizePermittedCNAMEs() CanonicalizePermittedCNAMEs {
	return pickIf(p.v, p.o.canon.cnames.Clone(), UnsetCanonicalizePermittedCNAMEs())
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
