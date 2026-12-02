package option

import (
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

// HopTarget 表示经严格校验的单个 ProxyJump 跳板目标（[user@]host[:port] 或别名）；零值恒无效。
// IPv6 字面量必须使用方括号包裹，规范化输出保留方括号而 Host() 返回无方括号规范主机名供 %j 使用。
//
//xops:opaque
//xops:failclosed
type HopTarget struct {
	user, host, raw string
	port            uint16
	valid           bool
}

// ParseHopTarget 校验并规范化单个 ProxyJump 跳板目标，复用 ParseUsername 校验用户段并强制 IPv6 方括号语法。
func ParseHopTarget(raw string) (HopTarget, error) {
	u, h, c, p, err := optparse.ParseHopTargetRaw(raw, ErrInvalidProxyRoute, ErrInvalidOption)
	return pickIf(err == nil, HopTarget{u, h, c, p, true}, HopTarget{}), err
}
func wrapProxyErr(err error) error {
	return pickIf[error](err == nil, nil, domi18n.WrapSentinel(ErrInvalidProxyRoute, err))
}

// HopTarget 只读访问器与文本编解码方法。
func (h HopTarget) IsValid() bool          { return h.valid }
func (h HopTarget) IsZero() bool           { return !h.valid }
func (h HopTarget) User() string           { return h.user }
func (h HopTarget) Host() string           { return h.host }
func (h HopTarget) String() string         { return h.raw }
func (h HopTarget) Port() (uint16, bool)   { return h.port, h.valid && h.port != 0 }
func (h HopTarget) Equal(o HopTarget) bool { return h.valid && o.valid && h.raw == o.raw }
func (h HopTarget) AppendText(b []byte) ([]byte, error) {
	return optparse.AppendValidText(b, h.raw, h.valid, ErrInvalidProxyRoute)
}
func (h HopTarget) MarshalText() ([]byte, error)  { return h.AppendText(nil) }
func (h *HopTarget) UnmarshalText(t []byte) error { return um(h, t, ParseHopTarget) }

// WithHost 返回替换跳板主机名但严格保持原 User() 与 Port() 不变的新 HopTarget（禁止借 newHost 注入 @/端口/任意 Unicode 空白；无效零值失败关闭）。
func (h HopTarget) WithHost(newHost string) (HopTarget, error) {
	if !h.valid || newHost == "" || strings.ContainsRune(newHost, '@') || strings.ContainsFunc(newHost, unicode.IsSpace) {
		return HopTarget{}, ErrInvalidProxyRoute
	}
	var b strings.Builder
	if h.user != "" {
		b.WriteString(h.user)
		b.WriteByte('@')
	}
	if strings.ContainsRune(newHost, ':') && !strings.HasPrefix(newHost, "[") {
		b.WriteByte('[')
		b.WriteString(newHost)
		b.WriteByte(']')
	} else {
		b.WriteString(newHost)
	}
	if h.port != 0 {
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(int(h.port)))
	}
	rewritten, err := ParseHopTarget(b.String())
	if err != nil || rewritten.user != h.user || rewritten.port != h.port {
		return HopTarget{}, ErrInvalidProxyRoute
	}
	return rewritten, nil
}

// RewriteProxyJumpHops 按纯映射函数 rewrite 重写 *ProxyJumpChain 中的跳板主机名，
// 完整保留每跳的 user@、:port 以及可能被遮蔽的 ProxyCommand 槽位；非跳板链原样返回 changed=false。
func RewriteProxyJumpHops(route ProxyRoute, rewrite func(host string) (string, bool)) (ProxyRoute, bool, error) {
	if rewrite == nil {
		return route, false, nil
	}
	switch v := route.(type) {
	case nil, *ProxyUnset, *ProxyDisabled, *ProxyCommandSpec:
		return route, false, nil
	case *ProxyJumpChain:
		return rewriteJumpChainHops(v, rewrite)
	default:
		return nil, false, ErrInvalidProxyRoute
	}
}

func rewriteJumpChainHops(v *ProxyJumpChain, rewrite func(host string) (string, bool)) (ProxyRoute, bool, error) {
	if !v.IsValid() {
		return nil, false, ErrInvalidProxyRoute
	}
	orig := v.hops.Slice()
	next := make([]HopTarget, len(orig))
	changed := false
	for i, hop := range orig {
		rewritten, hopChanged, err := rewriteSingleHopTarget(hop, rewrite)
		if err != nil {
			return nil, false, err
		}
		next[i] = rewritten
		changed = changed || hopChanged
	}
	if !changed {
		return v, false, nil
	}
	ne, err := algebraic.NonEmptyFromSlice(next)
	if err != nil {
		return nil, false, err
	}
	return &ProxyJumpChain{hops: ne, cmdSlot: v.cmdSlot, cmdValue: v.cmdValue}, true, nil
}

func rewriteSingleHopTarget(hop HopTarget, rewrite func(host string) (string, bool)) (HopTarget, bool, error) {
	target, ok := rewrite(hop.Host())
	if !ok || target == hop.Host() {
		return hop, false, nil
	}
	rewritten, err := hop.WithHost(target)
	if err != nil {
		return HopTarget{}, false, err
	}
	return rewritten, !rewritten.Equal(hop), nil
}

// SanitizedCmd 表示经单行与安全字符校验的命令模板（ProxyCommand / LocalCommand）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type SanitizedCmd struct{ textToken }

// NewSanitizedCmd、NewProxySanitizedCmd 与 NewLocalSanitizedCmd 构造并校验单行命令模板。
// NewSanitizedCmd 默认强制 INV-D4 基础占位符白名单（%%/%C/%d/%h/%i/%j/%L/%l/%n/%p/%r/%u，拒绝 %T）；
// NewProxySanitizedCmd 进一步收紧为 ssh_config(5) ProxyCommand 占位符（%%/%h/%n/%p/%r，严格拒绝 %T）；
// NewLocalSanitizedCmd 强制可执行词元 argv[0] 禁止 %T，仅在参数词元 argv[1:] 放行 LocalCommand 专属的 %T。
func NewSanitizedCmd(raw string) (SanitizedCmd, error) {
	t, err := optparse.ValidateSanitizedCmd(raw, ErrInvalidProxyRoute, ErrInvalidPercentInput)
	return pickIf(err == nil, SanitizedCmd{textToken{t, true}}, SanitizedCmd{}), err
}
func NewProxySanitizedCmd(raw string) (SanitizedCmd, error) {
	cmd, err := NewSanitizedCmd(raw)
	if err == nil && !cmd.isValidProxyCmd() {
		return SanitizedCmd{}, domi18n.WrapSentinel(ErrInvalidProxyRoute, ErrInvalidPercentInput)
	}
	return cmd, err
}
func NewLocalSanitizedCmd(raw string) (SanitizedCmd, error) {
	t, err := optparse.ValidateLocalSanitizedCmd(raw, ErrInvalidOption, ErrInvalidPercentInput)
	return pickIf(err == nil, SanitizedCmd{textToken{t, true}}, SanitizedCmd{}), err
}
func (c SanitizedCmd) isValidProxyCmd() bool {
	return c.valid && optparse.HasValidTemplateTokens(c.raw, optparse.AllowedProxyCmdPercentTokens, false)
}
func (c SanitizedCmd) Equal(o SanitizedCmd) bool           { return c.valid && o.valid && c.raw == o.raw }
func (c SanitizedCmd) AppendText(b []byte) ([]byte, error) { return c.app(b, ErrInvalidProxyRoute) }
func (c SanitizedCmd) MarshalText() ([]byte, error)        { return c.AppendText(nil) }
func (c *SanitizedCmd) UnmarshalText(t []byte) error       { return um(c, t, NewSanitizedCmd) }

// ProxyRoute 表示 OpenSSH ProxyJump / ProxyCommand 路由配置的封闭和类型（Sealed Sum Type）。
// 四变体：*ProxyUnset、*ProxyDisabled（全禁用或仅禁跳板）、*ProxyJumpChain（含遮蔽命令槽）、*ProxyCommandSpec。
//
//xops:failclosed
type ProxyRoute interface{ sealedProxyRoute() }

type (
	proxyDisableScope uint8
	proxyCmdSlot      uint8
	proxyJumpSlotKind uint8
)

const (
	proxyDisableAll      proxyDisableScope = iota // 零值最严：ProxyCommand=none 全禁用
	proxyDisableJumpOnly                          // ProxyJump=none 仅取消低层 ProxyJump
)
const (
	proxyCmdSlotUnset proxyCmdSlot = iota
	proxyCmdSlotDisabled
	proxyCmdSlotActive
)
const (
	proxyJumpSlotUnset proxyJumpSlotKind = iota
	proxyJumpSlotBlocked
	proxyJumpSlotActive
)

// ProxyUnset、ProxyDisabled、ProxyJumpChain 与 ProxyCommandSpec 为 ProxyRoute 全部封闭变体。
//
//xops:opaque
//xops:failclosed
type ProxyUnset struct{}

//xops:opaque
//xops:failclosed
type ProxyDisabled struct{ scope proxyDisableScope }

//xops:opaque
//xops:failclosed
type ProxyJumpChain struct {
	hops     algebraic.NonEmpty[HopTarget]
	cmdSlot  proxyCmdSlot
	cmdValue SanitizedCmd
}

//xops:opaque
//xops:failclosed
type ProxyCommandSpec struct{ cmd SanitizedCmd }

func (*ProxyUnset) sealedProxyRoute()        {}
func (*ProxyDisabled) sealedProxyRoute()     {}
func (*ProxyJumpChain) sealedProxyRoute()    {}
func (*ProxyCommandSpec) sealedProxyRoute()  {}
func NewProxyUnset() *ProxyUnset             { return &ProxyUnset{} }
func NewProxyDisabled() *ProxyDisabled       { return &ProxyDisabled{proxyDisableAll} }
func NewProxyJumpDisabled() *ProxyDisabled   { return &ProxyDisabled{proxyDisableJumpOnly} }
func (d *ProxyDisabled) IsFullDisable() bool { return d == nil || d.scope == proxyDisableAll }
func (d *ProxyDisabled) IsJumpOnly() bool    { return d != nil && d.scope == proxyDisableJumpOnly }
func (j *ProxyJumpChain) IsValid() bool      { return j != nil && j.hops.IsValid() }
func (c *ProxyCommandSpec) IsValid() bool    { return c != nil && c.cmd.isValidProxyCmd() }
func (j *ProxyJumpChain) Hops() algebraic.NonEmpty[HopTarget] {
	var zero algebraic.NonEmpty[HopTarget]
	return pickIf(j != nil, j.hops, zero)
}
func (c *ProxyCommandSpec) Command() SanitizedCmd {
	if c == nil {
		return SanitizedCmd{}
	}
	return c.cmd
}
func NewProxyJumpChain(hops algebraic.NonEmpty[HopTarget]) (*ProxyJumpChain, error) {
	if !hops.IsValid() || slices.ContainsFunc(hops.Slice(), func(h HopTarget) bool { return !h.IsValid() }) {
		return nil, domi18n.EF(ErrInvalidProxyRoute, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "proxy_jump"))
	}
	return &ProxyJumpChain{hops: hops}, nil
}
func NewProxyCommandSpec(cmd SanitizedCmd) (*ProxyCommandSpec, error) {
	if !cmd.isValidProxyCmd() {
		return nil, domi18n.EF(ErrInvalidProxyRoute, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "proxy_command"))
	}
	return &ProxyCommandSpec{cmd}, nil
}

// ParseProxyJump 与 ParseProxyCommand 解析 OpenSSH 代理路由指令。
func ParseProxyJump(raw string) (ProxyRoute, error) {
	isNone, parts, err := optparse.ParseProxyJumpDirective(raw, ErrInvalidProxyRoute, ErrInvalidOption)
	if err != nil || isNone {
		return pickIf[ProxyRoute](isNone, NewProxyJumpDisabled(), nil), err
	}
	hops := make([]HopTarget, len(parts))
	for i, p := range parts {
		hops[i] = HopTarget{p.User, p.Host, p.Raw, p.Port, true}
	}
	ne, err := algebraic.NonEmptyFromSlice(hops)
	return pickIf[ProxyRoute](err == nil, &ProxyJumpChain{hops: ne}, nil), wrapProxyErr(err)
}
func ParseProxyCommand(raw string) (ProxyRoute, error) {
	t, isNone, err := optparse.TrimProxyDirective(raw, "ProxyCommand", ErrInvalidProxyRoute)
	if err != nil || isNone {
		return pickIf[ProxyRoute](isNone, NewProxyDisabled(), nil), err
	}
	cmd, err := NewProxySanitizedCmd(t)
	return pickIf[ProxyRoute](err == nil, &ProxyCommandSpec{cmd}, nil), err
}

// proxyPair 将 ProxyRoute 忠实嵌入直积幺半群 FirstWins[JumpSlot] × FirstWins[CmdSlot]，严格保证结合律。
type proxyPair struct {
	jumpKind proxyJumpSlotKind
	hops     algebraic.NonEmpty[HopTarget]
	cmdSlot  proxyCmdSlot
	cmdVal   SanitizedCmd
}

func toProxyPair(route ProxyRoute) (proxyPair, bool) {
	failClosed := proxyPair{jumpKind: proxyJumpSlotBlocked, cmdSlot: proxyCmdSlotDisabled}
	switch v := route.(type) {
	case nil, *ProxyUnset:
		return proxyPair{}, true
	case *ProxyDisabled:
		if v == nil || (v.scope != proxyDisableAll && v.scope != proxyDisableJumpOnly) {
			return failClosed, false
		}
		return pickIf(v.scope == proxyDisableJumpOnly, proxyPair{jumpKind: proxyJumpSlotBlocked}, failClosed), true
	case *ProxyJumpChain:
		if !v.IsValid() || (v.cmdSlot == proxyCmdSlotActive && !v.cmdValue.isValidProxyCmd()) {
			return failClosed, false
		}
		return proxyPair{proxyJumpSlotActive, v.hops, v.cmdSlot, v.cmdValue}, true
	case *ProxyCommandSpec:
		if !v.IsValid() {
			return failClosed, false
		}
		return proxyPair{jumpKind: proxyJumpSlotBlocked, cmdSlot: proxyCmdSlotActive, cmdVal: v.cmd}, true
	default:
		return failClosed, false
	}
}
func fromProxyPair(p proxyPair) ProxyRoute {
	switch {
	case p.jumpKind == proxyJumpSlotUnset:
		return NewProxyUnset()
	case p.jumpKind == proxyJumpSlotActive:
		return &ProxyJumpChain{p.hops, p.cmdSlot, p.cmdVal}
	case p.cmdSlot == proxyCmdSlotActive:
		return &ProxyCommandSpec{p.cmdVal}
	case p.cmdSlot == proxyCmdSlotDisabled:
		return NewProxyDisabled()
	default:
		return NewProxyJumpDisabled()
	}
}

// ValidateProxyRoute、ComposeProxyRoute、FoldProxyRoutes 与 EqualProxyRoute 提供 ProxyRoute 校验、双槽复合、折叠与等价判定。
func ValidateProxyRoute(route ProxyRoute) error {
	if _, ok := toProxyPair(route); !ok {
		return domi18n.EF(ErrInvalidProxyRoute, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "proxy_route"))
	}
	return nil
}
func ComposeProxyRoute(higher, lower ProxyRoute) ProxyRoute {
	a, _ := toProxyPair(higher)
	b, _ := toProxyPair(lower)
	if a.jumpKind == proxyJumpSlotUnset {
		a.jumpKind, a.hops = b.jumpKind, b.hops
	}
	if a.cmdSlot == proxyCmdSlotUnset {
		a.cmdSlot, a.cmdVal = b.cmdSlot, b.cmdVal
	}
	return fromProxyPair(a)
}
func FoldProxyRoutes(layers ...ProxyRoute) ProxyRoute {
	return optparse.FoldMonoid[ProxyRoute](NewProxyUnset(), ComposeProxyRoute, layers)
}
func EqualProxyRoute(a, b ProxyRoute) bool {
	pa, okA := toProxyPair(a)
	pb, okB := toProxyPair(b)
	return okA && okB && pa.jumpKind == pb.jumpKind && pa.cmdSlot == pb.cmdSlot &&
		(pa.jumpKind != proxyJumpSlotActive || slices.Equal(pa.hops.Slice(), pb.hops.Slice())) &&
		(pa.cmdSlot != proxyCmdSlotActive || pa.cmdVal.Equal(pb.cmdVal))
}
