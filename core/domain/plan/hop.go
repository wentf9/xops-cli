package plan

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const hopSpecDomainTag = "xops.plan.hop_spec.v1"

// HopSpecInput 是构造不可变 HopSpec 的显式入参规格（仅携带零明文 inventory.AuthMethod，内部派生 AuthKind 与 AuthDigest 防止漂移）。
type HopSpecInput struct {
	HopIndex         uint32
	NodeID           string
	Origin           option.OriginKind
	Endpoint         netaddr.Endpoint
	OriginalHost     option.OriginalHostSpec
	CanonicalHost    algebraic.Option[netaddr.CanonicalHost] // 可选：规范 FQDN 锚点（ADR-021 起常规连接不在计划期冻结单 IP，由拨号期统一 DNS 多 IP/双栈容错解析）
	ResolvedEndpoint algebraic.Option[netaddr.Endpoint]      // 可选：显式冻结的解析拨号终点（需与 CanonicalHost 成对存在；常规直连/代理目标不冻结，防击穿多 IP 回退与跳板内网域名）
	Username         option.Username
	Auth             inventory.AuthMethod
	Transport        TransportPolicySpec
}

// HopSpec 表示多跳 SSH 连接计划中单跳的不可变规范规格（零明文、零反射）；
// 直接内嵌不可变 inventory.AuthMethod 并在构造期派生 authKind 与 authDigest 以杜绝三者漂移，
// 同时支持按需携带冻结规范 FQDN 与解析终点并参与 Merkle 摘要（ADR-021 下常规拨号由连接期统一 DNS 多 IP/双栈执行）；
// 经 //xops:canonicalhash 由 xopsvet/digestcover 校验 WriteCanonical 100% 全字段覆盖。
//
//xops:opaque
//xops:failclosed
//xops:canonicalhash
type HopSpec struct {
	hopIndex         uint32
	nodeID           string
	origin           option.OriginKind
	endpoint         netaddr.Endpoint
	originalHost     option.OriginalHostSpec
	canonicalHost    algebraic.Option[netaddr.CanonicalHost]
	resolvedEndpoint algebraic.Option[netaddr.Endpoint]
	username         option.Username
	auth             inventory.AuthMethod
	authKind         inventory.AuthMethodKind
	authDigest       security.Digest
	transport        TransportPolicySpec
	valid            bool
}

// AuthMethodDigest 计算 inventory.AuthMethod 的零明文确定性 SHA-256 摘要，供 HopSpec 绑定认证身份。
func AuthMethodDigest(auth inventory.AuthMethod) (security.Digest, error) {
	h := sha256.New()
	if err := inventory.WriteAuthMethodCanonical(h, auth); err != nil {
		var zero security.Digest
		return zero, domi18n.WrapSentinel(ErrInvalidHopSpec, err)
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum), nil
}

// NewHopSpec 校验全部单跳规格字段并在内部由 Auth 派生 AuthKind 与 AuthDigest，构造不可变 HopSpec。
func NewHopSpec(in HopSpecInput) (HopSpec, error) {
	if err := validateHopSpecInput(in); err != nil {
		return HopSpec{}, err
	}
	digest, err := AuthMethodDigest(in.Auth)
	if err != nil {
		return HopSpec{}, err
	}
	return HopSpec{
		hopIndex: in.HopIndex, nodeID: in.NodeID, origin: in.Origin,
		endpoint: in.Endpoint, originalHost: in.OriginalHost,
		canonicalHost: in.CanonicalHost, resolvedEndpoint: in.ResolvedEndpoint,
		username: in.Username, auth: in.Auth, authKind: in.Auth.Kind(), authDigest: digest,
		transport: in.Transport, valid: true,
	}, nil
}

// WithFrozenCanonical 返回附加冻结规范 FQDN 与可选解析拨号终点后的新不可变 HopSpec（零值或违反跨字段安全不变量一律失败关闭）。
func (h HopSpec) WithFrozenCanonical(canonicalHost algebraic.Option[netaddr.CanonicalHost], resolvedEndpoint algebraic.Option[netaddr.Endpoint]) (HopSpec, error) {
	if !h.IsValid() {
		return HopSpec{}, ErrInvalidHopSpec
	}
	if err := validateFrozenCanonical(h.origin, h.endpoint, canonicalHost, resolvedEndpoint); err != nil {
		return HopSpec{}, err
	}
	out := h
	out.canonicalHost = canonicalHost
	out.resolvedEndpoint = resolvedEndpoint
	return out, nil
}

// NewHopSpecFromAuth 直接结合已求解 EffectivePolicy 与封闭 AuthMethod 构造不可变 HopSpec。
func NewHopSpecFromAuth(hopIndex uint32, nodeID string, user option.Username, auth inventory.AuthMethod, policy option.EffectivePolicy) (HopSpec, error) {
	if !policy.IsValid() {
		return HopSpec{}, domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "effective_policy"))
	}
	tp, err := TransportPolicyFromEffective(policy)
	if err != nil {
		return HopSpec{}, domi18n.WrapSentinel(ErrInvalidHopSpec, err)
	}
	return NewHopSpec(HopSpecInput{
		HopIndex: hopIndex, NodeID: nodeID, Origin: policy.Origin(),
		Endpoint: policy.Endpoint(), OriginalHost: policy.OriginalHost(),
		Username: user, Auth: auth, Transport: tp,
	})
}

// NewIntermediateHopSpecFromAuth 按 INV-D2 剥离全部 Forward/Session/LocalExec 选项后构造中间跳不可变 HopSpec。
func NewIntermediateHopSpecFromAuth(hopIndex uint32, nodeID string, user option.Username, auth inventory.AuthMethod, policy option.EffectivePolicy) (HopSpec, error) {
	if !policy.IsValid() {
		return HopSpec{}, domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "effective_policy"))
	}
	return NewHopSpecFromAuth(hopIndex, nodeID, user, auth, policy.ForIntermediateHop())
}

// StripForIntermediateHop 返回按 INV-D2 剥离全部 Forward/Session/LocalExec 策略后的中间跳 HopSpec 副本。
func (h HopSpec) StripForIntermediateHop() HopSpec {
	if !h.IsValid() {
		return HopSpec{}
	}
	out := h
	out.transport = h.transport.StripForIntermediateHop()
	return out
}

func (h HopSpec) withoutControlPolicy() HopSpec {
	if !h.IsValid() {
		return HopSpec{}
	}
	out := h
	out.transport = h.transport.withoutControlPolicy()
	return out
}

func (h HopSpec) withoutForwardAgent() HopSpec {
	if !h.IsValid() {
		return HopSpec{}
	}
	out := h
	out.transport = h.transport.withoutForwardAgent()
	return out
}

func validateHopSpecInput(in HopSpecInput) error {
	switch {
	case !isValidNodeLabel(in.NodeID):
		return domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "node_id"), domi18n.BoundStr("value", in.NodeID))
	case !in.Origin.IsValid():
		return domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "origin"))
	case !in.Endpoint.IsValid() || !in.OriginalHost.IsValid():
		return domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "endpoint"))
	case !in.Username.IsValid():
		return domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "username"))
	case in.Auth == nil || !in.Auth.IsValid() || !in.Auth.Kind().IsValid():
		return domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "auth"))
	case !in.Transport.IsValid():
		return domi18n.WrapSentinel(ErrInvalidHopSpec, ErrInvalidTransportPolicy)
	}
	return validateFrozenCanonical(in.Origin, in.Endpoint, in.CanonicalHost, in.ResolvedEndpoint)
}

// validateFrozenCanonical 强制冻结规范 FQDN 与解析终点的跨字段安全不变量：
//  1. 仅当 Endpoint.Host() 为 DNS 主机名时允许携带冻结 CanonicalHost / ResolvedEndpoint（IP 字面量终点严禁携带规范化域名或替换拨号 IP）；
//  2. CanonicalHost 非空时必须为合法 DNS FQDN（禁止 IP 字面量）；
//  3. ResolvedEndpoint 非空时必须成对存在 CanonicalHost、其主机必须为解析后 IP 且端口严格等于 Endpoint.Port()。
//     （ADR-021 R-B2：常规直连/代理目标不在计划期冻结单 IP，连接期由统一 DNS 端口执行多 IP/双栈拨号与 search_domains 展开。）
func validateFrozenCanonical(
	_ option.OriginKind,
	endpoint netaddr.Endpoint,
	canonicalHost algebraic.Option[netaddr.CanonicalHost],
	resolvedEndpoint algebraic.Option[netaddr.Endpoint],
) error {
	ch, hasCH := canonicalHost.Get()
	re, hasRE := resolvedEndpoint.Get()
	if !hasCH && !hasRE {
		return nil
	}
	if !endpoint.Host().IsDNS() {
		return domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "canonical_host"))
	}
	if hasCH && (!ch.IsValid() || !ch.IsDNS()) {
		return domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "canonical_host"))
	}
	if hasRE && (!hasCH || !re.IsValid() || !re.Host().IsIP() || re.Port() != endpoint.Port()) {
		return domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "resolved_endpoint"))
	}
	return nil
}

func isValidFrozenCanonical(
	_ option.OriginKind,
	endpoint netaddr.Endpoint,
	canonicalHost algebraic.Option[netaddr.CanonicalHost],
	resolvedEndpoint algebraic.Option[netaddr.Endpoint],
) bool {
	ch, hasCH := canonicalHost.Get()
	re, hasRE := resolvedEndpoint.Get()
	if !hasCH && !hasRE {
		return true
	}
	if !endpoint.Host().IsDNS() {
		return false
	}
	if hasCH && (!ch.IsValid() || !ch.IsDNS()) {
		return false
	}
	return !hasRE || (hasCH && re.IsValid() && re.Host().IsIP() && re.Port() == endpoint.Port())
}

func (h HopSpec) IsValid() bool {
	return h.valid && h.nodeID != "" && h.origin.IsValid() && h.endpoint.IsValid() &&
		h.originalHost.IsValid() && isValidFrozenCanonical(h.origin, h.endpoint, h.canonicalHost, h.resolvedEndpoint) &&
		h.username.IsValid() && h.auth != nil && h.auth.IsValid() &&
		h.authKind.IsValid() && h.auth.Kind() == h.authKind && h.authDigest.IsValid() && h.transport.IsValid()
}
func (h HopSpec) IsZero() bool                          { return !h.IsValid() }
func (h HopSpec) HopIndex() uint32                      { return h.hopIndex }
func (h HopSpec) NodeID() string                        { return h.nodeID }
func (h HopSpec) Origin() option.OriginKind             { return h.origin }
func (h HopSpec) Endpoint() netaddr.Endpoint            { return h.endpoint }
func (h HopSpec) OriginalHost() option.OriginalHostSpec { return h.originalHost }
func (h HopSpec) CanonicalHost() algebraic.Option[netaddr.CanonicalHost] {
	return pickIf(h.IsValid(), h.canonicalHost, algebraic.None[netaddr.CanonicalHost]())
}
func (h HopSpec) ResolvedEndpoint() algebraic.Option[netaddr.Endpoint] {
	return pickIf(h.IsValid(), h.resolvedEndpoint, algebraic.None[netaddr.Endpoint]())
}

// EffectiveDialEndpoint 返回本跳实际拨号终点（存在冻结解析终点时优先使用以防两步审批 DNS 漂移，否则回退 Endpoint）。
func (h HopSpec) EffectiveDialEndpoint() netaddr.Endpoint {
	if !h.IsValid() {
		var zero netaddr.Endpoint
		return zero
	}
	if re, ok := h.resolvedEndpoint.Get(); ok {
		return re
	}
	return h.endpoint
}
func (h HopSpec) Username() option.Username          { return h.username }
func (h HopSpec) Auth() inventory.AuthMethod         { return pickIf(h.IsValid(), h.auth, nil) }
func (h HopSpec) AuthKind() inventory.AuthMethodKind { return h.authKind }
func (h HopSpec) AuthDigest() security.Digest        { return h.authDigest }
func (h HopSpec) Transport() TransportPolicySpec     { return h.transport }

// Equal 严格比对两跳规格是否均有效且全部字段完全一致。
func (h HopSpec) Equal(o HopSpec) bool {
	chA, okCA := h.canonicalHost.Get()
	chB, okCB := o.canonicalHost.Get()
	reA, okRA := h.resolvedEndpoint.Get()
	reB, okRB := o.resolvedEndpoint.Get()
	return h.IsValid() && o.IsValid() && h.hopIndex == o.hopIndex && h.nodeID == o.nodeID &&
		h.origin == o.origin && h.endpoint.Equal(o.endpoint) && h.originalHost.Equal(o.originalHost) &&
		okCA == okCB && (!okCA || chA.Equal(chB)) && okRA == okRB && (!okRA || reA.Equal(reB)) &&
		h.username.Equal(o.username) && inventory.EqualAuthMethod(h.auth, o.auth) &&
		h.authKind == o.authKind && h.authDigest.Equal(o.authDigest) && h.transport.Equal(o.transport)
}

// WriteCanonical 以零反射、长度前缀与域分离方式将 HopSpec 全部字段写入 w（受 digestcover 校验）。
func (h HopSpec) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !h.valid || !h.IsValid() {
		return ErrInvalidHopSpec
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(hopSpecDomainTag)
	enc.writeUint32(h.hopIndex)
	enc.writeString(h.nodeID)
	enc.writeUint8(uint8(h.origin))
	enc.writeString(h.endpoint.String())
	enc.writeString(h.originalHost.String())
	writeOptCanonicalHost(enc, h.canonicalHost)
	writeOptEndpoint(enc, h.resolvedEndpoint)
	enc.writeString(h.username.String())
	if enc.err == nil {
		enc.fail(inventory.WriteAuthMethodCanonical(w, h.auth))
	}
	enc.writeUint8(uint8(h.authKind))
	sum, ok := h.authDigest.Bytes()
	if !ok {
		return ErrInvalidHopSpec
	}
	enc.writeBytes(sum[:])
	if enc.err == nil {
		enc.fail(h.transport.WriteCanonical(w))
	}
	return enc.err
}

func writeOptCanonicalHost(enc *canonicalEncoder, opt algebraic.Option[netaddr.CanonicalHost]) {
	if h, ok := opt.Get(); ok {
		enc.writeUint8(1)
		enc.writeString(h.String())
	} else {
		enc.writeUint8(0)
	}
}

func writeOptEndpoint(enc *canonicalEncoder, opt algebraic.Option[netaddr.Endpoint]) {
	if ep, ok := opt.Get(); ok {
		enc.writeUint8(1)
		enc.writeString(ep.String())
	} else {
		enc.writeUint8(0)
	}
}

type authMethodWire struct{ auth inventory.AuthMethod }

func (a authMethodWire) MarshalJSONTo(enc *jsontext.Encoder) error {
	return inventory.MarshalAuthMethodTo(enc, a.auth)
}
func (a *authMethodWire) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	m, err := inventory.UnmarshalAuthMethodFrom(dec)
	if err != nil {
		a.auth = nil
		return err
	}
	a.auth = m
	return nil
}

type hopSpecWire struct {
	HopIndex         algebraic.Option[uint32]                   `json:"hop_index"`
	NodeID           algebraic.Option[string]                   `json:"node_id"`
	Origin           algebraic.Option[option.OriginKind]        `json:"origin"`
	Endpoint         algebraic.Option[netaddr.Endpoint]         `json:"endpoint"`
	OriginalHost     algebraic.Option[option.OriginalHostSpec]  `json:"original_host"`
	CanonicalHost    algebraic.Option[netaddr.CanonicalHost]    `json:"canonical_host,omitzero"`
	ResolvedEndpoint algebraic.Option[netaddr.Endpoint]         `json:"resolved_endpoint,omitzero"`
	Username         algebraic.Option[option.Username]          `json:"username"`
	Auth             algebraic.Option[authMethodWire]           `json:"auth"`
	AuthKind         algebraic.Option[inventory.AuthMethodKind] `json:"auth_kind"`
	AuthDigest       algebraic.Option[security.Digest]          `json:"auth_digest"`
	Transport        algebraic.Option[TransportPolicySpec]      `json:"transport"`
}

// MarshalJSONTo 实现 HopSpec 的 json/v2 确定性编码。
func (h HopSpec) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !h.IsValid() {
		return ErrInvalidHopSpec
	}
	return jsonv2.MarshalEncode(enc, hopSpecWire{
		HopIndex: algebraic.Some(h.hopIndex), NodeID: algebraic.Some(h.nodeID),
		Origin: algebraic.Some(h.origin), Endpoint: algebraic.Some(h.endpoint),
		OriginalHost:  algebraic.Some(h.originalHost),
		CanonicalHost: h.canonicalHost, ResolvedEndpoint: h.resolvedEndpoint,
		Username: algebraic.Some(h.username),
		Auth:     algebraic.Some(authMethodWire{h.auth}),
		AuthKind: algebraic.Some(h.authKind), AuthDigest: algebraic.Some(h.authDigest),
		Transport: algebraic.Some(h.transport),
	})
}

// UnmarshalJSONFrom 实现 HopSpec 的失败关闭 json/v2 解码，强制核验 auth 与派生 auth_kind/auth_digest 一致。
func (h *HopSpec) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(h, dec, ErrInvalidHopSpec, func(w hopSpecWire) (HopSpec, error) {
		idx, okIdx := w.HopIndex.Get()
		nid, okN := w.NodeID.Get()
		ori, okO := w.Origin.Get()
		ep, okE := w.Endpoint.Get()
		origHost, okH := w.OriginalHost.Get()
		user, okU := w.Username.Get()
		aw, okA := w.Auth.Get()
		ak, okAK := w.AuthKind.Get()
		ad, okAD := w.AuthDigest.Get()
		tp, okT := w.Transport.Get()
		if !okIdx || !okN || !okO || !okE || !okH || !okU || !okA || !okAK || !okAD || !okT {
			return HopSpec{}, domi18n.EF(ErrInvalidHopSpec, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", "hop_spec"))
		}
		rebuilt, err := NewHopSpec(HopSpecInput{
			HopIndex: idx, NodeID: nid, Origin: ori, Endpoint: ep, OriginalHost: origHost,
			CanonicalHost: w.CanonicalHost, ResolvedEndpoint: w.ResolvedEndpoint,
			Username: user, Auth: aw.auth, Transport: tp,
		})
		if err != nil {
			return HopSpec{}, err
		}
		if rebuilt.authKind != ak || !rebuilt.authDigest.Equal(ad) {
			return HopSpec{}, domi18n.EF(ErrTamperedPlanDigest, domi18n.KeyPlanDigestVerifyFailed, domi18n.Str("field", "auth_digest"))
		}
		return rebuilt, nil
	})
}
