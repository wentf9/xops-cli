package inventory

import (
	"io"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

const authCanonicalDomainTag = "xops.inventory.auth_method.v1"

// AuthMethodKind 标识 SSH 认证方式判别类别；零值 AuthMethodKindInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type AuthMethodKind uint8

const (
	AuthMethodKindInvalid             AuthMethodKind = iota // 无效认证方式（零值失败关闭）
	AuthMethodKindPassword                                  // 密码凭据引用认证
	AuthMethodKindPrivateKey                                // 私钥与可选证书/绑定口令认证
	AuthMethodKindAgent                                     // SSH Agent 认证
	AuthMethodKindKeyboardInteractive                       // RFC 4256 质询应答认证
	AuthMethodKindComposite                                 // 多因素或有序组合认证
)

// ParseAuthMethodKind 严格解析认证方式类别文本。
func ParseAuthMethodKind(raw string) (AuthMethodKind, error) {
	return invgraph.ParseEnumByName(raw, AuthMethodKindPassword, AuthMethodKindComposite, AuthMethodKindInvalid, AuthMethodKind.String, ErrInvalidAuthMethod)
}
func (k AuthMethodKind) IsValid() bool {
	return k >= AuthMethodKindPassword && k <= AuthMethodKindComposite
}
func (k AuthMethodKind) IsZero() bool { return k == AuthMethodKindInvalid }
func (k AuthMethodKind) String() string {
	return invgraph.EnumName(uint8(k), "invalid", "invalid", "password", "private_key", "agent", "keyboard_interactive", "composite")
}
func (k AuthMethodKind) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, k.IsValid(), k.String(), ErrInvalidAuthMethod)
}
func (k AuthMethodKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *AuthMethodKind) UnmarshalText(text []byte) error {
	return unmarshalText(k, text, ParseAuthMethodKind)
}

// AuthMethod 是 SSH 认证方式的封闭代数和类型（RFC §3.6）：
// *AuthPassword | *AuthPrivateKey | *AuthAgent | *AuthKeyboardInteractive | *AuthComposite。
//
//xops:failclosed
type AuthMethod interface {
	sealedAuthMethod()
	Kind() AuthMethodKind
	IsValid() bool
}

// AuthPassword、AuthPrivateKey、AuthAgent、AuthKeyboardInteractive 与 AuthComposite 为全部不可变封闭认证变体。
//
//xops:opaque
//xops:failclosed
type AuthPassword struct {
	passwordRef algebraic.Option[secret.Ref]
	valid       bool
}

//xops:opaque
//xops:failclosed
type AuthPrivateKey struct {
	keyPaths   algebraic.NonEmpty[KeyPathSpec]
	passphrase algebraic.Option[KeyPassphraseBinding]
	certPaths  []CertPathSpec
	valid      bool
}

//xops:opaque
//xops:failclosed
type AuthAgent struct {
	spec                algebraic.Option[AgentSpec]
	allowedFingerprints []KeyFingerprint
	identitiesOnly      bool
	valid               bool
}

//xops:opaque
//xops:failclosed
type AuthKeyboardInteractive struct {
	rules algebraic.NonEmpty[ChallengeRule]
	valid bool
}

//xops:opaque
//xops:failclosed
type AuthComposite struct {
	methods algebraic.NonEmpty[AuthMethod]
	valid   bool
}

func (*AuthPassword) sealedAuthMethod()            {}
func (*AuthPrivateKey) sealedAuthMethod()          {}
func (*AuthAgent) sealedAuthMethod()               {}
func (*AuthKeyboardInteractive) sealedAuthMethod() {}
func (*AuthComposite) sealedAuthMethod()           {}

// NewAuthPassword、NewAuthPasswordPrompt、NewAuthPrivateKey、NewAuthAgent、NewAuthKeyboardInteractive 与 NewAuthComposite 构造不可变认证方式。
func NewAuthPassword(ref secret.Ref) (*AuthPassword, error) {
	if !ref.IsValid() {
		return nil, domi18n.EF(ErrInvalidAuthMethod, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "password_ref"))
	}
	return &AuthPassword{passwordRef: algebraic.Some(ref), valid: true}, nil
}

// NewAuthPasswordPrompt 构造不绑定持久化凭据引用的交互式密码认证变体（运行期按需触发惰性 PasswordCallback）。
func NewAuthPasswordPrompt() *AuthPassword {
	return &AuthPassword{passwordRef: algebraic.None[secret.Ref](), valid: true}
}
func NewAuthPrivateKey(keyPaths algebraic.NonEmpty[KeyPathSpec], passphrase algebraic.Option[KeyPassphraseBinding], certPaths []CertPathSpec) (*AuthPrivateKey, error) {
	pb, hasPB := passphrase.Get()
	if !keyPaths.IsValid() || slices.ContainsFunc(keyPaths.Slice(), KeyPathSpec.IsZero) ||
		(hasPB && !pb.IsValid()) || len(certPaths) > invgraph.MaxCertPaths || slices.ContainsFunc(certPaths, CertPathSpec.IsZero) {
		return nil, domi18n.EF(ErrInvalidAuthMethod, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "private_key"))
	}
	return &AuthPrivateKey{keyPaths, passphrase, slices.Clone(certPaths), true}, nil
}
func NewAuthAgent(spec algebraic.Option[AgentSpec]) (*AuthAgent, error) {
	return NewAuthAgentWithFilter(spec, nil, false)
}

// NewAuthAgentWithFilter 构造带可选公钥指纹过滤列表与 IdentitiesOnly 标志的不可变 AuthAgent（防御性拷贝并保序去重）。
func NewAuthAgentWithFilter(spec algebraic.Option[AgentSpec], allowedFingerprints []KeyFingerprint, identitiesOnly bool) (*AuthAgent, error) {
	if s, ok := spec.Get(); ok && !s.IsValid() {
		return nil, domi18n.EF(ErrInvalidAuthMethod, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "agent_spec"))
	}
	dedup, err := dedupAgentFingerprints(allowedFingerprints)
	if err != nil {
		return nil, err
	}
	return &AuthAgent{spec: spec, allowedFingerprints: dedup, identitiesOnly: identitiesOnly, valid: true}, nil
}

func dedupAgentFingerprints(raw []KeyFingerprint) ([]KeyFingerprint, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]KeyFingerprint, 0, len(raw))
	for _, fp := range raw {
		if !fp.IsValid() {
			return nil, domi18n.EF(ErrInvalidAuthMethod, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "allowed_fingerprints"))
		}
		if !slices.ContainsFunc(out, fp.Equal) {
			if len(out) >= invgraph.MaxAllowedAgentFingerprints {
				return nil, domi18n.EF(ErrInvalidAuthMethod, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "allowed_fingerprints"), domi18n.Int("count", len(out)+1), domi18n.Int("limit", invgraph.MaxAllowedAgentFingerprints))
			}
			out = append(out, fp)
		}
	}
	return out, nil
}
func NewAuthKeyboardInteractive(rules algebraic.NonEmpty[ChallengeRule]) (*AuthKeyboardInteractive, error) {
	if !rules.IsValid() {
		return nil, domi18n.EF(ErrInvalidAuthMethod, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "rules"))
	}
	if err := invgraph.ValidateUniqueRuleNames(rules.Slice(), func(r ChallengeRule) bool { return r != nil && r.IsValid() }, ChallengeRule.Name, ErrInvalidAuthMethod, ErrInvalidChallengeRule); err != nil {
		return nil, err
	}
	return &AuthKeyboardInteractive{rules, true}, nil
}
func NewAuthComposite(methods algebraic.NonEmpty[AuthMethod]) (*AuthComposite, error) {
	if !methods.IsValid() {
		return nil, domi18n.EF(ErrInvalidAuthMethod, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "methods"))
	}
	visiting := make(map[*AuthComposite]bool)
	for _, m := range methods.Slice() {
		if err := validateAuthMethodDepth(m, 2, visiting); err != nil {
			return nil, err
		}
	}
	return &AuthComposite{methods, true}, nil
}

func validateAuthMethodDepth(m AuthMethod, depth int, visiting map[*AuthComposite]bool) error {
	if m == nil || !m.IsValid() {
		return ErrInvalidAuthMethod
	}
	switch v := m.(type) {
	case *AuthPassword, *AuthPrivateKey, *AuthAgent, *AuthKeyboardInteractive:
		return nil
	case *AuthComposite:
		if depth > maxAuthCompositeDepth {
			return domi18n.EF(ErrAuthCompositeTooDeep, domi18n.KeyCommonFieldMaxExceeded, domi18n.Str("field", "depth"), domi18n.Int("value", depth), domi18n.Int("max", maxAuthCompositeDepth))
		}
		if visiting[v] {
			return domi18n.EF(ErrInvalidAuthMethod, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "composite"))
		}
		visiting[v] = true
		defer delete(visiting, v)
		for _, sub := range v.methods.Slice() {
			if err := validateAuthMethodDepth(sub, depth+1, visiting); err != nil {
				return err
			}
		}
		return nil
	default:
		return ErrInvalidAuthMethod
	}
}

// 五类认证变体的零值与 nil 安全只读访问器（切片返回防御性副本）。
func (a *AuthPassword) IsValid() bool {
	if a == nil || !a.valid {
		return false
	}
	ref, ok := a.passwordRef.Get()
	return !ok || ref.IsValid()
}
func (a *AuthPassword) Kind() AuthMethodKind { return kindIf(a.IsValid(), AuthMethodKindPassword) }
func (a *AuthPassword) PasswordRef() algebraic.Option[secret.Ref] {
	return getValid(a, func(v *AuthPassword) algebraic.Option[secret.Ref] { return v.passwordRef })
}
func (a *AuthPrivateKey) IsValid() bool        { return a != nil && a.valid && a.keyPaths.IsValid() }
func (a *AuthPrivateKey) Kind() AuthMethodKind { return kindIf(a.IsValid(), AuthMethodKindPrivateKey) }
func (a *AuthPrivateKey) KeyPaths() algebraic.NonEmpty[KeyPathSpec] {
	return getValid(a, func(v *AuthPrivateKey) algebraic.NonEmpty[KeyPathSpec] { return v.keyPaths })
}
func (a *AuthPrivateKey) Passphrase() algebraic.Option[KeyPassphraseBinding] {
	return getValid(a, func(v *AuthPrivateKey) algebraic.Option[KeyPassphraseBinding] { return v.passphrase })
}
func (a *AuthPrivateKey) CertPaths() []CertPathSpec {
	return getValid(a, func(v *AuthPrivateKey) []CertPathSpec { return slices.Clone(v.certPaths) })
}
func (a *AuthAgent) IsValid() bool {
	if a == nil || !a.valid || len(a.allowedFingerprints) > invgraph.MaxAllowedAgentFingerprints {
		return false
	}
	if s, ok := a.spec.Get(); ok && !s.IsValid() {
		return false
	}
	return !slices.ContainsFunc(a.allowedFingerprints, KeyFingerprint.IsZero)
}
func (a *AuthAgent) Kind() AuthMethodKind { return kindIf(a.IsValid(), AuthMethodKindAgent) }
func (a *AuthAgent) Spec() algebraic.Option[AgentSpec] {
	return getValid(a, func(v *AuthAgent) algebraic.Option[AgentSpec] { return v.spec })
}
func (a *AuthAgent) AllowedFingerprints() []KeyFingerprint {
	return getValid(a, func(v *AuthAgent) []KeyFingerprint { return slices.Clone(v.allowedFingerprints) })
}
func (a *AuthAgent) IdentitiesOnly() bool        { return a.IsValid() && a.identitiesOnly }
func (a *AuthKeyboardInteractive) IsValid() bool { return a != nil && a.valid && a.rules.IsValid() }
func (a *AuthKeyboardInteractive) Kind() AuthMethodKind {
	return kindIf(a.IsValid(), AuthMethodKindKeyboardInteractive)
}
func (a *AuthKeyboardInteractive) Rules() []ChallengeRule {
	return getValid(a, func(v *AuthKeyboardInteractive) []ChallengeRule { return v.rules.Slice() })
}
func (a *AuthComposite) IsValid() bool        { return a != nil && a.valid && a.methods.IsValid() }
func (a *AuthComposite) Kind() AuthMethodKind { return kindIf(a.IsValid(), AuthMethodKindComposite) }
func (a *AuthComposite) Methods() []AuthMethod {
	return getValid(a, func(v *AuthComposite) []AuthMethod { return v.methods.Slice() })
}

// EqualAuthMethod 严格按值比对两个 AuthMethod 是否均有效且结构完全等价。
func EqualAuthMethod(a, b AuthMethod) bool {
	if a == nil || b == nil || !a.IsValid() || !b.IsValid() {
		return false
	}
	switch va := a.(type) {
	case *AuthPassword:
		vb, ok := b.(*AuthPassword)
		return ok && vb.IsValid() && equalOptionFunc(va.passwordRef, vb.passwordRef, secret.Ref.Equal)
	case *AuthPrivateKey:
		vb, ok := b.(*AuthPrivateKey)
		return ok && vb.IsValid() && slices.EqualFunc(va.keyPaths.Slice(), vb.keyPaths.Slice(), KeyPathSpec.Equal) &&
			equalOptionFunc(va.passphrase, vb.passphrase, KeyPassphraseBinding.Equal) &&
			slices.EqualFunc(va.certPaths, vb.certPaths, CertPathSpec.Equal)
	case *AuthAgent:
		vb, ok := b.(*AuthAgent)
		return ok && vb.IsValid() && algebraic.EqualOption(va.spec, vb.spec) &&
			va.identitiesOnly == vb.identitiesOnly &&
			slices.EqualFunc(va.allowedFingerprints, vb.allowedFingerprints, KeyFingerprint.Equal)
	case *AuthKeyboardInteractive:
		vb, ok := b.(*AuthKeyboardInteractive)
		return ok && vb.IsValid() && slices.EqualFunc(va.rules.Slice(), vb.rules.Slice(), EqualChallengeRule)
	case *AuthComposite:
		vb, ok := b.(*AuthComposite)
		return ok && vb.IsValid() && slices.EqualFunc(va.methods.Slice(), vb.methods.Slice(), EqualAuthMethod)
	default:
		return false
	}
}

// WriteAuthMethodCanonical 以零反射、零明文的方式写入 AuthMethod 规范摘要字节流，供 plan.HopSpec 计算认证摘要。
func WriteAuthMethodCanonical(w io.Writer, m AuthMethod) error {
	if w == nil {
		return ErrNilWriter
	}
	enc := invgraph.NewCanonicalEncoder(w)
	enc.WriteString(authCanonicalDomainTag)
	if err := writeAuthMethodNode(enc, m); err != nil {
		return err
	}
	return enc.Err()
}

func writeAuthMethodNode(enc *invgraph.CanonicalEncoder, m AuthMethod) error {
	if m == nil || !m.IsValid() {
		return ErrInvalidAuthMethod
	}
	enc.WriteUint8(uint8(m.Kind()))
	switch v := m.(type) {
	case *AuthPassword:
		ref, ok := v.passwordRef.Get()
		enc.WriteUint8(pickIf[uint8](ok, 1, 0))
		if ok {
			enc.WriteString(ref.String())
		}
	case *AuthPrivateKey:
		writePrivateKeyCanonical(enc, v)
	case *AuthAgent:
		sp, ok := v.spec.Get()
		enc.WriteUint8(pickIf[uint8](ok, 1, 0))
		if ok {
			enc.WriteString(sp.String())
		}
		enc.WriteUint8(pickIf[uint8](v.identitiesOnly, 1, 0))
		invgraph.WriteStringers(enc, v.allowedFingerprints)
	case *AuthKeyboardInteractive:
		return writeCanonicalList(enc, v.rules.Slice(), writeChallengeRuleCanonical)
	case *AuthComposite:
		return writeCanonicalList(enc, v.methods.Slice(), writeAuthMethodNode)
	default:
		return ErrInvalidAuthMethod
	}
	return enc.Err()
}

func writePrivateKeyCanonical(enc *invgraph.CanonicalEncoder, v *AuthPrivateKey) {
	invgraph.WriteStringers(enc, v.keyPaths.Slice())
	pb, ok := v.passphrase.Get()
	enc.WriteUint8(pickIf[uint8](ok, 1, 0))
	if ok {
		enc.WriteString(pb.PassphraseRef().String())
		enc.WriteString(pb.KeyFingerprint().String())
	}
	invgraph.WriteStringers(enc, v.certPaths)
}

func writeCanonicalList[T any](enc *invgraph.CanonicalEncoder, items []T, fn func(*invgraph.CanonicalEncoder, T) error) error {
	enc.WriteUint64(uint64(len(items)))
	for _, item := range items {
		if err := fn(enc, item); err != nil {
			return err
		}
	}
	return enc.Err()
}
