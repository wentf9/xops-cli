package invval

import (
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json/jsontext"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

type assetIDToken struct{ value string }

func (t assetIDToken) IsValid() bool  { return t.value != "" }
func (t assetIDToken) IsZero() bool   { return t.value == "" }
func (t assetIDToken) String() string { return t.value }
func (t assetIDToken) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, t.value != "", t.value, ErrInvalidID)
}
func (t assetIDToken) MarshalText() ([]byte, error) { return t.AppendText(nil) }

type keyFileToken struct{ raw string }

func (t keyFileToken) IsValid() bool  { return t.raw != "" }
func (t keyFileToken) IsZero() bool   { return t.raw == "" }
func (t keyFileToken) String() string { return t.raw }
func (t keyFileToken) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, t.raw != "", t.raw, ErrInvalidKeySpec)
}
func (t keyFileToken) MarshalText() ([]byte, error) { return t.AppendText(nil) }

func parseIdent[T ~struct{ assetIDToken }](raw string, forbidOpenSSH bool) (T, error) {
	if err := invgraph.ValidateAssetIdent(raw, forbidOpenSSH, ErrInvalidID); err != nil {
		var zero T
		return zero, err
	}
	return T(struct{ assetIDToken }{assetIDToken{raw}}), nil
}

func tryParseIdent[T ~struct{ assetIDToken }](raw string) (T, bool) {
	if !invgraph.IsValidAssetIdent(raw, true) {
		var zero T
		return zero, false
	}
	return T(struct{ assetIDToken }{assetIDToken{raw}}), true
}

func parseKeyFile[T ~struct{ keyFileToken }](raw string) (T, error) {
	c, err := invgraph.ValidateKeyFileSpec(raw, ErrInvalidKeySpec)
	if err != nil {
		var zero T
		return zero, err
	}
	return T(struct{ keyFileToken }{keyFileToken{c}}), nil
}

// HostID、IdentityID、NodeID、ProfileID、Alias、Tag、KeyPathSpec、CertPathSpec 与 AgentSpec 为强类型不透明值对象（零值失败关闭）。
//
//xops:opaque
//xops:failclosed
type HostID struct{ assetIDToken }

//xops:opaque
//xops:failclosed
type IdentityID struct{ assetIDToken }

//xops:opaque
//xops:failclosed
type NodeID struct{ assetIDToken }

//xops:opaque
//xops:failclosed
type ProfileID struct{ assetIDToken }

//xops:opaque
//xops:failclosed
type Alias struct{ assetIDToken }

//xops:opaque
//xops:failclosed
type Tag struct{ assetIDToken }

//xops:opaque
//xops:failclosed
type KeyPathSpec struct{ keyFileToken }

//xops:opaque
//xops:failclosed
type CertPathSpec struct{ keyFileToken }

//xops:opaque
//xops:failclosed
type AgentSpec struct{ raw string }

// ParseHostID..ParseAgentSpec 校验并构造强类型资产标识与凭据路径规格（失败返回零值）。
func ParseHostID(raw string) (HostID, error)             { return parseIdent[HostID](raw, true) }
func ParseIdentityID(raw string) (IdentityID, error)     { return parseIdent[IdentityID](raw, true) }
func ParseNodeID(raw string) (NodeID, error)             { return parseIdent[NodeID](raw, true) }
func ParseProfileID(raw string) (ProfileID, error)       { return parseIdent[ProfileID](raw, true) }
func ParseAlias(raw string) (Alias, error)               { return parseIdent[Alias](raw, true) }
func ParseTag(raw string) (Tag, error)                   { return parseIdent[Tag](raw, false) }
func ParseKeyPathSpec(raw string) (KeyPathSpec, error)   { return parseKeyFile[KeyPathSpec](raw) }
func ParseCertPathSpec(raw string) (CertPathSpec, error) { return parseKeyFile[CertPathSpec](raw) }
func ParseAgentSpec(raw string) (AgentSpec, error) {
	t, err := invgraph.ValidateAgentSpec(raw, ErrInvalidAuthMethod)
	if err != nil {
		return AgentSpec{}, err
	}
	return AgentSpec{t}, nil
}

// TryParseHostID、TryParseIdentityID、TryParseNodeID 与 TryParseProfileID 以纯布尔方式校验并构造资产标识（供无错误派生路径使用，仅留本包）。
func TryParseHostID(raw string) (HostID, bool)         { return tryParseIdent[HostID](raw) }
func TryParseIdentityID(raw string) (IdentityID, bool) { return tryParseIdent[IdentityID](raw) }
func TryParseNodeID(raw string) (NodeID, bool)         { return tryParseIdent[NodeID](raw) }
func TryParseProfileID(raw string) (ProfileID, bool)   { return tryParseIdent[ProfileID](raw) }

// 强类型标识与路径规格的等价比较、全序与文本反序列化方法。
func (id HostID) Equal(o HostID) bool           { return id.IsValid() && o.IsValid() && id.value == o.value }
func (id HostID) Compare(o HostID) int          { return cmp.Compare(id.value, o.value) }
func (id *HostID) UnmarshalText(b []byte) error { return unmarshalText(id, b, ParseHostID) }
func (id IdentityID) Equal(o IdentityID) bool {
	return id.IsValid() && o.IsValid() && id.value == o.value
}
func (id IdentityID) Compare(o IdentityID) int      { return cmp.Compare(id.value, o.value) }
func (id *IdentityID) UnmarshalText(b []byte) error { return unmarshalText(id, b, ParseIdentityID) }
func (id NodeID) Equal(o NodeID) bool               { return id.IsValid() && o.IsValid() && id.value == o.value }
func (id NodeID) Compare(o NodeID) int              { return cmp.Compare(id.value, o.value) }
func (id *NodeID) UnmarshalText(b []byte) error     { return unmarshalText(id, b, ParseNodeID) }
func (id ProfileID) Equal(o ProfileID) bool {
	return id.IsValid() && o.IsValid() && id.value == o.value
}
func (id ProfileID) Compare(o ProfileID) int         { return cmp.Compare(id.value, o.value) }
func (id *ProfileID) UnmarshalText(b []byte) error   { return unmarshalText(id, b, ParseProfileID) }
func (a Alias) Equal(o Alias) bool                   { return a.IsValid() && o.IsValid() && a.value == o.value }
func (a Alias) Compare(o Alias) int                  { return cmp.Compare(a.value, o.value) }
func (a *Alias) UnmarshalText(b []byte) error        { return unmarshalText(a, b, ParseAlias) }
func (t Tag) Equal(o Tag) bool                       { return t.IsValid() && o.IsValid() && t.value == o.value }
func (t Tag) Compare(o Tag) int                      { return cmp.Compare(t.value, o.value) }
func (t *Tag) UnmarshalText(b []byte) error          { return unmarshalText(t, b, ParseTag) }
func (k KeyPathSpec) Equal(o KeyPathSpec) bool       { return k.IsValid() && o.IsValid() && k.raw == o.raw }
func (k KeyPathSpec) Compare(o KeyPathSpec) int      { return cmp.Compare(k.raw, o.raw) }
func (k *KeyPathSpec) UnmarshalText(b []byte) error  { return unmarshalText(k, b, ParseKeyPathSpec) }
func (c CertPathSpec) Equal(o CertPathSpec) bool     { return c.IsValid() && o.IsValid() && c.raw == o.raw }
func (c CertPathSpec) Compare(o CertPathSpec) int    { return cmp.Compare(c.raw, o.raw) }
func (c *CertPathSpec) UnmarshalText(b []byte) error { return unmarshalText(c, b, ParseCertPathSpec) }
func (a AgentSpec) IsValid() bool                    { return a.raw != "" }
func (a AgentSpec) IsZero() bool                     { return a.raw == "" }
func (a AgentSpec) String() string                   { return a.raw }
func (a AgentSpec) Equal(o AgentSpec) bool           { return a.IsValid() && o.IsValid() && a.raw == o.raw }
func (a AgentSpec) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, a.raw != "", a.raw, ErrInvalidAuthMethod)
}
func (a AgentSpec) MarshalText() ([]byte, error)  { return a.AppendText(nil) }
func (a *AgentSpec) UnmarshalText(b []byte) error { return unmarshalText(a, b, ParseAgentSpec) }

// KeyFingerprint 表示经严格校验的 OpenSSH SHA-256 公钥指纹（"SHA256:<43位无填充Base64>"）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type KeyFingerprint struct {
	sum   [sha256.Size]byte
	raw   string
	valid bool
}

// KeyFingerprintFromSHA256 与 ParseKeyFingerprint 构造或解析规范 OpenSSH 公钥指纹。
func KeyFingerprintFromSHA256(sum [sha256.Size]byte) KeyFingerprint {
	return KeyFingerprint{sum, invgraph.FormatKeyFingerprint(sum), true}
}
func ParseKeyFingerprint(raw string) (KeyFingerprint, error) {
	sum, canon, err := invgraph.ParseKeyFingerprint(raw, ErrInvalidKeySpec)
	if err != nil {
		return KeyFingerprint{}, err
	}
	return KeyFingerprint{sum, canon, true}, nil
}
func (f KeyFingerprint) IsValid() bool  { return f.valid && f.raw != "" }
func (f KeyFingerprint) IsZero() bool   { return !f.IsValid() }
func (f KeyFingerprint) String() string { return pickIf(f.IsValid(), f.raw, "") }
func (f KeyFingerprint) Equal(o KeyFingerprint) bool {
	return f.IsValid() && o.IsValid() && subtle.ConstantTimeCompare(f.sum[:], o.sum[:]) == 1
}
func (f KeyFingerprint) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, f.IsValid(), f.raw, ErrInvalidKeySpec)
}
func (f KeyFingerprint) MarshalText() ([]byte, error) { return f.AppendText(nil) }
func (f *KeyFingerprint) UnmarshalText(b []byte) error {
	return unmarshalText(f, b, ParseKeyFingerprint)
}

// KeyPassphraseBinding 在类型级结构化强制 INV-F1 / RFC §3.6 不变量：私钥口令凭据引用必绑已校验公钥指纹。
//
//xops:opaque
//xops:failclosed
type KeyPassphraseBinding struct {
	passphraseRef  secret.Ref
	keyFingerprint KeyFingerprint
	valid          bool
}

// NewKeyPassphraseBinding 校验口令凭据引用与公钥指纹均有效后构造不可变 KeyPassphraseBinding。
func NewKeyPassphraseBinding(ref secret.Ref, fp KeyFingerprint) (KeyPassphraseBinding, error) {
	if !ref.IsValid() || !fp.IsValid() {
		return KeyPassphraseBinding{}, domi18n.EF(ErrInvalidKeySpec, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "passphrase_binding"))
	}
	return KeyPassphraseBinding{ref, fp, true}, nil
}
func (b KeyPassphraseBinding) IsValid() bool {
	return b.valid && b.passphraseRef.IsValid() && b.keyFingerprint.IsValid()
}
func (b KeyPassphraseBinding) IsZero() bool                   { return !b.IsValid() }
func (b KeyPassphraseBinding) PassphraseRef() secret.Ref      { return b.passphraseRef }
func (b KeyPassphraseBinding) KeyFingerprint() KeyFingerprint { return b.keyFingerprint }
func (b KeyPassphraseBinding) Equal(o KeyPassphraseBinding) bool {
	return b.IsValid() && o.IsValid() && b.passphraseRef.Equal(o.passphraseRef) && b.keyFingerprint.Equal(o.keyFingerprint)
}

type passphraseBindingWire struct {
	PassphraseRef  secret.Ref     `json:"passphrase_ref"`
	KeyFingerprint KeyFingerprint `json:"key_fingerprint"`
}

// MarshalJSONTo 与 UnmarshalJSONFrom 为 KeyPassphraseBinding 提供 Go 1.27 JSON/v2 确定性编解码（零值失败关闭）。
func (b KeyPassphraseBinding) MarshalJSONTo(enc *jsontext.Encoder) error {
	return invgraph.MarshalValidWire(enc, b.IsValid(), ErrInvalidKeySpec, passphraseBindingWire{b.passphraseRef, b.keyFingerprint})
}
func (b *KeyPassphraseBinding) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSON(b, dec, ErrInvalidKeySpec, func(w passphraseBindingWire) (KeyPassphraseBinding, error) {
		return NewKeyPassphraseBinding(w.PassphraseRef, w.KeyFingerprint)
	})
}
