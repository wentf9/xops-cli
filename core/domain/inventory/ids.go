package inventory

import (
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json/jsontext"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

type assetIDToken struct{ value string }

func (t assetIDToken) IsValid() bool  { return t.value != "" }
func (t assetIDToken) IsZero() bool   { return t.value == "" }
func (t assetIDToken) String() string { return t.value }
func (t assetIDToken) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, t.value != "", t.value, ErrInvalidID)
}
func (t assetIDToken) MarshalText() ([]byte, error) { return t.AppendText(nil) }

type keyFileToken struct{ raw string }

func (t keyFileToken) IsValid() bool  { return t.raw != "" }
func (t keyFileToken) IsZero() bool   { return t.raw == "" }
func (t keyFileToken) String() string { return t.raw }
func (t keyFileToken) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, t.raw != "", t.raw, ErrInvalidKeySpec)
}
func (t keyFileToken) MarshalText() ([]byte, error) { return t.AppendText(nil) }

func parseIdent[T ~struct{ assetIDToken }](raw string, forbidOpenSSH bool) (T, error) {
	if err := validateAssetIdent(raw, forbidOpenSSH, ErrInvalidID); err != nil {
		var zero T
		return zero, err
	}
	return T(struct{ assetIDToken }{assetIDToken{raw}}), nil
}

func tryParseIdent[T ~struct{ assetIDToken }](raw string) (T, bool) {
	if !isValidAssetIdent(raw, true) {
		var zero T
		return zero, false
	}
	return T(struct{ assetIDToken }{assetIDToken{raw}}), true
}

func parseKeyFile[T ~struct{ keyFileToken }](raw string) (T, error) {
	c, err := validateKeyFileSpec(raw, ErrInvalidKeySpec)
	if err != nil {
		var zero T
		return zero, err
	}
	return T(struct{ keyFileToken }{keyFileToken{c}}), nil
}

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

func ParseHostID(raw string) (HostID, error)             { return parseIdent[HostID](raw, true) }
func ParseIdentityID(raw string) (IdentityID, error)     { return parseIdent[IdentityID](raw, true) }
func ParseNodeID(raw string) (NodeID, error)             { return parseIdent[NodeID](raw, true) }
func ParseProfileID(raw string) (ProfileID, error)       { return parseIdent[ProfileID](raw, true) }
func ParseAlias(raw string) (Alias, error)               { return parseIdent[Alias](raw, true) }
func ParseTag(raw string) (Tag, error)                   { return parseIdent[Tag](raw, false) }
func ParseKeyPathSpec(raw string) (KeyPathSpec, error)   { return parseKeyFile[KeyPathSpec](raw) }
func ParseCertPathSpec(raw string) (CertPathSpec, error) { return parseKeyFile[CertPathSpec](raw) }
func ParseAgentSpec(raw string) (AgentSpec, error) {
	t, err := validateAgentSpec(raw, ErrInvalidAuthMethod)
	if err != nil {
		return AgentSpec{}, err
	}
	return AgentSpec{t}, nil
}

func tryParseHostID(raw string) (HostID, bool)         { return tryParseIdent[HostID](raw) }
func tryParseIdentityID(raw string) (IdentityID, bool) { return tryParseIdent[IdentityID](raw) }
func tryParseNodeID(raw string) (NodeID, bool)         { return tryParseIdent[NodeID](raw) }
func tryParseProfileID(raw string) (ProfileID, bool)   { return tryParseIdent[ProfileID](raw) }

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

func (a AgentSpec) IsDefault() bool {
	return a.IsValid() && (strings.EqualFold(a.raw, "default") ||
		strings.EqualFold(a.raw, "SSH_AUTH_SOCK") ||
		strings.EqualFold(a.raw, "$SSH_AUTH_SOCK"))
}

func (a AgentSpec) IsDisabled() bool {
	return a.IsValid() && strings.EqualFold(a.raw, "none")
}

func (a AgentSpec) IsCustom() bool         { return a.IsValid() && !a.IsDefault() && !a.IsDisabled() }
func (a AgentSpec) String() string         { return a.raw }
func (a AgentSpec) Equal(o AgentSpec) bool { return a.IsValid() && o.IsValid() && a.raw == o.raw }
func (a AgentSpec) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, a.raw != "", a.raw, ErrInvalidAuthMethod)
}
func (a AgentSpec) MarshalText() ([]byte, error)  { return a.AppendText(nil) }
func (a *AgentSpec) UnmarshalText(b []byte) error { return unmarshalText(a, b, ParseAgentSpec) }

//xops:opaque
//xops:failclosed
type KeyFingerprint struct {
	sum   [sha256.Size]byte
	raw   string
	valid bool
}

func KeyFingerprintFromSHA256(sum [sha256.Size]byte) KeyFingerprint {
	return KeyFingerprint{sum, formatKeyFingerprint(sum), true}
}
func ParseKeyFingerprint(raw string) (KeyFingerprint, error) {
	sum, canon, err := parseKeyFingerprintRaw(raw, ErrInvalidKeySpec)
	if err != nil {
		return KeyFingerprint{}, err
	}
	return KeyFingerprint{sum, canon, true}, nil
}
func (f KeyFingerprint) IsValid() bool  { return f.valid && f.raw != "" }
func (f KeyFingerprint) IsZero() bool   { return !f.IsValid() }
func (f KeyFingerprint) String() string { return algebraic.OrZero(f.IsValid(), f.raw) }
func (f KeyFingerprint) Equal(o KeyFingerprint) bool {
	return f.IsValid() && o.IsValid() && subtle.ConstantTimeCompare(f.sum[:], o.sum[:]) == 1
}
func (f KeyFingerprint) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, f.IsValid(), f.raw, ErrInvalidKeySpec)
}
func (f KeyFingerprint) MarshalText() ([]byte, error) { return f.AppendText(nil) }
func (f *KeyFingerprint) UnmarshalText(b []byte) error {
	return unmarshalText(f, b, ParseKeyFingerprint)
}

//xops:opaque
//xops:failclosed
type KeyPassphraseBinding struct {
	passphraseRef  secret.Ref
	keyFingerprint KeyFingerprint
	valid          bool
}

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

func (b KeyPassphraseBinding) MarshalJSONTo(enc *jsontext.Encoder) error {
	return marshalValidWire(enc, b.IsValid(), ErrInvalidKeySpec, passphraseBindingWire{b.passphraseRef, b.keyFingerprint})
}
func (b *KeyPassphraseBinding) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSON(b, dec, ErrInvalidKeySpec, func(w passphraseBindingWire) (KeyPassphraseBinding, error) {
		return NewKeyPassphraseBinding(w.PassphraseRef, w.KeyFingerprint)
	})
}
