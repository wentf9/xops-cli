package inventory

import (
	"encoding/json/jsontext"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	MaxPrivilegePromptPatternBytes = 256

	privilegePolicyDomainTag = "xops.inventory.privilege_policy.v1"
)

//xops:opaque
//xops:failclosed
type PrivilegePolicyKind uint8

const (
	PrivilegePolicyInvalid PrivilegePolicyKind = iota
	PrivilegePolicyNone
	PrivilegePolicySudo
	PrivilegePolicySu
	PrivilegePolicyDoas
	PrivilegePolicyAuto
)

func ParsePrivilegePolicyKind(raw string) (PrivilegePolicyKind, error) {
	return parseEnumByName(raw, PrivilegePolicyNone, PrivilegePolicyAuto, PrivilegePolicyInvalid, PrivilegePolicyKind.String, ErrInvalidNode)
}

func (k PrivilegePolicyKind) IsValid() bool {
	return k >= PrivilegePolicyNone && k <= PrivilegePolicyAuto
}
func (k PrivilegePolicyKind) IsZero() bool { return k == PrivilegePolicyInvalid }

func (k PrivilegePolicyKind) AllowsPromptPattern() bool {
	return k == PrivilegePolicySu || k == PrivilegePolicyDoas
}

func (k PrivilegePolicyKind) AllowsLoginPasswordFallback() bool {
	return k == PrivilegePolicySudo || k == PrivilegePolicyDoas
}
func (k PrivilegePolicyKind) String() string {
	return enumName(uint8(k), "invalid", "invalid", "none", "sudo", "su", "doas", "auto")
}
func (k PrivilegePolicyKind) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, k.IsValid(), k.String(), ErrInvalidNode)
}
func (k PrivilegePolicyKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *PrivilegePolicyKind) UnmarshalText(text []byte) error {
	return unmarshalText(k, text, ParsePrivilegePolicyKind)
}

type PrivilegePolicySpec struct {
	Method         PrivilegePolicyKind
	NonInteractive bool
	PromptPattern  algebraic.Option[string]
}

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type PrivilegePolicy struct {
	method         PrivilegePolicyKind
	nonInteractive bool
	promptPattern  algebraic.Option[string]
	valid          bool
}

func NewPrivilegePolicy(spec PrivilegePolicySpec) (PrivilegePolicy, error) {
	if !spec.Method.IsValid() {
		return PrivilegePolicy{}, domi18n.EF(ErrInvalidNode, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege.method"))
	}
	if spec.Method == PrivilegePolicyNone && spec.NonInteractive {
		return PrivilegePolicy{}, domi18n.EF(ErrInvalidNode, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "privilege.none"), domi18n.Str("second", "non_interactive"))
	}
	if pat, hasPat := spec.PromptPattern.Get(); hasPat {
		if !spec.Method.AllowsPromptPattern() {
			return PrivilegePolicy{}, domi18n.EF(ErrInvalidNode, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", spec.Method.String()), domi18n.Str("second", "prompt_pattern"))
		}
		if _, err := compileBoundedRegexMax(pat, true, MaxPrivilegePromptPatternBytes, ErrInvalidNode); err != nil {
			return PrivilegePolicy{}, err
		}
	}
	return PrivilegePolicy{
		method:         spec.Method,
		nonInteractive: spec.NonInteractive,
		promptPattern:  spec.PromptPattern,
		valid:          true,
	}, nil
}

func (p PrivilegePolicy) IsValid() bool {
	if !p.valid || !p.method.IsValid() || (p.method == PrivilegePolicyNone && p.nonInteractive) {
		return false
	}
	pat, hasPat := p.promptPattern.Get()
	return !hasPat || (p.method.AllowsPromptPattern() && pat != "" && len(pat) <= MaxPrivilegePromptPatternBytes)
}

func ResolveNodeOrAutoPrivilegePolicy(
	cliPolicy algebraic.Option[PrivilegePolicy],
	useNodeDefault bool,
	nodePolicy algebraic.Option[PrivilegePolicy],
) algebraic.Option[PrivilegePolicy] {
	if !useNodeDefault {
		return cliPolicy
	}
	if np, ok := nodePolicy.Get(); ok && np.IsValid() && np.Method() != PrivilegePolicyNone {
		return algebraic.Some(overlayPrivilegePolicyModifiers(np, cliPolicy))
	}
	if cp, ok := cliPolicy.Get(); ok && cp.IsValid() && cp.Method() != PrivilegePolicyNone {
		return algebraic.Some(cp)
	}
	autoPol, err := NewPrivilegePolicy(PrivilegePolicySpec{Method: PrivilegePolicyAuto})
	if err != nil {
		return algebraic.None[PrivilegePolicy]()
	}
	return algebraic.Some(autoPol)
}

func overlayPrivilegePolicyModifiers(base PrivilegePolicy, cliOpt algebraic.Option[PrivilegePolicy]) PrivilegePolicy {
	cp, ok := cliOpt.Get()
	if !ok || !cp.IsValid() {
		return base
	}
	nonInteract := base.NonInteractive() || cp.NonInteractive()
	pat := base.PromptPattern()
	if cpPat, hasPat := cp.PromptPattern().Get(); hasPat && base.Method().AllowsPromptPattern() {
		pat = algebraic.Some(cpPat)
	}
	merged, err := NewPrivilegePolicy(PrivilegePolicySpec{
		Method:         base.Method(),
		NonInteractive: nonInteract,
		PromptPattern:  pat,
	})
	if err != nil {
		return base
	}
	return merged
}
func (p PrivilegePolicy) IsZero() bool { return !p.IsValid() }
func (p PrivilegePolicy) Method() PrivilegePolicyKind {
	if !p.IsValid() {
		return PrivilegePolicyInvalid
	}
	return p.method
}
func (p PrivilegePolicy) NonInteractive() bool { return p.IsValid() && p.nonInteractive }
func (p PrivilegePolicy) PromptPattern() algebraic.Option[string] {
	return algebraic.OrZero(p.IsValid(), p.promptPattern)
}
func (p PrivilegePolicy) Equal(o PrivilegePolicy) bool {
	return p.IsValid() && o.IsValid() &&
		p.method == o.method &&
		p.nonInteractive == o.nonInteractive &&
		algebraic.EqualOption(p.promptPattern, o.promptPattern)
}

func (p PrivilegePolicy) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !p.valid || !p.IsValid() {
		return ErrInvalidNode
	}
	enc := newCanonicalEncoder(w)
	enc.writeString(privilegePolicyDomainTag)
	enc.writeUint8(uint8(p.method))
	enc.writeBool(p.nonInteractive)
	pat, hasPat := p.promptPattern.Get()
	enc.writeBool(hasPat)
	if hasPat {
		enc.writeString(pat)
	}
	return enc.Err()
}

type privilegePolicyWire struct {
	Method         PrivilegePolicyKind      `json:"method"`
	NonInteractive bool                     `json:"non_interactive,omitzero"`
	PromptPattern  algebraic.Option[string] `json:"prompt_pattern,omitzero"`
}

func (p PrivilegePolicy) MarshalJSONTo(enc *jsontext.Encoder) error {
	return marshalValidWire(enc, p.IsValid(), ErrInvalidNode, privilegePolicyWire{
		Method:         p.method,
		NonInteractive: p.nonInteractive,
		PromptPattern:  p.promptPattern,
	})
}

func (p *PrivilegePolicy) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONStrict(p, dec, ErrInvalidNode, func(w privilegePolicyWire) (PrivilegePolicy, error) {
		return NewPrivilegePolicy(PrivilegePolicySpec(w))
	})
}
