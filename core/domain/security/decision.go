package security

import (
	"cmp"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

//xops:opaque
//xops:failclosed
type DecisionKind uint8

const (
	DecisionKindDeny DecisionKind = iota
	DecisionKindNeedApproval
	DecisionKindAllow
)

func ParseDecisionKind(raw string) (DecisionKind, error) {
	return parseEnumByName(raw, DecisionKindDeny, DecisionKindAllow, DecisionKindDeny, DecisionKind.String, ErrInvalidDecision)
}

func (k DecisionKind) IsValid() bool { return k <= DecisionKindAllow }

func (k DecisionKind) IsZero() bool { return k == DecisionKindDeny }

func (k DecisionKind) StrictnessRank() uint8 {
	if !k.IsValid() {
		return 3
	}
	return 3 - uint8(k)
}

func (k DecisionKind) CompareStrictness(other DecisionKind) int {
	return cmp.Compare(k.StrictnessRank(), other.StrictnessRank())
}

func (k DecisionKind) Join(other DecisionKind) DecisionKind {
	if k.IsValid() && other.IsValid() {
		return min(k, other)
	}
	return DecisionKindDeny
}

func (k DecisionKind) ToVerdict() Verdict {
	if k == DecisionKindAllow {
		return VerdictAllow
	}
	return VerdictDeny
}

func (k DecisionKind) String() string {
	return enumName(uint8(k), "deny(invalid)", "deny", "need_approval", "allow")
}

func (k DecisionKind) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, k.IsValid(), k.String(), ErrInvalidDecision, uint8(k))
}

func (k DecisionKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }

func (k *DecisionKind) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(k, DecisionKindDeny, text, ParseDecisionKind)
}

//xops:failclosed
type GuardrailDecision interface {
	sealedGuardrailDecision()
	Kind() DecisionKind
	Reason() string
	IsValid() bool
	ToVerdict() Verdict
}

//xops:opaque
//xops:failclosed
type DecisionDeny struct{ code, reason string }

func NewDecisionDeny(reason string) *DecisionDeny {
	return &DecisionDeny{reason: SanitizePromptText(reason)}
}

func NewDecisionDenyWithCode(code, reason string) *DecisionDeny {
	return &DecisionDeny{code: SanitizePromptText(code), reason: SanitizePromptText(reason)}
}

func (*DecisionDeny) sealedGuardrailDecision() {}

func (*DecisionDeny) Kind() DecisionKind { return DecisionKindDeny }

func (d *DecisionDeny) Code() string {
	if d == nil {
		return ""
	}
	return d.code
}

func (d *DecisionDeny) Reason() string {
	if d == nil {
		return ""
	}
	return d.reason
}

func (d *DecisionDeny) IsValid() bool { return d != nil }

func (*DecisionDeny) ToVerdict() Verdict { return VerdictDeny }

func (d DecisionDeny) MarshalJSONTo(enc *jsontext.Encoder) error { return MarshalDecisionTo(enc, &d) }

//xops:opaque
//xops:failclosed
type DecisionNeedApproval struct {
	risk   RiskLevel
	reason string
	valid  bool
}

func NewDecisionNeedApproval(risk RiskLevel, reason string) (*DecisionNeedApproval, error) {
	if !risk.IsValid() {
		return nil, domi18n.EF(ErrInvalidRiskLevel, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "risk"))
	}
	return &DecisionNeedApproval{risk: risk, reason: SanitizePromptText(reason), valid: true}, nil
}

func (*DecisionNeedApproval) sealedGuardrailDecision() {}

func (d *DecisionNeedApproval) IsValid() bool { return d != nil && d.valid && d.risk.IsValid() }

func (d *DecisionNeedApproval) Kind() DecisionKind {
	if !d.IsValid() {
		return DecisionKindDeny
	}
	return DecisionKindNeedApproval
}

func (d *DecisionNeedApproval) Risk() RiskLevel {
	if d.IsValid() {
		return d.risk
	}
	return RiskUnknown
}

func (d *DecisionNeedApproval) Reason() string {
	if d.IsValid() {
		return d.reason
	}
	return ""
}

func (*DecisionNeedApproval) ToVerdict() Verdict { return VerdictDeny }

func (d DecisionNeedApproval) MarshalJSONTo(enc *jsontext.Encoder) error {
	return MarshalDecisionTo(enc, &d)
}

//xops:opaque
//xops:failclosed
type DecisionAllow struct {
	reason string
	valid  bool
}

func NewDecisionAllow(reason string) *DecisionAllow {
	return &DecisionAllow{reason: SanitizePromptText(reason), valid: true}
}

func (*DecisionAllow) sealedGuardrailDecision() {}

func (d *DecisionAllow) IsValid() bool { return d != nil && d.valid }

func (d *DecisionAllow) Kind() DecisionKind {
	if !d.IsValid() {
		return DecisionKindDeny
	}
	return DecisionKindAllow
}

func (d *DecisionAllow) Reason() string {
	if d.IsValid() {
		return d.reason
	}
	return ""
}

func (d *DecisionAllow) ToVerdict() Verdict {
	if !d.IsValid() {
		return VerdictDeny
	}
	return VerdictAllow
}

func (d DecisionAllow) MarshalJSONTo(enc *jsontext.Encoder) error { return MarshalDecisionTo(enc, &d) }

func invalidDecisionDeny() *DecisionDeny {
	return &DecisionDeny{code: "invalid_decision", reason: "nil or uninitialized guardrail decision"}
}

func NormalizeDecision(d GuardrailDecision) GuardrailDecision {
	switch v := d.(type) {
	case *DecisionDeny:
		if v.IsValid() {
			return &DecisionDeny{code: v.code, reason: v.reason}
		}
	case *DecisionNeedApproval:
		if v.IsValid() {
			return &DecisionNeedApproval{risk: v.risk, reason: v.reason, valid: true}
		}
	case *DecisionAllow:
		if v.IsValid() {
			return &DecisionAllow{reason: v.reason, valid: true}
		}
	default:
		return invalidDecisionDeny()
	}
	return invalidDecisionDeny()
}

func JoinDecisions(a, b GuardrailDecision) GuardrailDecision {
	na, nb := NormalizeDecision(a), NormalizeDecision(b)
	if c := na.Kind().CompareStrictness(nb.Kind()); c > 0 {
		return na
	} else if c < 0 {
		return nb
	}
	return joinSameKindDecisions(na, nb)
}

func joinSameKindDecisions(a, b GuardrailDecision) GuardrailDecision {
	switch va := a.(type) {
	case *DecisionDeny:
		if vb, ok := b.(*DecisionDeny); ok && vb.IsValid() {
			code, reason := pickCanonicalDenyMeta(va.code, va.reason, vb.code, vb.reason)
			return &DecisionDeny{code: code, reason: reason}
		}
	case *DecisionNeedApproval:
		if vb, ok := b.(*DecisionNeedApproval); ok && vb.IsValid() {
			return joinNeedApproval(va, vb)
		}
	case *DecisionAllow:
		if vb, ok := b.(*DecisionAllow); ok && vb.IsValid() {
			return &DecisionAllow{reason: pickCanonicalText(va.reason, vb.reason), valid: true}
		}
	default:
		return invalidDecisionDeny()
	}
	return invalidDecisionDeny()
}

func joinNeedApproval(va, vb *DecisionNeedApproval) *DecisionNeedApproval {
	if c := va.risk.CompareSeverity(vb.risk); c != 0 {
		win := vb
		if c > 0 {
			win = va
		}
		return &DecisionNeedApproval{risk: win.risk, reason: win.reason, valid: true}
	}
	return &DecisionNeedApproval{risk: va.risk, reason: pickCanonicalText(va.reason, vb.reason), valid: true}
}

func FoldDecisions(decisions ...GuardrailDecision) GuardrailDecision {
	if len(decisions) == 0 {
		return NewDecisionDenyWithCode("empty_decisions", "no guardrail decision evaluated")
	}
	acc := NormalizeDecision(decisions[0])
	for _, item := range decisions[1:] {
		acc = JoinDecisions(acc, item)
	}
	return acc
}

func EqualDecision(a, b GuardrailDecision) bool {
	if a == nil || b == nil || !a.IsValid() || !b.IsValid() {
		return false
	}
	switch va := a.(type) {
	case *DecisionDeny:
		vb, ok := b.(*DecisionDeny)
		return ok && vb.IsValid() && va.code == vb.code && va.reason == vb.reason
	case *DecisionNeedApproval:
		vb, ok := b.(*DecisionNeedApproval)
		return ok && vb.IsValid() && va.risk == vb.risk && va.reason == vb.reason
	case *DecisionAllow:
		vb, ok := b.(*DecisionAllow)
		return ok && vb.IsValid() && va.reason == vb.reason
	default:
		return false
	}
}

type decisionWire struct {
	Kind   algebraic.Option[DecisionKind] `json:"kind"`
	Code   string                         `json:"code,omitzero"`
	Risk   algebraic.Option[RiskLevel]    `json:"risk,omitzero"`
	Reason string                         `json:"reason,omitzero"`
}

func MarshalDecisionTo(enc *jsontext.Encoder, d GuardrailDecision) error {
	if enc == nil {
		return ErrNilWriter
	}
	w, err := encodeDecisionWire(d)
	if err != nil {
		return err
	}
	return jsonv2.MarshalEncode(enc, w)
}

func UnmarshalDecisionFrom(dec *jsontext.Decoder) (GuardrailDecision, error) {
	if dec == nil {
		return nil, ErrNilReceiver
	}
	var out GuardrailDecision
	err := unmarshalJSONWithNullReject(&out, dec, ErrInvalidDecision, decodeDecisionWire)
	return out, err
}

func encodeDecisionWire(d GuardrailDecision) (decisionWire, error) {
	if d == nil || !d.IsValid() {
		return decisionWire{}, ErrInvalidDecision
	}
	switch v := d.(type) {
	case *DecisionDeny:
		return decisionWire{Kind: algebraic.Some(DecisionKindDeny), Code: v.code, Reason: v.reason}, nil
	case *DecisionNeedApproval:
		return decisionWire{Kind: algebraic.Some(DecisionKindNeedApproval), Risk: algebraic.Some(v.risk), Reason: v.reason}, nil
	case *DecisionAllow:
		return decisionWire{Kind: algebraic.Some(DecisionKindAllow), Reason: v.reason}, nil
	default:
		return decisionWire{}, ErrInvalidDecision
	}
}

func decodeDecisionWire(w decisionWire) (GuardrailDecision, error) {
	kind, ok := w.Kind.Get()
	if !ok {
		return nil, domi18n.EF(ErrInvalidDecision, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", "decision.kind"))
	}
	switch kind {
	case DecisionKindDeny:
		if w.Risk.IsSome() {
			return nil, domi18n.EF(ErrInvalidDecision, domi18n.KeyCommonJSONVariantInvalid, domi18n.Str("variant", "deny"))
		}
		return NewDecisionDenyWithCode(w.Code, w.Reason), nil
	case DecisionKindNeedApproval:
		risk, hasRisk := w.Risk.Get()
		if w.Code != "" || !hasRisk {
			return nil, domi18n.EF(ErrInvalidDecision, domi18n.KeyCommonJSONVariantInvalid, domi18n.Str("variant", "need_approval"))
		}
		return NewDecisionNeedApproval(risk, w.Reason)
	case DecisionKindAllow:
		if w.Code != "" || w.Risk.IsSome() {
			return nil, domi18n.EF(ErrInvalidDecision, domi18n.KeyCommonJSONVariantInvalid, domi18n.Str("variant", "allow"))
		}
		return NewDecisionAllow(w.Reason), nil
	default:
		return nil, domi18n.EF(ErrInvalidDecision, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "decision.kind"), domi18n.Uint64("value", uint64(kind)))
	}
}
