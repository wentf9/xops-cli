package security

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const approvalEnvelopeDomainTag = "xops.security.approval_envelope.v1"

type ApprovalEnvelopeSpec struct {
	OperationID  OperationID
	Binding      OperationBinding
	Risk         RiskLevel
	Decision     GuardrailDecision
	ScopeSummary string
	IssuedAt     time.Time
	TTL          algebraic.Duration
	Nonce        [approvalNonceBytes]byte
	PolicyDigest algebraic.Option[Digest]
}

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type ApprovalEnvelope struct {
	operationID  OperationID
	binding      OperationBinding
	risk         RiskLevel
	decision     GuardrailDecision
	scopeSummary string
	issuedAt     time.Time
	ttl          algebraic.Duration
	nonce        [approvalNonceBytes]byte
	policyDigest algebraic.Option[Digest]
	valid        bool
}

func NewApprovalNonceFrom(entropy io.Reader) ([approvalNonceBytes]byte, error) {
	return newApprovalNonceFrom(entropy, ErrInvalidApprovalEnvelope, ErrNilEntropy)
}

func NewApprovalEnvelope(spec ApprovalEnvelopeSpec) (ApprovalEnvelope, error) {
	if err := validateApprovalSpec(spec); err != nil {
		return ApprovalEnvelope{}, err
	}
	return ApprovalEnvelope{
		operationID: spec.OperationID, binding: spec.Binding, risk: spec.Risk,
		decision: NormalizeDecision(spec.Decision), scopeSummary: SanitizePromptText(spec.ScopeSummary),
		issuedAt: spec.IssuedAt.UTC().Round(0), ttl: spec.TTL, nonce: spec.Nonce,
		policyDigest: spec.PolicyDigest, valid: true,
	}, nil
}

func validateApprovalSpec(spec ApprovalEnvelopeSpec) error {
	switch {
	case !spec.OperationID.IsValid():
		return domi18n.WrapSentinel(ErrInvalidApprovalEnvelope, ErrInvalidOperationID)
	case !spec.Binding.IsValid():
		return domi18n.WrapSentinel(ErrInvalidApprovalEnvelope, ErrInvalidOperationBinding)
	case !spec.Risk.IsValid():
		return domi18n.WrapSentinel(ErrInvalidApprovalEnvelope, ErrInvalidRiskLevel)
	case spec.Decision == nil || !spec.Decision.IsValid():
		return domi18n.WrapSentinel(ErrInvalidApprovalEnvelope, ErrInvalidDecision)
	case !decisionMatchesEnvelopeRisk(spec.Decision, spec.Risk):
		return domi18n.EF(ErrInvalidApprovalEnvelope, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "risk"))
	case !hasVisibleSummary(spec.ScopeSummary):
		return domi18n.EF(ErrInvalidApprovalEnvelope, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "scope_summary"))
	case !isValidApprovalWindow(spec.IssuedAt.UTC().Round(0), spec.TTL) || isAllZero16(spec.Nonce):
		return domi18n.EF(ErrInvalidApprovalEnvelope, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "issued_at/ttl/nonce"))
	case optInvalid(spec.PolicyDigest):
		return domi18n.EF(ErrInvalidApprovalEnvelope, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "policy_digest"))
	}
	return nil
}

func decisionMatchesEnvelopeRisk(d GuardrailDecision, risk RiskLevel) bool {
	na, ok := d.(*DecisionNeedApproval)
	return !ok || na.Risk() == risk
}

func (e ApprovalEnvelope) IsValid() bool {
	return e.valid && e.operationID.IsValid() && e.binding.IsValid() && e.risk.IsValid() &&
		e.decision != nil && e.decision.IsValid() && decisionMatchesEnvelopeRisk(e.decision, e.risk) &&
		e.scopeSummary != "" && isValidApprovalWindow(e.issuedAt, e.ttl) && !isAllZero16(e.nonce)
}

func (e ApprovalEnvelope) IsZero() bool { return !e.IsValid() }

func (e ApprovalEnvelope) OperationID() OperationID { return e.operationID }

func (e ApprovalEnvelope) Binding() OperationBinding { return e.binding }

func (e ApprovalEnvelope) Risk() RiskLevel {
	if !e.IsValid() {
		return RiskUnknown
	}
	return e.risk
}

func (e ApprovalEnvelope) Decision() GuardrailDecision {
	if e.IsValid() {
		return NormalizeDecision(e.decision)
	}
	return invalidDecisionDeny()
}

func (e ApprovalEnvelope) ScopeSummary() string { return e.scopeSummary }

func (e ApprovalEnvelope) IssuedAt() time.Time { return e.issuedAt }

func (e ApprovalEnvelope) TTL() algebraic.Duration { return e.ttl }

func (e ApprovalEnvelope) ExpiresAt() (time.Time, bool) {
	if !e.IsValid() {
		return time.Time{}, false
	}
	return e.issuedAt.Add(e.ttl.Std()), true
}

func (e ApprovalEnvelope) Nonce() ([approvalNonceBytes]byte, bool) {
	if !e.IsValid() {
		return [approvalNonceBytes]byte{}, false
	}
	return e.nonce, true
}

func (e ApprovalEnvelope) NonceHex() string {
	if !e.IsValid() {
		return ""
	}
	return hex.EncodeToString(e.nonce[:])
}

func (e ApprovalEnvelope) PolicyDigest() algebraic.Option[Digest] { return e.policyDigest }

func (e ApprovalEnvelope) CanApprove() bool {
	return e.IsValid() && e.decision.Kind() == DecisionKindNeedApproval
}

func (e ApprovalEnvelope) IsExpiredAt(now time.Time) bool {
	exp, ok := e.ExpiresAt()
	return !ok || now.IsZero() || !now.UTC().Before(exp)
}

func (e ApprovalEnvelope) IsActiveAt(now time.Time) bool {
	exp, ok := e.ExpiresAt()
	return ok && !now.IsZero() && !now.UTC().Before(e.issuedAt) && now.UTC().Before(exp)
}

func (e ApprovalEnvelope) MatchesBinding(binding OperationBinding) bool {
	return e.IsValid() && binding.IsValid() && e.binding.Equal(binding)
}

func (e ApprovalEnvelope) MatchesDigest(expected Digest) (bool, error) {
	if !expected.IsValid() {
		return false, ErrInvalidDigest
	}
	actual, err := e.Digest()
	if err != nil {
		return false, err
	}
	return actual.Equal(expected), nil
}

func (e ApprovalEnvelope) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !e.valid || !e.IsValid() {
		return ErrInvalidApprovalEnvelope
	}
	enc := newCanonicalEncoder(w)
	enc.writeString(approvalEnvelopeDomainTag)
	enc.writeString(e.operationID.String())
	if enc.Err() == nil {
		enc.fail(e.binding.WriteCanonical(w))
	}
	enc.writeUint8(uint8(e.risk))
	enc.fail(enc.writeDecision(e.decision))
	enc.writeString(e.scopeSummary)
	utc := e.issuedAt.UTC()
	enc.writeInt64(utc.Unix())
	enc.writeInt64(int64(utc.Nanosecond()))
	enc.writeInt64(int64(e.ttl.Std()))
	enc.writeBytes(e.nonce[:])
	enc.writeOptDigest(e.policyDigest)
	return enc.Err()
}

func (e ApprovalEnvelope) Digest() (Digest, error) { return digestCanonical(e.WriteCanonical) }

func (e ApprovalEnvelope) CanonicalJSON() ([]byte, error) {
	if !e.IsValid() {
		return nil, ErrInvalidApprovalEnvelope
	}
	return jsonv2.Marshal(e, jsonv2.Deterministic(true))
}

func (e ApprovalEnvelope) Equal(other ApprovalEnvelope) bool {
	return e.IsValid() && other.IsValid() && e.operationID.Equal(other.operationID) &&
		e.binding.Equal(other.binding) && e.risk == other.risk && EqualDecision(e.decision, other.decision) &&
		e.scopeSummary == other.scopeSummary && e.issuedAt.Equal(other.issuedAt) && e.ttl.Equal(other.ttl) &&
		subtle.ConstantTimeCompare(e.nonce[:], other.nonce[:]) == 1 && equalOpt(e.policyDigest, other.policyDigest)
}

type approvalEnvelopeWire struct {
	OperationID  algebraic.Option[OperationID]        `json:"operation_id"`
	Binding      algebraic.Option[OperationBinding]   `json:"binding"`
	Risk         algebraic.Option[RiskLevel]          `json:"risk"`
	Decision     algebraic.Option[decisionWire]       `json:"decision"`
	ScopeSummary algebraic.Option[string]             `json:"scope_summary"`
	IssuedAt     algebraic.Option[time.Time]          `json:"issued_at"`
	TTL          algebraic.Option[algebraic.Duration] `json:"ttl"`
	Nonce        algebraic.Option[string]             `json:"nonce"`
	PolicyDigest algebraic.Option[Digest]             `json:"policy_digest,omitzero"`
}

func (e ApprovalEnvelope) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !e.IsValid() {
		return ErrInvalidApprovalEnvelope
	}
	dw, err := encodeDecisionWire(e.decision)
	if err != nil {
		return err
	}
	return jsonv2.MarshalEncode(enc, approvalEnvelopeWire{
		OperationID: algebraic.Some(e.operationID), Binding: algebraic.Some(e.binding),
		Risk: algebraic.Some(e.risk), Decision: algebraic.Some(dw),
		ScopeSummary: algebraic.Some(e.scopeSummary), IssuedAt: algebraic.Some(e.issuedAt.UTC()),
		TTL: algebraic.Some(e.ttl), Nonce: algebraic.Some(hex.EncodeToString(e.nonce[:])),
		PolicyDigest: e.policyDigest,
	})
}

func (e *ApprovalEnvelope) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(e, dec, ErrInvalidApprovalEnvelope, func(w approvalEnvelopeWire) (ApprovalEnvelope, error) {
		spec, err := decodeApprovalEnvelopeWire(w)
		if err != nil {
			return ApprovalEnvelope{}, err
		}
		return NewApprovalEnvelope(spec)
	})
}

func decodeApprovalEnvelopeWire(w approvalEnvelopeWire) (ApprovalEnvelopeSpec, error) {
	opID, okID := w.OperationID.Get()
	binding, okB := w.Binding.Get()
	risk, okR := w.Risk.Get()
	dw, okD := w.Decision.Get()
	summary, okS := w.ScopeSummary.Get()
	issuedAt, okI := w.IssuedAt.Get()
	ttl, okT := w.TTL.Get()
	nonceHex, okN := w.Nonce.Get()
	if !okID || !okB || !okR || !okD || !okS || !okI || !okT || !okN {
		return ApprovalEnvelopeSpec{}, domi18n.EF(ErrInvalidApprovalEnvelope, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", "approval_envelope"))
	}
	decision, err := decodeDecisionWire(dw)
	if err != nil {
		return ApprovalEnvelopeSpec{}, domi18n.WrapSentinel(ErrInvalidApprovalEnvelope, err)
	}
	nonce, err := parseApprovalNonceHex(nonceHex, ErrInvalidApprovalEnvelope)
	if err != nil {
		return ApprovalEnvelopeSpec{}, err
	}
	return ApprovalEnvelopeSpec{opID, binding, risk, decision, summary, issuedAt, ttl, nonce, w.PolicyDigest}, nil
}
