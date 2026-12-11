package ports

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
)

//xops:opaque
//xops:failclosed
type ApprovalChannel uint8

const (
	ApprovalChannelInvalid ApprovalChannel = iota
	ApprovalChannelTTY
	ApprovalChannelMCPElicitation
	ApprovalChannelMCPURL
	ApprovalChannelCustom
)

func ParseApprovalChannel(s string) (ApprovalChannel, error) { return ep[ApprovalChannel](s) }
func (c ApprovalChannel) IsValid() bool {
	return inEnumRange(c, ApprovalChannelTTY, ApprovalChannelCustom)
}
func (c ApprovalChannel) IsZero() bool                        { return c == ApprovalChannelInvalid }
func (c ApprovalChannel) String() string                      { return approvalChannelName(c) }
func (c ApprovalChannel) AppendText(b []byte) ([]byte, error) { return ea(b, c) }
func (c ApprovalChannel) MarshalText() ([]byte, error)        { return c.AppendText(nil) }
func (c *ApprovalChannel) UnmarshalText(t []byte) error       { return eu(c, t) }

//xops:opaque
//xops:failclosed
type ApprovalDecisionKind uint8

const (
	ApprovalDecisionInvalid ApprovalDecisionKind = iota
	ApprovalDecisionApproved
	ApprovalDecisionDenied
	ApprovalDecisionCanceled
)

func ParseApprovalDecisionKind(s string) (ApprovalDecisionKind, error) {
	return ep[ApprovalDecisionKind](s)
}
func (d ApprovalDecisionKind) IsValid() bool {
	return inEnumRange(d, ApprovalDecisionApproved, ApprovalDecisionCanceled)
}
func (d ApprovalDecisionKind) IsZero() bool   { return d == ApprovalDecisionInvalid }
func (d ApprovalDecisionKind) Approved() bool { return d == ApprovalDecisionApproved }
func (d ApprovalDecisionKind) Denied() bool   { return !d.IsValid() || d == ApprovalDecisionDenied }
func (d ApprovalDecisionKind) Canceled() bool { return d == ApprovalDecisionCanceled }

func (d ApprovalDecisionKind) Verdict() security.Verdict {
	if d == ApprovalDecisionApproved {
		return security.VerdictAllow
	}
	return security.VerdictDeny
}
func (d ApprovalDecisionKind) String() string                      { return approvalDecisionKindName(d) }
func (d ApprovalDecisionKind) AppendText(b []byte) ([]byte, error) { return ea(b, d) }
func (d ApprovalDecisionKind) MarshalText() ([]byte, error)        { return d.AppendText(nil) }
func (d *ApprovalDecisionKind) UnmarshalText(t []byte) error       { return eu(d, t) }

type ApprovalPromptRequestSpec struct {
	Envelope          security.ApprovalEnvelope   `json:"envelope"`
	EnvelopeDigest    security.Digest             `json:"envelope_digest"`
	Escalated         bool                        `json:"escalated,omitzero"`
	EscalationReasons []security.EscalationReason `json:"escalation_reasons,omitzero"`
	PolicyProfile     string                      `json:"policy_profile"`
	ApprovalThreshold security.RiskLevel          `json:"approval_threshold"`
	Reason            string                      `json:"reason,omitzero"`
}

//xops:opaque
//xops:failclosed
type ApprovalPromptRequest struct {
	envelope          security.ApprovalEnvelope
	envelopeDigest    security.Digest
	escalated         bool
	escalationReasons []security.EscalationReason
	policyProfile     string
	approvalThreshold security.RiskLevel
	reason            string
	valid             bool
}

func NewApprovalPromptRequest(spec ApprovalPromptRequestSpec) (ApprovalPromptRequest, error) {
	reasons, cleanReason, err := validateApprovalPromptFields(
		spec.Envelope, spec.EnvelopeDigest, spec.Escalated, spec.EscalationReasons,
		spec.PolicyProfile, spec.ApprovalThreshold, spec.Reason,
	)
	if err != nil {
		return ApprovalPromptRequest{}, err
	}
	return ApprovalPromptRequest{
		envelope:          spec.Envelope,
		envelopeDigest:    spec.EnvelopeDigest,
		escalated:         spec.Escalated,
		escalationReasons: reasons,
		policyProfile:     spec.PolicyProfile,
		approvalThreshold: spec.ApprovalThreshold,
		reason:            cleanReason,
		valid:             true,
	}, nil
}

func validateApprovalPromptFields(
	env security.ApprovalEnvelope,
	dig security.Digest,
	escalated bool,
	rawReasons []security.EscalationReason,
	profile string,
	threshold security.RiskLevel,
	rawReason string,
) ([]security.EscalationReason, string, error) {
	if err := validateApprovalEnvelopeAndDigest(env, dig); err != nil {
		return nil, "", err
	}
	reasons, err := validateEscalationReasons(escalated, rawReasons)
	if err != nil {
		return nil, "", err
	}
	if !isValidASCIIToken(profile, maxPortTokenLen) {
		return nil, "", fieldErr(ErrInvalidArgument, "policy_profile")
	}
	if !threshold.IsValid() {
		return nil, "", fieldErr(ErrInvalidArgument, "approval_threshold")
	}
	cleanReason, err := sanitizeBoundedText(security.SanitizePromptText(rawReason), maxPortDetailBytes, true, ErrInvalidArgument)
	if err != nil {
		return nil, "", err
	}
	return reasons, cleanReason, nil
}

func validateApprovalEnvelopeAndDigest(env security.ApprovalEnvelope, dig security.Digest) error {
	if !env.IsValid() || !env.CanApprove() {
		return fieldErr(ErrInvalidArgument, "envelope")
	}
	if !dig.IsValid() {
		return fieldErr(ErrInvalidArgument, "envelope_digest")
	}
	actual, err := env.Digest()
	if err != nil {
		return domi18n.WrapSentinel(ErrInvalidArgument, err)
	}
	if !actual.Equal(dig) {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyPortsApprovalDigestMismatch)
	}
	return nil
}

func validateEscalationReasons(escalated bool, raw []security.EscalationReason) ([]security.EscalationReason, error) {
	if escalated != (len(raw) > 0) {
		return nil, domi18n.EF(ErrInvalidArgument, domi18n.KeyPortsApprovalEscalationConflict)
	}
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]security.EscalationReason, 0, len(raw))
	for _, r := range raw {
		if !r.IsValid() {
			return nil, fieldErr(ErrInvalidArgument, "escalation_reasons")
		}
		if slices.Contains(out, r) {
			return nil, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonDuplicateItem,
				domi18n.Str("kind", "escalation_reason"), domi18n.BoundStr("value", r.String()))
		}
		out = append(out, r)
	}
	return out, nil
}

func (r ApprovalPromptRequest) IsValid() bool {
	return r.valid && r.envelope.IsValid() && r.envelope.CanApprove() &&
		r.envelopeDigest.IsValid() && r.escalated == (len(r.escalationReasons) > 0) &&
		r.policyProfile != "" && r.approvalThreshold.IsValid()
}
func (r ApprovalPromptRequest) IsZero() bool { return !r.IsValid() }
func (r ApprovalPromptRequest) Envelope() security.ApprovalEnvelope {
	return algebraic.OrZero(r.IsValid(), r.envelope)
}
func (r ApprovalPromptRequest) EnvelopeDigest() security.Digest {
	return algebraic.OrZero(r.IsValid(), r.envelopeDigest)
}
func (r ApprovalPromptRequest) Escalated() bool { return r.IsValid() && r.escalated }

func (r ApprovalPromptRequest) EscalationReasons() []security.EscalationReason {
	if !r.IsValid() {
		return nil
	}
	return cloneSliceNilIfEmpty(r.escalationReasons)
}
func (r ApprovalPromptRequest) PolicyProfile() string {
	return algebraic.OrZero(r.IsValid(), r.policyProfile)
}
func (r ApprovalPromptRequest) ApprovalThreshold() security.RiskLevel {
	return algebraic.OrZero(r.IsValid(), r.approvalThreshold)
}
func (r ApprovalPromptRequest) Reason() string { return algebraic.OrZero(r.IsValid(), r.reason) }

func (r ApprovalPromptRequest) Equal(o ApprovalPromptRequest) bool {
	return r.IsValid() && o.IsValid() &&
		r.envelope.Equal(o.envelope) &&
		r.envelopeDigest.Equal(o.envelopeDigest) &&
		r.escalated == o.escalated &&
		slices.Equal(r.escalationReasons, o.escalationReasons) &&
		r.policyProfile == o.policyProfile &&
		r.approvalThreshold == o.approvalThreshold &&
		r.reason == o.reason
}
func (r ApprovalPromptRequest) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), ApprovalPromptRequestSpec{
		Envelope:          r.envelope,
		EnvelopeDigest:    r.envelopeDigest,
		Escalated:         r.escalated,
		EscalationReasons: r.escalationReasons,
		PolicyProfile:     r.policyProfile,
		ApprovalThreshold: r.approvalThreshold,
		Reason:            r.reason,
	})
}
func (r *ApprovalPromptRequest) UnmarshalJSONFrom(c jDec) error {
	return dec(r, c, NewApprovalPromptRequest)
}

//xops:opaque
//xops:failclosed
type ApprovalDecisionResponse struct {
	decision       ApprovalDecisionKind
	envelopeDigest security.Digest
	channel        ApprovalChannel
	comment        string
	valid          bool
}

func NewApprovalDecisionResponse(
	decision ApprovalDecisionKind,
	envelopeDigest security.Digest,
	channel ApprovalChannel,
	comment string,
) (ApprovalDecisionResponse, error) {
	if !decision.IsValid() {
		return ApprovalDecisionResponse{}, fieldErr(ErrInvalidArgument, "decision")
	}
	if !envelopeDigest.IsValid() {
		return ApprovalDecisionResponse{}, fieldErr(ErrInvalidArgument, "envelope_digest")
	}
	if !channel.IsValid() {
		return ApprovalDecisionResponse{}, fieldErr(ErrInvalidArgument, "channel")
	}
	clean, err := sanitizeBoundedText(security.SanitizePromptText(comment), maxApprovalCommentBytes, true, ErrInvalidArgument)
	if err != nil {
		return ApprovalDecisionResponse{}, err
	}
	return ApprovalDecisionResponse{
		decision:       decision,
		envelopeDigest: envelopeDigest,
		channel:        channel,
		comment:        clean,
		valid:          true,
	}, nil
}

func (r ApprovalDecisionResponse) IsValid() bool {
	return r.valid && r.decision.IsValid() && r.envelopeDigest.IsValid() && r.channel.IsValid()
}
func (r ApprovalDecisionResponse) IsZero() bool { return !r.IsValid() }
func (r ApprovalDecisionResponse) Decision() ApprovalDecisionKind {
	return algebraic.OrZero(r.IsValid(), r.decision)
}
func (r ApprovalDecisionResponse) Channel() ApprovalChannel {
	return algebraic.OrZero(r.IsValid(), r.channel)
}

func (r ApprovalDecisionResponse) Approved() bool {
	return r.IsValid() && r.decision == ApprovalDecisionApproved && r.envelopeDigest.IsValid() && r.channel.IsValid()
}

func (r ApprovalDecisionResponse) Canceled() bool {
	return r.IsValid() && r.decision == ApprovalDecisionCanceled
}

func (r ApprovalDecisionResponse) Denied() bool {
	return !r.IsValid() || r.decision == ApprovalDecisionDenied
}

func (r ApprovalDecisionResponse) Verdict() security.Verdict {
	if r.Approved() {
		return security.VerdictAllow
	}
	return security.VerdictDeny
}
func (r ApprovalDecisionResponse) EnvelopeDigest() security.Digest {
	return algebraic.OrZero(r.IsValid(), r.envelopeDigest)
}
func (r ApprovalDecisionResponse) Comment() string { return algebraic.OrZero(r.IsValid(), r.comment) }

func (r ApprovalDecisionResponse) Equal(o ApprovalDecisionResponse) bool {
	return r.IsValid() && o.IsValid() &&
		r.decision == o.decision &&
		r.channel == o.channel &&
		r.envelopeDigest.Equal(o.envelopeDigest) &&
		r.comment == o.comment
}
func (r ApprovalDecisionResponse) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), approvalRespWire{
		Decision:       someOpt(r.decision),
		EnvelopeDigest: r.envelopeDigest,
		Channel:        someOpt(r.channel),
		Comment:        r.comment,
	})
}
func (r *ApprovalDecisionResponse) UnmarshalJSONFrom(c jDec) error {
	return dec(r, c, decodeApprovalRespWire)
}

func decodeApprovalRespWire(w approvalRespWire) (ApprovalDecisionResponse, error) {
	decKind, hasDec := w.Decision.Get()
	if !hasDec {
		return ApprovalDecisionResponse{}, missingField(ErrInvalidArgument, "decision")
	}
	ch, hasCh := w.Channel.Get()
	if !hasCh {
		return ApprovalDecisionResponse{}, missingField(ErrInvalidArgument, "channel")
	}
	return NewApprovalDecisionResponse(decKind, w.EnvelopeDigest, ch, w.Comment)
}

type ApprovalPort interface {
	// CanApprove 实时报告审批通道是否可用（真 TTY，或已协商 elicitation 且支持反向推送的 MCP 传输）。
	CanApprove() bool
	Channel() ApprovalChannel
	PromptApproval(ctx context.Context, req ApprovalPromptRequest) (ApprovalDecisionResponse, error)
}

type deniedApprovalPort struct{}

var _ ApprovalPort = (*deniedApprovalPort)(nil)

func DeniedApprovalPort() ApprovalPort { return deniedApprovalPort{} }

func (deniedApprovalPort) CanApprove() bool         { return false }
func (deniedApprovalPort) Channel() ApprovalChannel { return ApprovalChannelInvalid }
func (deniedApprovalPort) PromptApproval(context.Context, ApprovalPromptRequest) (ApprovalDecisionResponse, error) {
	var zero ApprovalDecisionResponse
	return zero, ErrApprovalChannelUnavailable
}
