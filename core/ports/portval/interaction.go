package portval

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// SecretPromptRequestSpec 是构造不可变 SecretPromptRequest 的显式入参规格（严禁包含 SecretBox）。
// AllowAskpass 零值恒为 false（失败关闭），仅 SSH 认证口令与私钥口令等允许外部 SSH_ASKPASS 的场景显式置 true；
// 离线凭据库解锁与审批提示严禁启用 AllowAskpass（ADR-019 B3）。
type SecretPromptRequestSpec struct {
	Title        string                            `json:"title,omitzero"`
	Prompt       string                            `json:"prompt"`
	Subject      string                            `json:"subject,omitzero"`
	AllowEmpty   bool                              `json:"allow_empty,omitzero"`
	AllowAskpass bool                              `json:"allow_askpass,omitzero"`
	TitleMessage algebraic.Option[domi18n.Message] `json:"title_message,omitzero"`
	BodyMessage  algebraic.Option[domi18n.Message] `json:"body_message,omitzero"`
}

// SecretPromptRequest 描述面向 InteractionPort.PromptSecret 的脱敏机密输入提示请求；零值恒无效。
//
//xops:opaque
//xops:failclosed
type SecretPromptRequest struct {
	core         pc.PromptCore
	allowAskpass bool
}

// NewSecretPromptRequest 校验并脱敏提示文案，并对可选结构化消息（TitleMessage/BodyMessage）
// 递归严格拒绝非法控制/Bidi 字符与字节预算超限后构造不可变 SecretPromptRequest。
func NewSecretPromptRequest(spec SecretPromptRequestSpec) (SecretPromptRequest, error) {
	c, err := pc.BuildPromptCore(spec.Title, spec.Prompt, spec.Subject, spec.AllowEmpty, spec.TitleMessage, spec.BodyMessage, ErrInvalidArgument)
	return SecretPromptRequest{core: c, allowAskpass: err == nil && spec.AllowAskpass}, err
}
func (r SecretPromptRequest) IsValid() bool      { return r.core.OK() }
func (r SecretPromptRequest) IsZero() bool       { return !r.IsValid() }
func (r SecretPromptRequest) Title() string      { return r.core.Title }
func (r SecretPromptRequest) Prompt() string     { return r.core.Prompt }
func (r SecretPromptRequest) Subject() string    { return r.core.Subject }
func (r SecretPromptRequest) AllowEmpty() bool   { return r.IsValid() && r.core.AllowEmpty }
func (r SecretPromptRequest) AllowAskpass() bool { return r.IsValid() && r.allowAskpass }
func (r SecretPromptRequest) TitleMessage() algebraic.Option[domi18n.Message] {
	return pc.OrZero(r.IsValid(), r.core.TitleMsg)
}
func (r SecretPromptRequest) BodyMessage() algebraic.Option[domi18n.Message] {
	return pc.OrZero(r.IsValid(), r.core.BodyMsg)
}
func (r SecretPromptRequest) Equal(o SecretPromptRequest) bool {
	return r.core.Equal(o.core) && r.allowAskpass == o.allowAskpass
}
func (r SecretPromptRequest) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), SecretPromptRequestSpec{Title: r.core.Title, Prompt: r.core.Prompt, Subject: r.core.Subject, AllowEmpty: r.core.AllowEmpty, AllowAskpass: r.allowAskpass, TitleMessage: r.core.TitleMsg, BodyMessage: r.core.BodyMsg})
}
func (r *SecretPromptRequest) UnmarshalJSONFrom(c jDec) error {
	return dec(r, c, NewSecretPromptRequest)
}

// ConfirmRequestSpec 是构造不可变 ConfirmRequest 的显式入参规格。
// AllowAskpass 零值恒为 false（失败关闭），仅 SSH 主机密钥信任确认可显式开启，审批与 ControlMaster 确认严禁启用（ADR-019 B3）。
type ConfirmRequestSpec struct {
	Title        string                            `json:"title,omitzero"`
	Message      string                            `json:"message"`
	Subject      string                            `json:"subject,omitzero"`
	Risk         security.RiskLevel                `json:"risk"`
	AllowAskpass bool                              `json:"allow_askpass,omitzero"`
	TitleMessage algebraic.Option[domi18n.Message] `json:"title_message,omitzero"`
	BodyMessage  algebraic.Option[domi18n.Message] `json:"body_message,omitzero"`
}

// ConfirmRequest 描述面向 InteractionPort.Confirm 的失败关闭二值确认请求（默认拒绝）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ConfirmRequest struct {
	core         pc.PromptCore
	risk         security.RiskLevel
	allowAskpass bool
}

// NewConfirmRequest 校验并脱敏确认文案与风险等级，并对可选结构化消息（TitleMessage/BodyMessage）
// 递归严格拒绝非法控制/Bidi 字符与字节预算超限后构造不可变 ConfirmRequest。
func NewConfirmRequest(spec ConfirmRequestSpec) (ConfirmRequest, error) {
	if !spec.Risk.IsValid() {
		return ConfirmRequest{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "risk"))
	}
	c, err := pc.BuildPromptCore(spec.Title, spec.Message, spec.Subject, false, spec.TitleMessage, spec.BodyMessage, ErrInvalidArgument)
	return ConfirmRequest{core: c, risk: spec.Risk, allowAskpass: err == nil && spec.AllowAskpass}, err
}
func (r ConfirmRequest) IsValid() bool            { return r.core.OK() && r.risk.IsValid() }
func (r ConfirmRequest) IsZero() bool             { return !r.IsValid() }
func (r ConfirmRequest) Title() string            { return r.core.Title }
func (r ConfirmRequest) Message() string          { return r.core.Prompt }
func (r ConfirmRequest) Subject() string          { return r.core.Subject }
func (r ConfirmRequest) Risk() security.RiskLevel { return pc.OrZero(r.IsValid(), r.risk) }
func (r ConfirmRequest) AllowAskpass() bool       { return r.IsValid() && r.allowAskpass }
func (r ConfirmRequest) TitleMessage() algebraic.Option[domi18n.Message] {
	return pc.OrZero(r.IsValid(), r.core.TitleMsg)
}
func (r ConfirmRequest) BodyMessage() algebraic.Option[domi18n.Message] {
	return pc.OrZero(r.IsValid(), r.core.BodyMsg)
}
func (r ConfirmRequest) Equal(o ConfirmRequest) bool {
	return r.IsValid() && o.IsValid() && r.core.Equal(o.core) && r.risk == o.risk && r.allowAskpass == o.allowAskpass
}
func (r ConfirmRequest) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), ConfirmRequestSpec{Title: r.core.Title, Message: r.core.Prompt, Subject: r.core.Subject, Risk: r.risk, AllowAskpass: r.allowAskpass, TitleMessage: r.core.TitleMsg, BodyMessage: r.core.BodyMsg})
}
func (r *ConfirmRequest) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewConfirmRequest) }

// TextPromptRequestSpec 是构造不可变 TextPromptRequest 的显式入参规格。
type TextPromptRequestSpec struct {
	Title        string                            `json:"title,omitzero"`
	Prompt       string                            `json:"prompt"`
	Subject      string                            `json:"subject,omitzero"`
	AllowEmpty   bool                              `json:"allow_empty,omitzero"`
	TitleMessage algebraic.Option[domi18n.Message] `json:"title_message,omitzero"`
	BodyMessage  algebraic.Option[domi18n.Message] `json:"body_message,omitzero"`
}

// TextPromptRequest 描述非敏感文本质询提示请求；零值恒无效。
//
//xops:opaque
//xops:failclosed
type TextPromptRequest struct{ core pc.PromptCore }

// NewTextPromptRequest 校验并脱敏提示文案，并对可选结构化消息（TitleMessage/BodyMessage）
// 递归严格拒绝非法控制/Bidi 字符与字节预算超限后构造不可变 TextPromptRequest。
func NewTextPromptRequest(spec TextPromptRequestSpec) (TextPromptRequest, error) {
	c, err := pc.BuildPromptCore(spec.Title, spec.Prompt, spec.Subject, spec.AllowEmpty, spec.TitleMessage, spec.BodyMessage, ErrInvalidArgument)
	return TextPromptRequest{core: c}, err
}
func (r TextPromptRequest) IsValid() bool    { return r.core.OK() }
func (r TextPromptRequest) IsZero() bool     { return !r.IsValid() }
func (r TextPromptRequest) Title() string    { return r.core.Title }
func (r TextPromptRequest) Prompt() string   { return r.core.Prompt }
func (r TextPromptRequest) Subject() string  { return r.core.Subject }
func (r TextPromptRequest) AllowEmpty() bool { return r.IsValid() && r.core.AllowEmpty }
func (r TextPromptRequest) TitleMessage() algebraic.Option[domi18n.Message] {
	return pc.OrZero(r.IsValid(), r.core.TitleMsg)
}
func (r TextPromptRequest) BodyMessage() algebraic.Option[domi18n.Message] {
	return pc.OrZero(r.IsValid(), r.core.BodyMsg)
}
func (r TextPromptRequest) Equal(o TextPromptRequest) bool { return r.core.Equal(o.core) }
func (r TextPromptRequest) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), TextPromptRequestSpec{Title: r.core.Title, Prompt: r.core.Prompt, Subject: r.core.Subject, AllowEmpty: r.core.AllowEmpty, TitleMessage: r.core.TitleMsg, BodyMessage: r.core.BodyMsg})
}
func (r *TextPromptRequest) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewTextPromptRequest) }

// ApprovalDecisionResponse 表示用户对不可变 ApprovalEnvelope 的显式审批回执（INV-E5）；零值恒拒绝。
//
//xops:opaque
//xops:failclosed
type ApprovalDecisionResponse struct {
	verdict        security.Verdict
	envelopeDigest security.Digest
	comment        string
	valid          bool
}

// NewApprovalDecisionResponse 校验判定值与信封摘要并构造不可变 ApprovalDecisionResponse。
func NewApprovalDecisionResponse(verdict security.Verdict, envelopeDigest security.Digest, comment string) (ApprovalDecisionResponse, error) {
	if !verdict.IsValid() || !envelopeDigest.IsValid() {
		return ApprovalDecisionResponse{}, pc.FieldErr(ErrInvalidArgument, "approval_decision_response")
	}
	clean, err := pc.SanitizeBoundedText(security.SanitizePromptText(comment), maxPortDetailBytes, true, ErrInvalidArgument)
	return ApprovalDecisionResponse{verdict: verdict, envelopeDigest: envelopeDigest, comment: clean, valid: err == nil}, err
}
func (r ApprovalDecisionResponse) IsValid() bool {
	return r.valid && r.verdict.IsValid() && r.envelopeDigest.IsValid()
}
func (r ApprovalDecisionResponse) IsZero() bool { return !r.IsValid() }
func (r ApprovalDecisionResponse) Verdict() security.Verdict {
	return pc.OrZero(r.IsValid(), r.verdict)
}
func (r ApprovalDecisionResponse) Approved() bool                  { return r.IsValid() && r.verdict.Allowed() }
func (r ApprovalDecisionResponse) EnvelopeDigest() security.Digest { return r.envelopeDigest }
func (r ApprovalDecisionResponse) Comment() string                 { return r.comment }
func (r ApprovalDecisionResponse) Equal(o ApprovalDecisionResponse) bool {
	return r.IsValid() && o.IsValid() && r.verdict == o.verdict && r.envelopeDigest.Equal(o.envelopeDigest) && r.comment == o.comment
}
func (r ApprovalDecisionResponse) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), pc.ApprovalRespWire{Verdict: pc.SomeOpt(r.verdict), EnvelopeDigest: r.envelopeDigest, Comment: r.comment})
}
func (r *ApprovalDecisionResponse) UnmarshalJSONFrom(c jDec) error {
	return decReq(r, c, ErrInvalidArgument, "verdict", func(w pc.ApprovalRespWire) bool { return w.Verdict.IsSome() }, func(w pc.ApprovalRespWire) (ApprovalDecisionResponse, error) {
		return NewApprovalDecisionResponse(pc.UnwrapOpt(w.Verdict), w.EnvelopeDigest, w.Comment)
	})
}
