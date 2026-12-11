package ports

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
)

type SecretPromptRequestSpec struct {
	Title        string                            `json:"title,omitzero"`
	Prompt       string                            `json:"prompt"`
	Subject      string                            `json:"subject,omitzero"`
	AllowEmpty   bool                              `json:"allow_empty,omitzero"`
	AllowAskpass bool                              `json:"allow_askpass,omitzero"`
	TitleMessage algebraic.Option[domi18n.Message] `json:"title_message,omitzero"`
	BodyMessage  algebraic.Option[domi18n.Message] `json:"body_message,omitzero"`
}

//xops:opaque
//xops:failclosed
type SecretPromptRequest struct {
	core         promptCore
	allowAskpass bool
}

func NewSecretPromptRequest(spec SecretPromptRequestSpec) (SecretPromptRequest, error) {
	c, err := buildPromptCore(spec.Title, spec.Prompt, spec.Subject, spec.AllowEmpty, spec.TitleMessage, spec.BodyMessage, ErrInvalidArgument)
	return SecretPromptRequest{core: c, allowAskpass: err == nil && spec.AllowAskpass}, err
}
func (r SecretPromptRequest) IsValid() bool      { return r.core.ok() }
func (r SecretPromptRequest) IsZero() bool       { return !r.IsValid() }
func (r SecretPromptRequest) Title() string      { return r.core.title }
func (r SecretPromptRequest) Prompt() string     { return r.core.prompt }
func (r SecretPromptRequest) Subject() string    { return r.core.subject }
func (r SecretPromptRequest) AllowEmpty() bool   { return r.IsValid() && r.core.allowEmpty }
func (r SecretPromptRequest) AllowAskpass() bool { return r.IsValid() && r.allowAskpass }
func (r SecretPromptRequest) TitleMessage() algebraic.Option[domi18n.Message] {
	return algebraic.OrZero(r.IsValid(), r.core.titleMsg)
}
func (r SecretPromptRequest) BodyMessage() algebraic.Option[domi18n.Message] {
	return algebraic.OrZero(r.IsValid(), r.core.bodyMsg)
}
func (r SecretPromptRequest) Equal(o SecretPromptRequest) bool {
	return r.core.equal(o.core) && r.allowAskpass == o.allowAskpass
}
func (r SecretPromptRequest) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), SecretPromptRequestSpec{
		Title:        r.core.title,
		Prompt:       r.core.prompt,
		Subject:      r.core.subject,
		AllowEmpty:   r.core.allowEmpty,
		AllowAskpass: r.allowAskpass,
		TitleMessage: r.core.titleMsg,
		BodyMessage:  r.core.bodyMsg,
	})
}
func (r *SecretPromptRequest) UnmarshalJSONFrom(c jDec) error {
	return dec(r, c, NewSecretPromptRequest)
}

type ConfirmRequestSpec struct {
	Title        string                            `json:"title,omitzero"`
	Message      string                            `json:"message"`
	Subject      string                            `json:"subject,omitzero"`
	Risk         security.RiskLevel                `json:"risk"`
	AllowAskpass bool                              `json:"allow_askpass,omitzero"`
	TitleMessage algebraic.Option[domi18n.Message] `json:"title_message,omitzero"`
	BodyMessage  algebraic.Option[domi18n.Message] `json:"body_message,omitzero"`
}

//xops:opaque
//xops:failclosed
type ConfirmRequest struct {
	core         promptCore
	risk         security.RiskLevel
	allowAskpass bool
}

func NewConfirmRequest(spec ConfirmRequestSpec) (ConfirmRequest, error) {
	if !spec.Risk.IsValid() {
		return ConfirmRequest{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "risk"))
	}
	c, err := buildPromptCore(spec.Title, spec.Message, spec.Subject, false, spec.TitleMessage, spec.BodyMessage, ErrInvalidArgument)
	return ConfirmRequest{core: c, risk: spec.Risk, allowAskpass: err == nil && spec.AllowAskpass}, err
}
func (r ConfirmRequest) IsValid() bool            { return r.core.ok() && r.risk.IsValid() }
func (r ConfirmRequest) IsZero() bool             { return !r.IsValid() }
func (r ConfirmRequest) Title() string            { return r.core.title }
func (r ConfirmRequest) Message() string          { return r.core.prompt }
func (r ConfirmRequest) Subject() string          { return r.core.subject }
func (r ConfirmRequest) Risk() security.RiskLevel { return algebraic.OrZero(r.IsValid(), r.risk) }
func (r ConfirmRequest) AllowAskpass() bool       { return r.IsValid() && r.allowAskpass }
func (r ConfirmRequest) TitleMessage() algebraic.Option[domi18n.Message] {
	return algebraic.OrZero(r.IsValid(), r.core.titleMsg)
}
func (r ConfirmRequest) BodyMessage() algebraic.Option[domi18n.Message] {
	return algebraic.OrZero(r.IsValid(), r.core.bodyMsg)
}
func (r ConfirmRequest) Equal(o ConfirmRequest) bool {
	return r.IsValid() && o.IsValid() && r.core.equal(o.core) && r.risk == o.risk && r.allowAskpass == o.allowAskpass
}
func (r ConfirmRequest) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), ConfirmRequestSpec{
		Title:        r.core.title,
		Message:      r.core.prompt,
		Subject:      r.core.subject,
		Risk:         r.risk,
		AllowAskpass: r.allowAskpass,
		TitleMessage: r.core.titleMsg,
		BodyMessage:  r.core.bodyMsg,
	})
}
func (r *ConfirmRequest) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewConfirmRequest) }

type TextPromptRequestSpec struct {
	Title        string                            `json:"title,omitzero"`
	Prompt       string                            `json:"prompt"`
	Subject      string                            `json:"subject,omitzero"`
	AllowEmpty   bool                              `json:"allow_empty,omitzero"`
	TitleMessage algebraic.Option[domi18n.Message] `json:"title_message,omitzero"`
	BodyMessage  algebraic.Option[domi18n.Message] `json:"body_message,omitzero"`
}

//xops:opaque
//xops:failclosed
type TextPromptRequest struct{ core promptCore }

func NewTextPromptRequest(spec TextPromptRequestSpec) (TextPromptRequest, error) {
	c, err := buildPromptCore(spec.Title, spec.Prompt, spec.Subject, spec.AllowEmpty, spec.TitleMessage, spec.BodyMessage, ErrInvalidArgument)
	return TextPromptRequest{core: c}, err
}
func (r TextPromptRequest) IsValid() bool    { return r.core.ok() }
func (r TextPromptRequest) IsZero() bool     { return !r.IsValid() }
func (r TextPromptRequest) Title() string    { return r.core.title }
func (r TextPromptRequest) Prompt() string   { return r.core.prompt }
func (r TextPromptRequest) Subject() string  { return r.core.subject }
func (r TextPromptRequest) AllowEmpty() bool { return r.IsValid() && r.core.allowEmpty }
func (r TextPromptRequest) TitleMessage() algebraic.Option[domi18n.Message] {
	return algebraic.OrZero(r.IsValid(), r.core.titleMsg)
}
func (r TextPromptRequest) BodyMessage() algebraic.Option[domi18n.Message] {
	return algebraic.OrZero(r.IsValid(), r.core.bodyMsg)
}
func (r TextPromptRequest) Equal(o TextPromptRequest) bool { return r.core.equal(o.core) }
func (r TextPromptRequest) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), TextPromptRequestSpec{
		Title:        r.core.title,
		Prompt:       r.core.prompt,
		Subject:      r.core.subject,
		AllowEmpty:   r.core.allowEmpty,
		TitleMessage: r.core.titleMsg,
		BodyMessage:  r.core.bodyMsg,
	})
}
func (r *TextPromptRequest) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewTextPromptRequest) }

type InteractionPort interface {
	CanInteract() bool
	Confirm(ctx context.Context, req ConfirmRequest) (security.Verdict, error)
	PromptText(ctx context.Context, req TextPromptRequest) (string, error)
	//xops:syncclosure
	//xops:borrowed
	PromptSecret(ctx context.Context, req SecretPromptRequest, fn func(box *secret.SecretBox) error) error
}

type SecretPromptCapable interface {
	CanPromptSecret() bool
}

// CanPromptSecret：nil 失败关闭返回 false；实现 SecretPromptCapable 则委托之，否则回退 CanInteract()。
func CanPromptSecret(ui InteractionPort) bool {
	if ui == nil {
		return false
	}
	if capUI, ok := ui.(SecretPromptCapable); ok {
		return capUI.CanPromptSecret()
	}
	return ui.CanInteract()
}
