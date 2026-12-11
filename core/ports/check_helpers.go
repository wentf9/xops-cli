package ports

import (
	"cmp"
	"encoding/base64"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
)

type portEnum interface {
	~uint8
	IsValid() bool
	String() string
}

func fieldErr(sentinel error, field string) error {
	return domi18n.EF(sentinel, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", field))
}

func missingField(baseErr error, field string) error {
	return domi18n.EF(baseErr, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", field))
}

func someOpt[T any](v T) algebraic.Option[T] { return algebraic.Some(v) }

func unwrapOpt[T any](o algebraic.Option[T]) T { return o.OrElse(algebraic.Zero[T]()) }

func optModTime(t time.Time) algebraic.Option[time.Time] {
	if t.IsZero() {
		return algebraic.None[time.Time]()
	}
	return algebraic.Some(t.UTC())
}

func cloneSliceNilIfEmpty[S ~[]E, E any](s S) S {
	if len(s) == 0 {
		return nil
	}
	return slices.Clone(s)
}

func optEqualFunc[T any](a, b algebraic.Option[T], eq func(T, T) bool) bool {
	va, okA := a.Get()
	vb, okB := b.Get()
	return okA == okB && (!okA || eq(va, vb))
}

func needField[T any](ok bool, err error, field string, fn func() (T, error)) (T, error) {
	if !ok {
		return algebraic.Zero[T](), missingField(err, field)
	}
	return fn()
}

func parseEnum[T portEnum](raw string, err error) (T, error) {
	for v := T(1); v < 255 && v.IsValid(); v++ {
		if v.String() == raw {
			return v, nil
		}
	}
	return 0, domi18n.EF(err, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
}

func appendValidText(b []byte, ok bool, text string, err error) ([]byte, error) {
	if ok {
		return append(b, text...), nil
	}
	return nil, err
}

func appendEnumText[T portEnum](b []byte, v T, err error) ([]byte, error) {
	return appendValidText(b, v.IsValid(), v.String(), err)
}

func unmarshalTextWithReset[T any](dst *T, zero T, text []byte, nilErr error, parse func(string) (T, error)) error {
	if dst == nil {
		return nilErr
	}
	parsed, err := parse(string(text))
	if err != nil {
		*dst = zero
		return err
	}
	*dst = parsed
	return nil
}

func unmarshalEnumText[T portEnum](dst *T, t []byte, nilErr, baseErr error) error {
	return unmarshalTextWithReset(dst, 0, t, nilErr, func(s string) (T, error) { return parseEnum[T](s, baseErr) })
}

func unmarshalJSONWithNullReject[T, W any](dst *T, dec *jsontext.Decoder, nilErr, baseErr error, build func(W) (T, error)) error {
	if dst == nil || dec == nil {
		return nilErr
	}
	*dst = algebraic.Zero[T]()
	if dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		return cmp.Or(err, domi18n.EF(baseErr, domi18n.KeyCommonJSONNullForbidden))
	}
	var wire W
	if err := jsonv2.UnmarshalDecode(dec, &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		return err
	}
	parsed, err := build(wire)
	if err != nil {
		*dst = algebraic.Zero[T]()
		return err
	}
	*dst = parsed
	return nil
}

func unmarshalJSONReq[T, W any](dst *T, dec *jsontext.Decoder, nilErr, baseErr error, field string, ok func(W) bool, fn func(W) (T, error)) error {
	return unmarshalJSONWithNullReject(dst, dec, nilErr, baseErr, func(w W) (T, error) {
		return needField(ok(w), baseErr, field, func() (T, error) { return fn(w) })
	})
}

func marshalValidJSON[W any](enc *jsontext.Encoder, valid bool, nilEncErr, badErr error, wire W) error {
	if enc == nil {
		return domi18n.EF(nilEncErr, domi18n.KeyCommonFieldNil, domi18n.Str("field", "encoder"))
	}
	if !valid {
		return badErr
	}
	return jsonv2.MarshalEncode(enc, wire, jsonv2.Deterministic(true))
}

func decodeB64Strict(s string, baseErr error) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, domi18n.WrapS(baseErr, err, domi18n.KeyCommonBase64DecodeFailed)
	}
	return b, nil
}

func isValidASCIIToken(raw string, maxLen int) bool {
	return len(raw) > 0 && len(raw) <= maxLen && !strings.ContainsFunc(raw, func(r rune) bool { return r < 0x21 || r > 0x7E })
}

func hasForbiddenControl(s string) bool { return security.HasForbiddenStrictText(s) }

func isValidRFC3339Time(t time.Time) bool { return security.IsValidRFC3339Time(t) }

func normalizeOptionalModTime(t time.Time, baseErr error) (time.Time, error) {
	if !t.IsZero() && !isValidRFC3339Time(t) {
		return time.Time{}, domi18n.EF(baseErr, domi18n.KeyPortsModTimeOutOfRange)
	}
	if t.IsZero() {
		return time.Time{}, nil
	}
	return t.UTC().Round(0), nil
}

func sanitizeBoundedText(raw string, maxBytes int, allowEmpty bool, baseErr error) (string, error) {
	if trimmed := strings.TrimSpace(raw); trimmed == "" {
		if allowEmpty {
			return "", nil
		}
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "text"))
	} else if len(trimmed) > maxBytes || hasForbiddenControl(trimmed) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "text"))
	} else {
		return trimmed, nil
	}
}

func validateOptionalSyncSourceKey(raw string, baseErr error) (string, error) {
	if raw == "" {
		return "", nil
	}
	if hasForbiddenControl(raw) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "sync_source_key"))
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxSyncSourceKeyBytes {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "sync_source_key"))
	}
	return trimmed, nil
}

type promptCore struct {
	title, prompt, subject string
	titleMsg, bodyMsg      algebraic.Option[domi18n.Message]
	allowEmpty, valid      bool
}

func badPromptMsgErr(baseErr error) error {
	return domi18n.EF(baseErr, domi18n.KeyPortsPromptMsgInvalid)
}

func validatePromptMessage(opt algebraic.Option[domi18n.Message], maxBytes int, baseErr error) error {
	msg, ok := opt.Get()
	if !ok {
		return nil
	}
	if !msg.IsValid() {
		return badPromptMsgErr(baseErr)
	}
	canon := msg.Canonical()
	if len(canon) > maxBytes || hasForbiddenControl(canon) || strings.TrimSpace(canon) == "" {
		return badPromptMsgErr(baseErr)
	}
	used := 0
	return inspectPromptMessageTree(msg, 0, maxBytes, &used, baseErr)
}

func inspectPromptMessageTree(msg domi18n.Message, depth uint8, maxBytes int, used *int, baseErr error) error {
	if !msg.IsValid() || depth > domi18n.MaxMessageDepth {
		return badPromptMsgErr(baseErr)
	}
	fb := msg.Fallback()
	if hasForbiddenControl(fb) || (depth > 0 && len(msg.Canonical()) > maxBytes) {
		return badPromptMsgErr(baseErr)
	}
	*used += len(msg.ID()) + len(fb)
	if *used > maxBytes {
		return badPromptMsgErr(baseErr)
	}
	for _, p := range msg.Params() {
		if err := inspectPromptMessageParam(p, depth, maxBytes, used, baseErr); err != nil {
			return err
		}
	}
	return nil
}

func inspectPromptMessageParam(p domi18n.Param, depth uint8, maxBytes int, used *int, baseErr error) error {
	if !p.IsValid() {
		return badPromptMsgErr(baseErr)
	}
	if p.Kind() == domi18n.ParamKindMessage {
		child, ok := p.MessageVal()
		if !ok {
			return badPromptMsgErr(baseErr)
		}
		return inspectPromptMessageTree(child, depth+1, maxBytes, used, baseErr)
	}
	text := p.FormatCanonical()
	if hasForbiddenControl(text) {
		return badPromptMsgErr(baseErr)
	}
	*used += len(text)
	if *used > maxBytes {
		return badPromptMsgErr(baseErr)
	}
	return nil
}

func buildPromptCore(rawTitle, rawBody, rawSubject string, allowEmpty bool, titleMsg, bodyMsg algebraic.Option[domi18n.Message], baseErr error) (promptCore, error) {
	body, e1 := sanitizeBoundedText(security.SanitizePromptText(rawBody), maxPortDetailBytes, false, baseErr)
	title, e2 := sanitizeBoundedText(security.SanitizePromptText(rawTitle), maxPortTokenLen, true, baseErr)
	subj, e3 := sanitizeBoundedText(security.SanitizePromptText(rawSubject), maxPortTokenLen, true, baseErr)
	e4 := validatePromptMessage(titleMsg, maxPortTokenLen, baseErr)
	e5 := validatePromptMessage(bodyMsg, maxPortDetailBytes, baseErr)
	err := cmp.Or(e1, e2, e3, e4, e5)
	if err != nil {
		return promptCore{}, err
	}
	return promptCore{title: title, prompt: body, subject: subj, titleMsg: titleMsg, bodyMsg: bodyMsg, allowEmpty: allowEmpty, valid: true}, nil
}

func optMsgValid(o algebraic.Option[domi18n.Message]) bool {
	m, ok := o.Get()
	return !ok || m.IsValid()
}

func (c promptCore) ok() bool {
	return c.valid && c.prompt != "" && optMsgValid(c.titleMsg) && optMsgValid(c.bodyMsg)
}

func (c promptCore) equal(o promptCore) bool {
	return c.ok() && o.ok() &&
		c.title == o.title && c.prompt == o.prompt && c.subject == o.subject && c.allowEmpty == o.allowEmpty &&
		optEqualFunc(c.titleMsg, o.titleMsg, domi18n.Message.Equal) &&
		optEqualFunc(c.bodyMsg, o.bodyMsg, domi18n.Message.Equal)
}
