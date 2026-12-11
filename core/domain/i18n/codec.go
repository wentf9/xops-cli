package i18n

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/i18n/internal/textalg"
)

type messageWire struct {
	ID       MessageID `json:"id"`
	Fallback string    `json:"fallback,omitzero"`
	Count    *int64    `json:"count,omitzero"`
	Params   []Param   `json:"params,omitzero"`
}

func (l Locale) AppendText(b []byte) ([]byte, error) {
	if !l.IsValid() {
		return nil, ErrInvalidLocale
	}
	return append(b, l.String()...), nil
}

func (l Locale) MarshalText() ([]byte, error) {
	return l.AppendText(nil)
}

func (l *Locale) UnmarshalText(text []byte) error {
	if l == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseLocale(string(text))
	if err != nil {
		*l = LocaleInvalid
		return err
	}
	*l = parsed
	return nil
}

func (p Param) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !p.IsValid() {
		return ErrInvalidParam
	}
	return jsonv2.MarshalEncode(enc, encodeParamWire(p))
}

func (p *Param) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if p == nil {
		return ErrNilReceiver
	}
	*p = Param{}
	var wire textalg.ParamWire[Message]
	if err := textalg.UnmarshalCheckedObject(dec, &wire, ErrInvalidParam); err != nil {
		return err
	}
	parsed, err := decodeParamWire(wire)
	if err != nil {
		return err
	}
	*p = parsed
	return nil
}

func (m Message) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !m.IsValid() {
		return ErrInvalidMessage
	}
	wire := messageWire{ID: m.id, Fallback: m.fallback, Params: m.params}
	if m.hasCount {
		c := m.count
		wire.Count = &c
	}
	return jsonv2.MarshalEncode(enc, wire)
}

func (m *Message) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if m == nil {
		return ErrNilReceiver
	}
	*m = Message{}
	var wire messageWire
	if err := textalg.UnmarshalCheckedObject(dec, &wire, ErrInvalidMessage); err != nil {
		return err
	}
	parsed, err := decodeMessageWire(wire)
	if err != nil {
		return err
	}
	*m = parsed
	return nil
}

func encodeParamWire(p Param) textalg.ParamWire[Message] {
	w := textalg.ParamWire[Message]{Key: p.key, Kind: p.kind.String()}
	switch p.kind {
	case ParamKindString:
		v := p.strVal
		w.Str = &v
	case ParamKindInt64:
		v := p.intVal
		w.Int64 = &v
	case ParamKindUint64:
		v := p.uintVal
		w.Uint64 = &v
	case ParamKindFloat64:
		fv, pv := p.floatVal, p.floatPrec
		w.Float64, w.Prec = &fv, &pv
	case ParamKindBool:
		v := p.boolVal
		w.Bool = &v
	case ParamKindDuration:
		v := textalg.FormatDurationNanos(p.durNanos)
		w.Duration = &v
	case ParamKindMessage:
		mc := p.msgVal.clone()
		w.Message = &mc
	}
	return w
}

func decodeParamWire(w textalg.ParamWire[Message]) (Param, error) {
	if !textalg.IsValidParamKey(w.Key) {
		return Param{}, fmt.Errorf("%w: invalid parameter key %s", ErrInvalidParam, BoundDisplayText(w.Key, MaxParamKeyBytes))
	}
	if !textalg.HasValidParamWireShape(w) {
		return Param{}, fmt.Errorf("%w: invalid parameter value for %s", ErrInvalidParam, w.Key)
	}
	return buildDecodedParam(w)
}

func buildDecodedParam(w textalg.ParamWire[Message]) (Param, error) {
	switch w.Kind {
	case "string":
		return validateDecodedParam(w.Key, w.Str != nil, func() Param { return Str(w.Key, *w.Str) })
	case "int64":
		return validateDecodedParam(w.Key, w.Int64 != nil, func() Param { return Int64(w.Key, *w.Int64) })
	case "uint64":
		return validateDecodedParam(w.Key, w.Uint64 != nil, func() Param { return Uint64(w.Key, *w.Uint64) })
	case "float64":
		return decodeFloatParam(w)
	case "bool":
		return validateDecodedParam(w.Key, w.Bool != nil, func() Param { return Bool(w.Key, *w.Bool) })
	case "duration":
		return decodeDurationParam(w)
	case "message":
		return decodeNestedMessageParam(w)
	default:
		return Param{}, fmt.Errorf("%w: invalid parameter kind %s", ErrInvalidParam, BoundDisplayText(w.Kind, MaxParamKeyBytes))
	}
}

func validateDecodedParam(key string, present bool, makeParam func() Param) (Param, error) {
	if !present {
		return Param{}, fmt.Errorf("%w: invalid parameter value for %s", ErrInvalidParam, key)
	}
	if p := makeParam(); p.IsValid() {
		return p, nil
	}
	return Param{}, fmt.Errorf("%w: invalid parameter value for %s", ErrInvalidParam, key)
}

func decodeFloatParam(w textalg.ParamWire[Message]) (Param, error) {
	prec := -1
	if w.Prec != nil {
		prec = *w.Prec
	}
	return validateDecodedParam(w.Key, w.Float64 != nil, func() Param { return Float(w.Key, *w.Float64, prec) })
}

func decodeDurationParam(w textalg.ParamWire[Message]) (Param, error) {
	if w.Duration == nil || *w.Duration == "" {
		return Param{}, fmt.Errorf("%w: invalid parameter value for %s", ErrInvalidParam, w.Key)
	}
	nanos, err := textalg.ParseDurationNanos(*w.Duration)
	if err != nil {
		return Param{}, fmt.Errorf("%w: invalid parameter value for %s: %w", ErrInvalidParam, w.Key, err)
	}
	return validateDecodedParam(w.Key, true, func() Param { return DurNanos(w.Key, nanos) })
}

func decodeNestedMessageParam(w textalg.ParamWire[Message]) (Param, error) {
	if w.Message == nil || !w.Message.IsValid() {
		return Param{}, fmt.Errorf("%w: invalid parameter value for %s", ErrInvalidParam, w.Key)
	}
	if w.Message.depth >= MaxMessageDepth {
		return Param{}, fmt.Errorf("%w: nested message depth exceeds maximum %d", ErrInvalidParam, MaxMessageDepth)
	}
	return validateDecodedParam(w.Key, true, func() Param { return Msg(w.Key, *w.Message) })
}

func decodeMessageWire(w messageWire) (Message, error) {
	if !w.ID.IsValid() {
		return Message{}, ErrInvalidMessage
	}
	if len(w.Params) > MaxMessageParams {
		return Message{}, fmt.Errorf("%w: message parameter count exceeds maximum %d", ErrInvalidMessage, MaxMessageParams)
	}
	if dupKey, ok := textalg.FindDuplicateKey(w.Params, func(p Param) (string, bool) { return p.key, p.IsValid() }); ok {
		return Message{}, fmt.Errorf("%w: duplicate parameter key %s", ErrInvalidMessage, dupKey)
	}
	var parsed Message
	if w.Count != nil {
		parsed = NewPluralMessageWithFallback(w.ID, w.Fallback, *w.Count, w.Params...)
	} else {
		parsed = NewMessageWithFallback(w.ID, w.Fallback, w.Params...)
	}
	if !parsed.IsValid() {
		return Message{}, ErrInvalidMessage
	}
	return parsed, nil
}
