package algebraic

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// RejectJSONNull rejects top-level JSON null while preserving syntax errors on malformed prefixes.
func RejectJSONNull(dec *jsontext.Decoder, baseErr error) (bool, error) {
	if dec.PeekKind() != 'n' {
		return false, nil
	}
	if _, err := dec.ReadToken(); err != nil {
		return true, err
	}
	return true, domi18n.EF(baseErr, domi18n.KeyCommonJSONNullForbidden)
}

func UnmarshalJSONNoNull[T, W any](
	dst *T,
	dec *jsontext.Decoder,
	nilErr, baseErr error,
	build func(W) (T, error),
	opts ...jsonv2.Options,
) error {
	if dst == nil || dec == nil {
		return nilErr
	}
	var zero T
	*dst = zero
	if isNull, err := RejectJSONNull(dec, baseErr); isNull {
		return err
	}
	var wire W
	if err := jsonv2.UnmarshalDecode(dec, &wire, opts...); err != nil {
		return err
	}
	parsed, err := build(wire)
	if err != nil {
		return err
	}
	*dst = parsed
	return nil
}
