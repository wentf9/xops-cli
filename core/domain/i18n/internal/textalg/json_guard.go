package textalg

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"time"
)

type ParamWire[M any] struct {
	Key      string   `json:"key"`
	Kind     string   `json:"kind"`
	Str      *string  `json:"str,omitzero"`
	Int64    *int64   `json:"int64,omitzero"`
	Uint64   *uint64  `json:"uint64,omitzero"`
	Float64  *float64 `json:"float64,omitzero"`
	Prec     *int     `json:"prec,omitzero"`
	Bool     *bool    `json:"bool,omitzero"`
	Duration *string  `json:"duration,omitzero"`
	Message  *M       `json:"message,omitzero"`
}

func UnmarshalCheckedObject[T any](dec *jsontext.Decoder, dst *T, baseErr error) error {
	raw, err := ReadCheckedObjectValue(dec, baseErr)
	if err != nil {
		return err
	}
	return jsonv2.Unmarshal(raw, dst, jsonv2.RejectUnknownMembers(true))
}

func ReadCheckedObjectValue(dec *jsontext.Decoder, baseErr error) (jsontext.Value, error) {
	raw, err := dec.ReadValue()
	if err != nil {
		return nil, err
	}
	if err := RejectNullObjectMembers(raw, baseErr); err != nil {
		return nil, err
	}
	return raw, nil
}

func RejectNullObjectMembers(raw jsontext.Value, baseErr error) error {
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	if d.PeekKind() == 'n' {
		return baseErr
	}
	if d.PeekKind() != '{' {
		return nil
	}
	if _, err := d.ReadToken(); err != nil {
		return err
	}
	for d.PeekKind() != '}' {
		if _, err := d.ReadToken(); err != nil {
			return err
		}
		if d.PeekKind() == 'n' {
			return baseErr
		}
		if err := d.SkipValue(); err != nil {
			return err
		}
	}
	return nil
}

func HasValidParamWireShape[M any](w ParamWire[M]) bool {
	return countParamPayloadFields(w) == 1 && (w.Kind == "float64" || w.Prec == nil)
}

func countParamPayloadFields[M any](w ParamWire[M]) int {
	n := 0
	for _, set := range []bool{
		w.Str != nil, w.Int64 != nil, w.Uint64 != nil,
		w.Float64 != nil, w.Bool != nil, w.Duration != nil, w.Message != nil,
	} {
		if set {
			n++
		}
	}
	return n
}

func FormatDurationNanos(nanos int64) string {
	return time.Duration(nanos).String()
}

func ParseDurationNanos(raw string) (int64, error) {
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, err
	}
	return int64(d), nil
}

func FindDuplicateKey[T any](items []T, keyOf func(T) (string, bool)) (string, bool) {
	for i := range items {
		ki, ok := keyOf(items[i])
		if !ok {
			continue
		}
		for j := range i {
			if kj, okj := keyOf(items[j]); okj && kj == ki {
				return ki, true
			}
		}
	}
	return "", false
}
