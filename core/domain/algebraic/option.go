package algebraic

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
)

var (
	_ jsonv2.MarshalerTo     = Option[int]{}
	_ jsonv2.UnmarshalerFrom = (*Option[int])(nil)
)

// Option distinguishes unset (None) from explicit zero values in struct fields; do not use in place of (T, bool)/(T, error) returns.
//
//xops:opaque
//xops:failclosed
type Option[T any] struct {
	value T
	valid bool
}

func Some[T any](value T) Option[T] {
	return Option[T]{
		value: value,
		valid: true,
	}
}

func None[T any]() Option[T] {
	return Option[T]{}
}

func OptionFromPtr[T any](p *T) Option[T] {
	if p == nil {
		return None[T]()
	}
	return Some(*p)
}

func (o Option[T]) IsSome() bool {
	return o.valid
}

func (o Option[T]) IsNone() bool {
	return !o.valid
}

// IsZero hooks encoding/json/v2 omitzero so None is omitted while Some(zero) is preserved.
func (o Option[T]) IsZero() bool {
	return !o.valid
}

func (o Option[T]) Get() (T, bool) {
	if !o.valid {
		var zero T
		return zero, false
	}
	return o.value, true
}

func (o Option[T]) OrElse(fallback T) T {
	if !o.valid {
		return fallback
	}
	return o.value
}

func (o Option[T]) Or(other Option[T]) Option[T] {
	if o.valid {
		return o
	}
	return other
}

func EqualOption[T comparable](a, b Option[T]) bool {
	if a.valid != b.valid {
		return false
	}
	if !a.valid {
		return true
	}
	return a.value == b.value
}

func (o Option[T]) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !o.valid {
		return enc.WriteToken(jsontext.Null)
	}
	return jsonv2.MarshalEncode(enc, o.value)
}

func (o *Option[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if o == nil {
		return ErrNilReceiver
	}
	if dec.PeekKind() == 'n' {
		if _, err := dec.ReadToken(); err != nil {
			*o = None[T]()
			return err
		}
		*o = None[T]()
		return nil
	}
	var v T
	if err := jsonv2.UnmarshalDecode(dec, &v); err != nil {
		*o = None[T]()
		return err
	}
	*o = Some(v)
	return nil
}
