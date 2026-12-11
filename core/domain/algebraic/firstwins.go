package algebraic

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
)

var (
	_ jsonv2.MarshalerTo     = FirstWins[int]{}
	_ jsonv2.UnmarshalerFrom = (*FirstWins[int])(nil)
)

//xops:opaque
//xops:failclosed
type FirstWins[T any] struct {
	value T
	valid bool
}

func NewFirstWins[T any](value T) FirstWins[T] {
	return FirstWins[T]{
		value: value,
		valid: true,
	}
}

func UnsetFirstWins[T any]() FirstWins[T] {
	return FirstWins[T]{}
}

func FirstWinsFromOption[T any](opt Option[T]) FirstWins[T] {
	v, ok := opt.Get()
	if !ok {
		return UnsetFirstWins[T]()
	}
	return NewFirstWins(v)
}

func FoldFirstWins[T any](layers ...FirstWins[T]) FirstWins[T] {
	acc := UnsetFirstWins[T]()
	for _, layer := range layers {
		acc = acc.Combine(layer)
	}
	return acc
}

func (f FirstWins[T]) IsSet() bool {
	return f.valid
}

func (f FirstWins[T]) IsUnset() bool {
	return !f.valid
}

func (f FirstWins[T]) IsZero() bool {
	return !f.valid
}

func (f FirstWins[T]) Get() (T, bool) {
	if !f.valid {
		var zero T
		return zero, false
	}
	return f.value, true
}

func (f FirstWins[T]) OrElse(fallback T) T {
	if !f.valid {
		return fallback
	}
	return f.value
}

func (f FirstWins[T]) Combine(other FirstWins[T]) FirstWins[T] {
	if f.valid {
		return f
	}
	return other
}

func (f FirstWins[T]) ToOption() Option[T] {
	if !f.valid {
		return None[T]()
	}
	return Some(f.value)
}

func EqualFirstWins[T comparable](a, b FirstWins[T]) bool {
	if a.valid != b.valid {
		return false
	}
	if !a.valid {
		return true
	}
	return a.value == b.value
}

func (f FirstWins[T]) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !f.valid {
		return enc.WriteToken(jsontext.Null)
	}
	return jsonv2.MarshalEncode(enc, f.value)
}

func (f *FirstWins[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if f == nil {
		return ErrNilReceiver
	}
	if dec.PeekKind() == 'n' {
		if _, err := dec.ReadToken(); err != nil {
			*f = UnsetFirstWins[T]()
			return err
		}
		*f = UnsetFirstWins[T]()
		return nil
	}
	var v T
	if err := jsonv2.UnmarshalDecode(dec, &v); err != nil {
		*f = UnsetFirstWins[T]()
		return err
	}
	*f = NewFirstWins(v)
	return nil
}
