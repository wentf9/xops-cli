package algebraic

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"iter"
	"slices"
)

var (
	_ jsonv2.MarshalerTo     = NonEmpty[int]{}
	_ jsonv2.UnmarshalerFrom = (*NonEmpty[int])(nil)
)

//xops:opaque
//xops:failclosed
type NonEmpty[T any] struct {
	items []T
}

func NewNonEmpty[T any](head T, tail ...T) NonEmpty[T] {
	items := make([]T, 1+len(tail))
	items[0] = head
	copy(items[1:], tail)
	return NonEmpty[T]{items: items}
}

func NonEmptyFromSlice[T any](items []T) (NonEmpty[T], error) {
	if len(items) == 0 {
		return NonEmpty[T]{}, ErrEmptySlice
	}
	return NonEmpty[T]{items: slices.Clone(items)}, nil
}

func (n NonEmpty[T]) IsValid() bool {
	return len(n.items) > 0
}

func (n NonEmpty[T]) IsZero() bool {
	return len(n.items) == 0
}

func (n NonEmpty[T]) Len() int {
	return len(n.items)
}

func (n NonEmpty[T]) Head() (T, bool) {
	if len(n.items) == 0 {
		var zero T
		return zero, false
	}
	return n.items[0], true
}

func (n NonEmpty[T]) Tail() []T {
	if len(n.items) <= 1 {
		return nil
	}
	return slices.Clone(n.items[1:])
}

func (n NonEmpty[T]) At(index int) (T, bool) {
	if index < 0 || index >= len(n.items) {
		var zero T
		return zero, false
	}
	return n.items[index], true
}

func (n NonEmpty[T]) Slice() []T {
	if len(n.items) == 0 {
		return nil
	}
	return slices.Clone(n.items)
}

// All returns a custom iter.Seq[T] (not stdlib slices/maps); inside //xops:borrowed or SecretBox.Use scopes, use ForEach (//xops:syncclosure), Slice, or At.
func (n NonEmpty[T]) All() iter.Seq[T] {
	return func(yield func(T) bool) {
		for _, item := range n.items {
			if !yield(item) {
				return
			}
		}
	}
}

//xops:syncclosure
func (n NonEmpty[T]) ForEach(fn func(T) error) error {
	if len(n.items) == 0 {
		return ErrEmptySlice
	}
	if fn == nil {
		return ErrNilCallback
	}
	for _, item := range n.items {
		if err := fn(item); err != nil {
			return err
		}
	}
	return nil
}

func (n NonEmpty[T]) Append(elems ...T) NonEmpty[T] {
	if len(n.items) == 0 {
		return NonEmpty[T]{}
	}
	out := make([]T, len(n.items)+len(elems))
	copy(out, n.items)
	copy(out[len(n.items):], elems)
	return NonEmpty[T]{items: out}
}

func (n NonEmpty[T]) Concat(other NonEmpty[T]) NonEmpty[T] {
	if len(n.items) == 0 || len(other.items) == 0 {
		return NonEmpty[T]{}
	}
	out := make([]T, len(n.items)+len(other.items))
	copy(out, n.items)
	copy(out[len(n.items):], other.items)
	return NonEmpty[T]{items: out}
}

func EqualNonEmpty[T comparable](a, b NonEmpty[T]) bool {
	if len(a.items) == 0 || len(b.items) == 0 {
		return false
	}
	return slices.Equal(a.items, b.items)
}

func (n NonEmpty[T]) MarshalJSONTo(enc *jsontext.Encoder) error {
	if len(n.items) == 0 {
		return ErrEmptySlice
	}
	return jsonv2.MarshalEncode(enc, n.items)
}

func (n *NonEmpty[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if n == nil {
		return ErrNilReceiver
	}
	if dec.PeekKind() == 'n' {
		*n = NonEmpty[T]{}
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		return ErrEmptySlice
	}
	var items []T
	if err := jsonv2.UnmarshalDecode(dec, &items); err != nil {
		*n = NonEmpty[T]{}
		return err
	}
	if len(items) == 0 {
		*n = NonEmpty[T]{}
		return ErrEmptySlice
	}
	*n = NonEmpty[T]{items: items}
	return nil
}
