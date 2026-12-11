package yamlcodec

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

func ptrOf[T any](v T) *T { return &v }

func optPtr[T any](o algebraic.Option[T]) *T {
	if v, ok := o.Get(); ok {
		return &v
	}
	return nil
}

func optStr[T fmt.Stringer](o algebraic.Option[T]) string {
	if v, ok := o.Get(); ok {
		return v.String()
	}
	return ""
}

func parseOptional[T any](raw string, parse func(string) (T, error)) (algebraic.Option[T], error) {
	if raw == "" {
		return algebraic.None[T](), nil
	}
	v, err := parse(raw)
	if err != nil {
		return algebraic.None[T](), err
	}
	return algebraic.Some(v), nil
}

func encodeMapValues[T, V any](items []T, keyFn func(T) string, encFn func(T) (V, error)) (map[string]V, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]V, len(items))
	for _, it := range items {
		v, err := encFn(it)
		if err != nil {
			return nil, err
		}
		out[keyFn(it)] = v
	}
	return out, nil
}

func decodeSortedMap[V, T any](section string, m map[string]V, decFn func(string, V) (T, error)) ([]T, error) {
	keys := slices.Sorted(maps.Keys(m))
	out := make([]T, 0, len(keys))
	for _, k := range keys {
		item, err := decFn(k, m[k])
		if err != nil {
			return nil, i18n.Wrap(err, i18n.KeyHostYAMLSectionKey, i18n.Str("section", section), i18n.BoundStr("key", k))
		}
		out = append(out, item)
	}
	return out, nil
}

func mapSliceErr[S, D any](in []S, fn func(S) (D, error)) ([]D, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]D, len(in))
	for i, s := range in {
		v, err := fn(s)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func toStrings[T fmt.Stringer](in []T) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = v.String()
	}
	return out
}

func fieldMask(flags ...bool) uint8 {
	var m uint8
	for i, f := range flags {
		if f {
			m |= 1 << i
		}
	}
	return m
}

func wrapSectionError(section string, err error) error {
	return i18n.Wrap(err, i18n.KeyHostYAMLSection, i18n.Str("section", section))
}

func wrapSectionIndexError(section string, index int, err error) error {
	return i18n.Wrap(err, i18n.KeyHostYAMLSectionIndex, i18n.Str("section", section), i18n.Int("index", index))
}

func rejectTrailingYAMLDocs(dec *yaml.Decoder) error {
	var extra yaml.Node
	if err := dec.Decode(&extra); errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return i18n.WrapS(ports.ErrCorruptData, err, i18n.KeyHostYAMLMultipleDocs)
	}
	return i18n.EF(ports.ErrCorruptData, i18n.KeyHostYAMLMultipleDocs)
}
