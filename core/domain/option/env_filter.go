package option

import (
	"encoding/json/jsontext"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// EnvFilter models SendEnv patterns and -PATTERN subtraction as an associative monoid: Compose(higher, lower) applies lower then higher.
//
//xops:opaque
//xops:failclosed
type EnvFilter struct {
	clear, added []string
}

func UnsetEnvFilter() EnvFilter { return EnvFilter{} }

func ParseEnvFilter(raw string) (EnvFilter, error) {
	fields := strings.Fields(raw)
	if hasForbiddenControlChar(raw) || len(fields) == 0 {
		return EnvFilter{}, domi18n.EF(ErrInvalidEnvFilter, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "send_env"))
	}
	return ParseEnvFilterTokens(fields)
}

func ParseEnvFilterTokens(tokens []string) (EnvFilter, error) {
	clearSet, added, err := parseEnvFilterTokensRaw(tokens, ErrInvalidEnvFilter)
	if err != nil {
		return EnvFilter{}, err
	}
	return EnvFilter{clearSet, added}, nil
}

func (f EnvFilter) IsUnset() bool           { return len(f.clear) == 0 && len(f.added) == 0 }
func (f EnvFilter) IsZero() bool            { return f.IsUnset() }
func (f EnvFilter) Patterns() []string      { return slices.Clone(f.added) }
func (f EnvFilter) ClearPatterns() []string { return slices.Clone(f.clear) }
func (f EnvFilter) Equal(o EnvFilter) bool {
	return slices.Equal(f.clear, o.clear) && slices.Equal(f.added, o.added)
}
func (f EnvFilter) Clone() EnvFilter { return EnvFilter{slices.Clone(f.clear), slices.Clone(f.added)} }
func FoldEnvFilters(layers ...EnvFilter) EnvFilter {
	return foldMonoid(UnsetEnvFilter(), EnvFilter.Compose, layers)
}
func (f EnvFilter) Match(envName string) bool {
	return isValidEnvName(envName) && len(f.added) > 0 && matchesAnyWildcard(envName, f.added)
}
func (f EnvFilter) FilterNames(names []string) []string {
	return nilIfEmpty(slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !f.Match(n) }))
}
func (f EnvFilter) FilterSorted(env map[string]string) []string {
	var keys []string
	for k := range env {
		if f.Match(k) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}
func (f EnvFilter) Filter(env map[string]string) map[string]string {
	keys := f.FilterSorted(env)
	if len(keys) == 0 {
		return nil
	}
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		out[k] = env[k]
	}
	return out
}

func (f EnvFilter) Compose(lower EnvFilter) EnvFilter {
	if f.IsUnset() {
		return lower.Clone()
	}
	if lower.IsUnset() {
		return f.Clone()
	}
	return EnvFilter{
		nilIfEmpty(unionSortedStrings(lower.clear, f.clear)),
		nilIfEmpty(appendUniqueStrings(filterOutMatchedPatterns(lower.added, f.clear), f.added)),
	}
}

func (f EnvFilter) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, f.IsUnset(), true, ErrInvalidEnvFilter, envFilterWire{Clear: f.clear, Added: f.added})
}
func (f *EnvFilter) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(f, d, UnsetEnvFilter, decEnvFilterWire)
}
func decEnvFilterWire(w envFilterWire) (EnvFilter, error) {
	clearSet, added, err := decodeEnvFilterLists(w.Clear, w.Added, ErrInvalidEnvFilter)
	if err != nil {
		return UnsetEnvFilter(), err
	}
	return EnvFilter{clearSet, added}, nil
}
