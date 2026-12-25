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
	ops []envFilterOp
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
	ops, err := parseEnvFilterTokensRaw(tokens, ErrInvalidEnvFilter)
	if err != nil {
		return EnvFilter{}, err
	}
	return EnvFilter{ops}, nil
}

func (f EnvFilter) IsUnset() bool { return len(f.ops) == 0 }
func (f EnvFilter) IsZero() bool  { return f.IsUnset() }
func (f EnvFilter) Patterns() []string {
	var out []string
	for _, op := range f.ops {
		if !op.negate {
			out = append(out, op.pattern)
		}
	}
	return nilIfEmpty(out)
}
func (f EnvFilter) ClearPatterns() []string {
	var out []string
	for _, op := range f.ops {
		if op.negate {
			out = appendUniqueStrings(out, []string{op.pattern})
		}
	}
	slices.Sort(out)
	return nilIfEmpty(out)
}
func (f EnvFilter) Tokens() []string {
	if len(f.ops) == 0 {
		return nil
	}
	out := make([]string, len(f.ops))
	for i, op := range f.ops {
		if op.negate {
			out[i] = "-" + op.pattern
		} else {
			out[i] = op.pattern
		}
	}
	return out
}
func (f EnvFilter) Equal(o EnvFilter) bool { return slices.Equal(f.ops, o.ops) }
func (f EnvFilter) Clone() EnvFilter       { return EnvFilter{slices.Clone(f.ops)} }
func FoldEnvFilters(layers ...EnvFilter) EnvFilter {
	return foldMonoid(UnsetEnvFilter(), EnvFilter.Compose, layers)
}
func (f EnvFilter) Match(envName string) bool {
	if !isValidEnvName(envName) || len(f.ops) == 0 {
		return false
	}
	for i := len(f.ops) - 1; i >= 0; i-- {
		if matchASCIIWildcard(envName, f.ops[i].pattern) {
			return !f.ops[i].negate
		}
	}
	return false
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
	combined := make([]envFilterOp, 0, len(lower.ops)+len(f.ops))
	combined = append(combined, lower.ops...)
	combined = append(combined, f.ops...)
	return EnvFilter{normalizeEnvFilterOps(combined)}
}

func (f EnvFilter) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, f.IsUnset(), true, ErrInvalidEnvFilter, envFilterWire{Rules: f.Tokens()})
}
func (f *EnvFilter) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(f, d, UnsetEnvFilter, decEnvFilterWire)
}
func decEnvFilterWire(w envFilterWire) (EnvFilter, error) {
	ops, err := decodeEnvFilterWire(w, ErrInvalidEnvFilter)
	if err != nil {
		return UnsetEnvFilter(), err
	}
	return EnvFilter{ops}, nil
}
