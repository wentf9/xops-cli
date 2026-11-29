package optval

import (
	"encoding/json/jsontext"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

// EnvFilter 表示 OpenSSH SendEnv 模式列表及 -PATTERN 减法语义的结合律幺半群。
// 正规形式 (clear, added) 在 Compose(higher, lower) 下先应用 lower 再应用 higher，满足结合律与单位元律。
//
//xops:opaque
//xops:failclosed
type EnvFilter struct {
	clear, added []string
}

// UnsetEnvFilter 返回单位元（零值）。
func UnsetEnvFilter() EnvFilter { return EnvFilter{} }

// ParseEnvFilter 解析空白分隔的一条或多条 SendEnv 模式（支持 PATTERN 与 -PATTERN）。
func ParseEnvFilter(raw string) (EnvFilter, error) {
	fields := strings.Fields(raw)
	if optparse.HasForbiddenControlChar(raw) || len(fields) == 0 {
		return EnvFilter{}, domi18n.EF(ErrInvalidEnvFilter, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "send_env"))
	}
	return ParseEnvFilterTokens(fields)
}

// ParseEnvFilterTokens 按序应用 SendEnv 令牌序列构造规范 EnvFilter。
func ParseEnvFilterTokens(tokens []string) (EnvFilter, error) {
	clearSet, added, err := optparse.ParseEnvFilterTokensRaw(tokens, ErrInvalidEnvFilter)
	if err != nil {
		return EnvFilter{}, err
	}
	return EnvFilter{clearSet, added}, nil
}

// EnvFilter 只读访问器、深拷贝、折叠、匹配与筛选方法。
func (f EnvFilter) IsUnset() bool           { return len(f.clear) == 0 && len(f.added) == 0 }
func (f EnvFilter) IsZero() bool            { return f.IsUnset() }
func (f EnvFilter) Patterns() []string      { return slices.Clone(f.added) }
func (f EnvFilter) ClearPatterns() []string { return slices.Clone(f.clear) }
func (f EnvFilter) Equal(o EnvFilter) bool {
	return slices.Equal(f.clear, o.clear) && slices.Equal(f.added, o.added)
}
func (f EnvFilter) Clone() EnvFilter { return EnvFilter{slices.Clone(f.clear), slices.Clone(f.added)} }
func FoldEnvFilters(layers ...EnvFilter) EnvFilter {
	return optparse.FoldMonoid(UnsetEnvFilter(), EnvFilter.Compose, layers)
}
func (f EnvFilter) Match(envName string) bool {
	return optparse.IsValidEnvName(envName) && len(f.added) > 0 && optparse.MatchesAnyWildcard(envName, f.added)
}
func (f EnvFilter) FilterNames(names []string) []string {
	return optparse.NilIfEmpty(slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !f.Match(n) }))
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

// Compose 执行高优先级 f 覆合低优先级 lower 的幺半群运算（先 lower 后 f）。
func (f EnvFilter) Compose(lower EnvFilter) EnvFilter {
	if f.IsUnset() {
		return lower.Clone()
	}
	if lower.IsUnset() {
		return f.Clone()
	}
	return EnvFilter{
		optparse.NilIfEmpty(optparse.UnionSortedStrings(lower.clear, f.clear)),
		optparse.NilIfEmpty(optparse.AppendUniqueStrings(optparse.FilterOutMatchedPatterns(lower.added, f.clear), f.added)),
	}
}

// MarshalJSONTo 与 UnmarshalJSONFrom 实现 EnvFilter 的 json/v2 确定性编解码。
func (f EnvFilter) MarshalJSONTo(e *jsontext.Encoder) error {
	return mNull(e, f.IsUnset(), true, ErrInvalidEnvFilter, optparse.EnvFilterWire{Clear: f.clear, Added: f.added})
}
func (f *EnvFilter) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unJSON(f, d, UnsetEnvFilter, decEnvFilterWire)
}
func decEnvFilterWire(w optparse.EnvFilterWire) (EnvFilter, error) {
	clearSet, added, err := optparse.DecodeEnvFilterLists(w.Clear, w.Added, ErrInvalidEnvFilter)
	return pickIf(err == nil, EnvFilter{clearSet, added}, UnsetEnvFilter()), err
}
