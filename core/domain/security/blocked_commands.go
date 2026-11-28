package security

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"slices"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security/internal/secutil"
)

const blockedCommandMatcherDomainTag = "xops.security.blocked_command_matcher.v1"

// BlockedCommandMatcher 表示不可变、按字典序规范排序并去重的命令黑名单 UTF-8 Glob 匹配器（ADR-018）。
//
// 核心不变量：
//   - 严格复用 security.ValidateGlob / security.MatchGlob 的 OS 无关 UTF-8 码点引擎（绝不使用 RE2），
//     保留 "*.sh"、"curl*" 等旧版黑名单模式精确语义；
//   - 零值恒无效并严格失败关闭（IsValid() == false 且 Matches 恒返回 true 视作阻断），
//     空黑名单须经 EmptyBlockedCommandMatcher 显式构造；
//   - 经 //xops:canonicalhash 由 xopsvet/digestcover 校验 WriteCanonical 全字段覆盖（零 reflect），
//     供 gate.computePolicyDigest 密码学锚定以防策略收紧后旧审批信封重放。
//
//xops:opaque
//xops:failclosed
//xops:canonicalhash
type BlockedCommandMatcher struct {
	patterns []string
	valid    bool
}

// EmptyBlockedCommandMatcher 返回显式为空且有效的命令黑名单匹配器（Join 运算单位元）。
func EmptyBlockedCommandMatcher() BlockedCommandMatcher {
	return BlockedCommandMatcher{valid: true}
}

// NewBlockedCommandMatcher 校验全部 UTF-8 Glob 模式并按字典序规范排序去重，构造不可变 BlockedCommandMatcher。
// 任意非法模式（空串、非法 UTF-8、控制/Bidi 字符或未闭合字符类）均在构造期严格失败关闭返回包装 ErrInvalidGlob 的错误。
func NewBlockedCommandMatcher(patterns []string) (BlockedCommandMatcher, error) {
	if len(patterns) == 0 {
		return EmptyBlockedCommandMatcher(), nil
	}
	out := make([]string, len(patterns))
	for i, pat := range patterns {
		if err := ValidateGlob(pat); err != nil {
			return BlockedCommandMatcher{}, domi18n.WrapSentinel(ErrInvalidGlob, domi18n.Wrap(err, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "blocked_patterns"), domi18n.Int("index", i)))
		}
		out[i] = pat
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return BlockedCommandMatcher{patterns: out, valid: true}, nil
}

// IsValid 报告匹配器是否已通过构造器有效初始化。
func (m BlockedCommandMatcher) IsValid() bool { return m.valid }

// IsZero 报告匹配器是否为无效零值。
func (m BlockedCommandMatcher) IsZero() bool { return !m.IsValid() }

// Len 返回已规范去重后的黑名单模式条数；无效零值返回 0。
func (m BlockedCommandMatcher) Len() int { return pickIf(m.IsValid(), len(m.patterns), 0) }

// Patterns 返回按字典序排列的黑名单模式防御性拷贝；无效零值或空匹配器返回 nil。
func (m BlockedCommandMatcher) Patterns() []string {
	if !m.IsValid() || len(m.patterns) == 0 {
		return nil
	}
	return slices.Clone(m.patterns)
}

// Matches 判定命令文本 text 是否命中任一黑名单 UTF-8 Glob 模式。
// 失败关闭语义：未初始化零值恒返回 true（视作阻断）；当存在活跃黑名单模式且 text 含非法 UTF-8 时同样返回 true 防止编码绕过。
func (m BlockedCommandMatcher) Matches(text string) bool {
	if !m.IsValid() {
		return true
	}
	if len(m.patterns) == 0 {
		return false
	}
	if !utf8.ValidString(text) {
		return true
	}
	rs := []rune(text)
	for _, pat := range m.patterns {
		if secutil.MatchValidatedGlobRunes(pat, rs) {
			return true
		}
	}
	return false
}

// Equal 比较两个 BlockedCommandMatcher 是否均有效且规范模式集完全一致（零值永不相等）。
func (m BlockedCommandMatcher) Equal(other BlockedCommandMatcher) bool {
	return m.IsValid() && other.IsValid() && slices.Equal(m.patterns, other.patterns)
}

// Join 按集合并半格单调收紧合并两个黑名单匹配器；任一侧无效返回零值，满足交换/结合/幂等律。
func (m BlockedCommandMatcher) Join(other BlockedCommandMatcher) BlockedCommandMatcher {
	if !m.IsValid() || !other.IsValid() {
		return BlockedCommandMatcher{}
	}
	if len(m.patterns) == 0 {
		return BlockedCommandMatcher{patterns: slices.Clone(other.patterns), valid: true}
	}
	if len(other.patterns) == 0 {
		return BlockedCommandMatcher{patterns: slices.Clone(m.patterns), valid: true}
	}
	merged := append(slices.Clone(m.patterns), other.patterns...)
	slices.Sort(merged)
	merged = slices.Compact(merged)
	return BlockedCommandMatcher{patterns: merged, valid: true}
}

// WriteCanonical 以零反射、长度前缀与域分离方式将 BlockedCommandMatcher 全部字段写入 w（受 digestcover 校验）。
func (m BlockedCommandMatcher) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !m.valid {
		return ErrInvalidGlob
	}
	enc := newCanonicalEncoder(w)
	enc.WriteString(blockedCommandMatcherDomainTag)
	enc.WriteStrings(m.patterns)
	return enc.Err()
}

// Digest 计算并返回 BlockedCommandMatcher 的确定性 SHA-256 规范摘要。
func (m BlockedCommandMatcher) Digest() (Digest, error) { return digestCanonical(m.WriteCanonical) }

// MarshalJSONTo 实现 encoding/json/v2.MarshalerTo（值接收者），以规范排序数组编码；零值失败关闭。
func (m BlockedCommandMatcher) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !m.IsValid() {
		return ErrInvalidGlob
	}
	return jsonv2.MarshalEncode(enc, pickIf(m.patterns != nil, m.patterns, []string{}))
}

// UnmarshalJSONFrom 实现 encoding/json/v2.UnmarshalerFrom；对 JSON null 或非法模式失败关闭并重置零值。
func (m *BlockedCommandMatcher) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(m, dec, ErrInvalidGlob, NewBlockedCommandMatcher)
}
