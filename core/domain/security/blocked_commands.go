package security

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"slices"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const blockedCommandMatcherDomainTag = "xops.security.blocked_command_matcher.v1"

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type BlockedCommandMatcher struct {
	patterns []string
	valid    bool
}

func EmptyBlockedCommandMatcher() BlockedCommandMatcher {
	return BlockedCommandMatcher{valid: true}
}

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

func (m BlockedCommandMatcher) IsValid() bool { return m.valid }

func (m BlockedCommandMatcher) IsZero() bool { return !m.IsValid() }

func (m BlockedCommandMatcher) Len() int {
	if !m.IsValid() {
		return 0
	}
	return len(m.patterns)
}

func (m BlockedCommandMatcher) Patterns() []string {
	if !m.IsValid() || len(m.patterns) == 0 {
		return nil
	}
	return slices.Clone(m.patterns)
}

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
		if matchValidatedGlobRunes(pat, rs) {
			return true
		}
	}
	return false
}

func (m BlockedCommandMatcher) Equal(other BlockedCommandMatcher) bool {
	return m.IsValid() && other.IsValid() && slices.Equal(m.patterns, other.patterns)
}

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

func (m BlockedCommandMatcher) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !m.valid {
		return ErrInvalidGlob
	}
	enc := newCanonicalEncoder(w)
	enc.writeString(blockedCommandMatcherDomainTag)
	enc.writeStrings(m.patterns)
	return enc.Err()
}

func (m BlockedCommandMatcher) Digest() (Digest, error) { return digestCanonical(m.WriteCanonical) }

func (m BlockedCommandMatcher) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !m.IsValid() {
		return ErrInvalidGlob
	}
	patterns := m.patterns
	if patterns == nil {
		patterns = []string{}
	}
	return jsonv2.MarshalEncode(enc, patterns)
}

func (m *BlockedCommandMatcher) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(m, dec, ErrInvalidGlob, NewBlockedCommandMatcher)
}
