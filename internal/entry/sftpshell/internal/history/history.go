package history

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const DefaultMaxLines = 500

type Ring struct {
	maxLines int
	lines    []string
	pending  []string
}

func New(maxLines int, initial []string) *Ring {
	if maxLines <= 0 {
		maxLines = DefaultMaxLines
	}
	r := &Ring{
		maxLines: maxLines,
		lines:    make([]string, 0, min(len(initial), maxLines)),
	}
	for _, raw := range initial {
		r.Add(raw)
	}
	return r
}

func (r *Ring) Add(raw string) {
	if r == nil {
		return
	}
	clean, ok := normalizeEntry(raw)
	if !ok {
		return
	}
	r.lines = appendDedupBounded(r.lines, clean, r.maxLines)
}

func normalizeEntry(raw string) (string, bool) {
	if len(raw) == 0 || raw[0] == ' ' || raw[0] == '\t' {
		return "", false
	}
	clean := sanitizeLine(raw)
	if len(clean) == 0 || clean[0] == ' ' || clean[0] == '\t' || strings.TrimSpace(clean) == "" {
		return "", false
	}
	return clean, true
}

func appendDedupBounded(dst []string, clean string, maxLines int) []string {
	if idx := slices.Index(dst, clean); idx >= 0 {
		dst = slices.Delete(dst, idx, idx+1)
	}
	dst = append(dst, clean)
	if maxLines > 0 && len(dst) > maxLines {
		excess := len(dst) - maxLines
		dst = slices.Clone(dst[excess:])
	}
	return dst
}

func (r *Ring) Len() int {
	if r == nil {
		return 0
	}
	return len(r.lines)
}

func (r *Ring) MaxLines() int {
	if r == nil {
		return 0
	}
	return r.maxLines
}

func (r *Ring) At(idx int) (string, bool) {
	if r == nil || idx < 0 || idx >= len(r.lines) {
		return "", false
	}
	return r.lines[idx], true
}

func (r *Ring) Lines() []string {
	if r == nil || len(r.lines) == 0 {
		return nil
	}
	return slices.Clone(r.lines)
}

func (r *Ring) SearchReverse(query string, startIdx int) (int, string, bool) {
	return r.searchBackward(startIdx, func(entry string) bool {
		return query == "" || strings.Contains(entry, query)
	})
}

func (r *Ring) SearchPrefixReverse(prefix string, startIdx int) (int, string, bool) {
	return r.searchBackward(startIdx, func(entry string) bool {
		return strings.HasPrefix(entry, prefix)
	})
}

func (r *Ring) SearchPrefixForward(prefix string, startIdx int) (int, string, bool) {
	if r == nil || len(r.lines) == 0 {
		return -1, "", false
	}
	if startIdx < 0 {
		startIdx = 0
	}
	for i := startIdx; i < len(r.lines); i++ {
		if strings.HasPrefix(r.lines[i], prefix) {
			return i, r.lines[i], true
		}
	}
	return -1, "", false
}

func (r *Ring) searchBackward(startIdx int, match func(string) bool) (int, string, bool) {
	if r == nil || len(r.lines) == 0 {
		return -1, "", false
	}
	if startIdx >= len(r.lines) {
		startIdx = len(r.lines) - 1
	}
	for i := startIdx; i >= 0; i-- {
		if match(r.lines[i]) {
			return i, r.lines[i], true
		}
	}
	return -1, "", false
}

func sanitizeLine(raw string) string {
	replaced := strings.ReplaceAll(strings.ReplaceAll(raw, "\r", ""), "\n", " ")
	var b strings.Builder
	b.Grow(len(replaced))
	for i := 0; i < len(replaced); {
		r, sz := utf8.DecodeRuneInString(replaced[i:])
		if r == utf8.RuneError && sz == 1 {
			i++
			continue
		}
		if r == 0x1b {
			i += skipHistory7BitEsc(replaced[i:])
			continue
		}
		if r >= 0x80 && r <= 0x9f {
			i += skipHistory8BitC1(replaced[i:], r, sz)
			continue
		}
		if isUnsafeHistoryRune(r) {
			i += sz
			continue
		}
		b.WriteRune(r)
		i += sz
	}
	return strings.TrimRight(b.String(), " \t")
}

func isUnsafeHistoryRune(r rune) bool {
	if r <= 0x1f || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	if r == '\u2028' || r == '\u2029' {
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

func skipHistory7BitEsc(s string) int {
	if len(s) < 2 {
		return len(s)
	}
	switch s[1] {
	case '[':
		return skipHistoryCSI(s, 2)
	case ']':
		return skipHistoryST(s, 2, true)
	case 'P', 'X', '^', '_':
		return skipHistoryST(s, 2, false)
	default:
		i := 1
		for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2f {
			i++
		}
		if i < len(s) {
			return i + 1
		}
		return len(s)
	}
}

func skipHistory8BitC1(s string, r rune, sz int) int {
	switch r {
	case 0x9b:
		return skipHistoryCSI(s, sz)
	case 0x9d:
		return skipHistoryST(s, sz, true)
	case 0x90, 0x98, 0x9e, 0x9f:
		return skipHistoryST(s, sz, false)
	default:
		return sz
	}
}

func skipHistoryCSI(s string, start int) int {
	for i := start; i < len(s); i++ {
		if s[i] >= 0x40 && s[i] <= 0x7e {
			return i + 1
		}
		if s[i] < 0x20 || s[i] > 0x3f {
			return i
		}
	}
	return len(s)
}

func skipHistoryST(s string, start int, allowBEL bool) int {
	for i := start; i < len(s); {
		if allowBEL && s[i] == 0x07 {
			return i + 1
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
			return i + 2
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r == 0x9c {
			return i + sz
		}
		i += sz
	}
	return len(s)
}
