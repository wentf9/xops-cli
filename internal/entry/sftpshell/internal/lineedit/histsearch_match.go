package lineedit

import (
	"slices"
	"strings"
	"unicode"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
)

type histSearchSpan struct {
	Start int
	End   int
}

type histSearchCandidate struct {
	HistIdx  int
	EntryNum int
	Text     string
	Spans    []histSearchSpan
}

func filterHistSearch(lines []string, query string) []histSearchCandidate {
	if len(lines) == 0 {
		return nil
	}
	cleanQuery := termkit.SanitizeDisplay(query)
	if cleanQuery == "" {
		return collectAllReverse(lines)
	}
	caseSensitive := hasUpperRune(cleanQuery)
	tokens := buildQueryTokens(cleanQuery, caseSensitive)
	if len(tokens) == 0 {
		return collectAllReverse(lines)
	}

	out := make([]histSearchCandidate, 0, min(len(lines), 32))
	for i := len(lines) - 1; i >= 0; i-- {
		text := termkit.SanitizeDisplay(lines[i])
		runes := []rune(text)
		spans, ok := matchAllTokens(runes, tokens, caseSensitive)
		if !ok {
			continue
		}
		out = append(out, histSearchCandidate{
			HistIdx:  i,
			EntryNum: i + 1,
			Text:     text,
			Spans:    spans,
		})
	}
	return out
}

func collectAllReverse(lines []string) []histSearchCandidate {
	out := make([]histSearchCandidate, 0, len(lines))
	for i := len(lines) - 1; i >= 0; i-- {
		out = append(out, histSearchCandidate{
			HistIdx:  i,
			EntryNum: i + 1,
			Text:     termkit.SanitizeDisplay(lines[i]),
		})
	}
	return out
}

func hasUpperRune(s string) bool {
	for _, r := range s {
		if unicode.IsUpper(r) {
			return true
		}
	}
	return false
}

func buildQueryTokens(cleanQuery string, caseSensitive bool) [][]rune {
	fields := strings.Fields(cleanQuery)
	if len(fields) >= 2 {
		out := make([][]rune, 0, len(fields))
		for _, f := range fields {
			out = append(out, foldRunes([]rune(f), caseSensitive))
		}
		return out
	}
	return [][]rune{foldRunes([]rune(cleanQuery), caseSensitive)}
}

func foldRunes(rs []rune, caseSensitive bool) []rune {
	if caseSensitive {
		return rs
	}
	out := make([]rune, len(rs))
	for i, r := range rs {
		out[i] = unicode.ToLower(r)
	}
	return out
}

func matchAllTokens(runes []rune, tokens [][]rune, caseSensitive bool) ([]histSearchSpan, bool) {
	folded := foldRunes(runes, caseSensitive)
	var spans []histSearchSpan
	for _, tok := range tokens {
		found := findTokenSpans(folded, tok)
		if len(found) == 0 {
			return nil, false
		}
		spans = append(spans, found...)
	}
	return normalizeSpans(runes, spans), true
}

func findTokenSpans(haystack, needle []rune) []histSearchSpan {
	nLen := len(needle)
	if nLen == 0 || nLen > len(haystack) {
		return nil
	}
	var out []histSearchSpan
	for i := 0; i+nLen <= len(haystack); {
		if slices.Equal(haystack[i:i+nLen], needle) {
			out = append(out, histSearchSpan{Start: i, End: i + nLen})
			i += nLen
			continue
		}
		i++
	}
	return out
}

func normalizeSpans(runes []rune, spans []histSearchSpan) []histSearchSpan {
	if len(spans) == 0 {
		return nil
	}
	aligned := make([]histSearchSpan, 0, len(spans))
	for _, sp := range spans {
		s := termkit.AlignClusterStart(runes, sp.Start)
		e := alignClusterEnd(runes, sp.End)
		if s < e {
			aligned = append(aligned, histSearchSpan{Start: s, End: e})
		}
	}
	if len(aligned) == 0 {
		return nil
	}
	slices.SortFunc(aligned, func(a, b histSearchSpan) int {
		if a.Start != b.Start {
			return a.Start - b.Start
		}
		return a.End - b.End
	})
	merged := aligned[:1]
	for _, sp := range aligned[1:] {
		last := &merged[len(merged)-1]
		if sp.Start <= last.End {
			if sp.End > last.End {
				last.End = sp.End
			}
			continue
		}
		merged = append(merged, sp)
	}
	return merged
}

func alignClusterEnd(runes []rune, pos int) int {
	if pos <= 0 {
		return 0
	}
	if pos >= len(runes) {
		return len(runes)
	}
	if start := termkit.AlignClusterStart(runes, pos); start != pos {
		return termkit.NextCluster(runes, start)
	}
	return pos
}
