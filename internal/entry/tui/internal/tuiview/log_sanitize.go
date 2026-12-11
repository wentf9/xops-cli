package tuiview

import (
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

func SanitizeLogLine(raw string) string {
	return tuiform.SanitizeLogLine(raw)
}

func HighlightLogLine(sanitized, query string, hl lipgloss.Style) string {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" || sanitized == "" {
		return sanitized
	}
	lower := strings.ToLower(sanitized)
	if len(lower) != len(sanitized) {
		return highlightByRunes(sanitized, q, hl)
	}
	var b strings.Builder
	pos := 0
	for {
		idx := strings.Index(lower[pos:], q)
		if idx < 0 {
			b.WriteString(sanitized[pos:])
			break
		}
		start := pos + idx
		end := start + len(q)
		b.WriteString(sanitized[pos:start])
		b.WriteString(hl.Render(sanitized[start:end]))
		pos = end
	}
	return b.String()
}

func highlightByRunes(sanitized, lowerQuery string, hl lipgloss.Style) string {
	origRunes := []rune(sanitized)
	lowerRunes := []rune(strings.ToLower(sanitized))
	qRunes := []rune(lowerQuery)
	if len(origRunes) != len(lowerRunes) || len(qRunes) == 0 {
		return sanitized
	}
	var b strings.Builder
	for i := 0; i < len(origRunes); {
		if matchesRunePrefix(lowerRunes[i:], qRunes) {
			b.WriteString(hl.Render(string(origRunes[i : i+len(qRunes)])))
			i += len(qRunes)
			continue
		}
		b.WriteRune(origRunes[i])
		i++
	}
	return b.String()
}

func matchesRunePrefix(haystack, needle []rune) bool {
	if len(haystack) < len(needle) {
		return false
	}
	for i := range needle {
		if haystack[i] != needle[i] {
			return false
		}
	}
	return true
}

func MatchingLogIndices(logs []engine.LogEntry, query string) []int {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil
	}
	var out []int
	for i, l := range logs {
		clean := SanitizeLogLine(l.Data)
		if strings.Contains(strings.ToLower(clean), q) || strings.Contains(strings.ToLower(l.NodeID), q) {
			out = append(out, i)
		}
	}
	return out
}
