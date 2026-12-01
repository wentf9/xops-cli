package tuiview

import (
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

// SanitizeLogLine 清除不可信远端日志与指标文本中的全部 7-bit/8-bit ANSI 转义序列、C0/DEL/C1 控制符、
// Unicode Cf/Bidi 及非法 UTF-8 字节（委托至 tuiform.SanitizeLogLine，与 FilterLogs 保持严格一致）。
func SanitizeLogLine(raw string) string {
	return tuiform.SanitizeLogLine(raw)
}

// HighlightLogLine 对已完成 ANSI 净化的日志行按大小写不敏感子串高亮全部命中片段。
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

// MatchingLogIndices 返回日志切片中命中大小写不敏感关键词（正文或节点 ID）的全部行下标。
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
