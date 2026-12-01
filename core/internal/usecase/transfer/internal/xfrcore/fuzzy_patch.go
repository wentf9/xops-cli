package xfrcore

import (
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// TextEditOptions 封装远端原子补丁的可选匹配与替换策略（ADR-020）。
type TextEditOptions struct {
	ReplaceAll  bool // 是否替换全部命中位置
	FuzzyIndent bool // 是否启用忽略行首空白的模糊缩进匹配与基准缩进重排
}

type textLine struct {
	body    string // 不含行尾换行符的原始文本
	eol     string // "\r\n"、"\n" 或 ""
	indent  string // 行首空格与制表符前缀
	trimmed string // 去除行首空格与制表符后的正文
}

func splitTextLines(s string) []textLine {
	if s == "" {
		return nil
	}
	var out []textLine
	for len(s) > 0 {
		idx := strings.IndexByte(s, '\n')
		var body, eol string
		if idx < 0 {
			body, s = s, ""
		} else {
			if idx > 0 && s[idx-1] == '\r' {
				body, eol = s[:idx-1], "\r\n"
			} else {
				body, eol = s[:idx], "\n"
			}
			s = s[idx+1:]
		}
		indent, trimmed := splitLeadingIndent(body)
		out = append(out, textLine{body: body, eol: eol, indent: indent, trimmed: trimmed})
	}
	return out
}

func splitLeadingIndent(line string) (indent, trimmed string) {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return line[:i], line[i:]
}

func applyFuzzyIndentEdit(content string, ed TextEdit, editIdx int) (string, int, error) {
	fileLines := splitTextLines(content)
	patLines := splitTextLines(ed.OldText())
	if len(patLines) == 0 || len(fileLines) < len(patLines) {
		return "", 0, domi18n.WrapS(ErrPatchConflict, ErrPatchNoMatch, domi18n.KeyUCTransferPatchNoHitIdx, domi18n.Int("index", editIdx))
	}
	matches := findFuzzyMatches(fileLines, patLines, ed.ReplaceAll())
	if len(matches) == 0 {
		return "", 0, domi18n.WrapS(ErrPatchConflict, ErrPatchNoMatch, domi18n.KeyUCTransferPatchNoHitIdx, domi18n.Int("index", editIdx))
	}
	if !ed.ReplaceAll() && len(matches) >= 2 {
		return "", 0, domi18n.WrapS(
			ErrPatchConflict, ErrPatchAmbiguous,
			domi18n.KeyUCTransferPatchFuzzyMulti,
			domi18n.Int("index", editIdx),
			domi18n.Int("count", len(matches)),
			domi18n.BoundStr("lines", formatOneBasedLineNumbers(matches)),
		)
	}
	return renderFuzzyReplacements(fileLines, patLines, ed.NewText(), matches), len(matches), nil
}

func findFuzzyMatches(fileLines, patLines []textLine, nonOverlapping bool) []int {
	m := len(patLines)
	var matches []int
	for start := 0; start+m <= len(fileLines); {
		if fuzzyWindowMatches(fileLines[start:start+m], patLines) {
			matches = append(matches, start)
			if nonOverlapping {
				start += m
				continue
			}
		}
		start++
	}
	return matches
}

func fuzzyWindowMatches(window, pat []textLine) bool {
	for k := range pat {
		if window[k].trimmed != pat[k].trimmed {
			return false
		}
	}
	return true
}

func formatOneBasedLineNumbers(zeroBased []int) string {
	parts := make([]string, len(zeroBased))
	for i, idx := range zeroBased {
		parts[i] = strconv.Itoa(idx + 1)
	}
	return strings.Join(parts, ", ")
}

func firstNonEmptyIndent(lines []textLine) string {
	for _, l := range lines {
		if l.trimmed != "" {
			return l.indent
		}
	}
	if len(lines) > 0 {
		return lines[0].indent
	}
	return ""
}

func renderFuzzyReplacements(fileLines, patLines []textLine, newText string, matches []int) string {
	m := len(patLines)
	newLines := splitTextLines(newText)
	newBase := firstNonEmptyIndent(newLines)

	var out strings.Builder
	cursor := 0
	for _, start := range matches {
		writeRawLines(&out, fileLines[cursor:start])
		matchedBase := firstNonEmptyIndent(fileLines[start : start+m])
		defaultEOL := detectWindowEOL(fileLines[start : start+m])
		trailingEOL := fileLines[start+m-1].eol
		writeReindentedLines(&out, newLines, matchedBase, newBase, defaultEOL, trailingEOL)
		cursor = start + m
	}
	writeRawLines(&out, fileLines[cursor:])
	return out.String()
}

func writeRawLines(b *strings.Builder, lines []textLine) {
	for _, l := range lines {
		b.WriteString(l.body)
		b.WriteString(l.eol)
	}
}

func detectWindowEOL(window []textLine) string {
	for _, l := range window {
		if l.eol != "" {
			return l.eol
		}
	}
	return "\n"
}

func writeReindentedLines(b *strings.Builder, newLines []textLine, matchedBase, newBase, defaultEOL, trailingEOL string) {
	for i, nl := range newLines {
		if nl.trimmed != "" {
			b.WriteString(matchedBase)
			b.WriteString(stripBaseIndent(nl, newBase))
		}
		if i < len(newLines)-1 {
			if nl.eol != "" {
				b.WriteString(nl.eol)
			} else {
				b.WriteString(defaultEOL)
			}
		} else {
			b.WriteString(trailingEOL)
		}
	}
}

// stripBaseIndent 仅以 newText 自身基准缩进 newBase 计算每行相对缩进，避免 oldBase != newBase 时误剥内层缩进。
func stripBaseIndent(nl textLine, newBase string) string {
	if newBase == "" {
		return nl.body
	}
	if strings.HasPrefix(nl.body, newBase) {
		return nl.body[len(newBase):]
	}
	return nl.trimmed
}
