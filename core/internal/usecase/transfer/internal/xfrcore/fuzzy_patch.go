package xfrcore

import (
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type TextEditOptions struct {
	ReplaceAll  bool
	FuzzyIndent bool
}

type textLine struct {
	body    string
	eol     string
	indent  string
	trimmed string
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

func commonNonEmptyIndent(lines []textLine) string {
	prefix := ""
	found := false
	for _, l := range lines {
		if l.trimmed == "" {
			continue
		}
		if !found {
			prefix, found = l.indent, true
			continue
		}
		prefix = commonBytePrefix(prefix, l.indent)
		if prefix == "" {
			return ""
		}
	}
	if !found && len(lines) > 0 {
		return lines[0].indent
	}
	return prefix
}

func commonBytePrefix(a, b string) string {
	n := min(len(a), len(b))
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	return a[:i]
}

func renderFuzzyReplacements(fileLines, patLines []textLine, newText string, matches []int) string {
	m := len(patLines)
	newLines := splitTextLines(newText)
	newBase := commonNonEmptyIndent(newLines)

	var out strings.Builder
	cursor := 0
	for _, start := range matches {
		writeRawLines(&out, fileLines[cursor:start])
		matchedBase := commonNonEmptyIndent(fileLines[start : start+m])
		defaultEOL := detectBlockEOL(fileLines[start:start+m], fileLines)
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

func detectBlockEOL(window, fileLines []textLine) string {
	for _, l := range window {
		if l.eol != "" {
			return l.eol
		}
	}
	for _, l := range fileLines {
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
			b.WriteString(defaultEOL)
		} else {
			b.WriteString(trailingEOL)
		}
	}
}

func stripBaseIndent(nl textLine, newBase string) string {
	if newBase == "" {
		return nl.body
	}
	if strings.HasPrefix(nl.body, newBase) {
		return nl.body[len(newBase):]
	}
	return nl.trimmed
}
