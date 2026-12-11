package lineedit

import (
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	prefixCols         = 2
	minTextColsWithNum = 8
	ellipsisStr        = "…"
)

type histSearchRenderStrings struct {
	PromptEmpty     string
	PromptWithQuery string
	MatchCount      string
	NoMatch         string
	EmptyHistory    string
	Footer          func(page, totalPages, count int) (full, medium, compact string)
}

func (s *histSearchState) RenderLines(cols, availRows int, st termstyle.Styler, tr histSearchRenderStrings) (below []string, cursorCol int) {
	if !s.Active || availRows <= 0 {
		return nil, 0
	}
	statusLine, qCol := s.renderStatusLine(cols, st, tr)
	lay := computeListLayout(availRows, len(s.Matches), s.Selected)
	if lay.listRows <= 0 || len(s.Matches) == 0 {
		return []string{statusLine}, qCol
	}

	start := lay.curPage * lay.pageSize
	end := min(start+lay.pageSize, len(s.Matches))
	numW := computePageNumWidth(s.Matches[start:end])

	lines := make([]string, 0, 1+(end-start)+1)
	lines = append(lines, statusLine)
	for i := start; i < end; i++ {
		lines = append(lines, formatCandidateRow(s.Matches[i], i == s.Selected, cols, numW, st))
	}
	if lay.showFooter && tr.Footer != nil {
		lines = append(lines, st.Muted(formatSearchFooter(cols, lay.curPage+1, lay.totalPages, len(s.Matches), tr.Footer)))
	}
	return lines, qCol
}

func (s *histSearchState) renderStatusLine(cols int, st termstyle.Styler, tr histSearchRenderStrings) (string, int) {
	maxW := safeLineCols(max(cols, 1))
	maxCursor := max(cols-1, 0)
	prefix := termkit.SanitizeDisplay(tr.PromptWithQuery)
	prefixW := termkit.StringWidth(prefix)
	if prefixW <= maxW {
		rem := maxW - prefixW
		if badge := s.selectStatusBadge(tr); badge != "" && rem > 0 {
			if rem == 1 {
				return prefix + " ", min(prefixW, maxCursor)
			}
			truncBadge := termkit.TruncateCols(badge, rem-1)
			if truncBadge != "" {
				return prefix + " " + st.Muted(truncBadge), min(prefixW, maxCursor)
			}
			return prefix + " ", min(prefixW, maxCursor)
		}
		return prefix, min(prefixW, maxCursor)
	}
	line := buildScrolledQueryLine(tr.PromptEmpty, s.Query, maxW)
	return line, min(termkit.StringWidth(line), maxCursor)
}

func (s *histSearchState) selectStatusBadge(tr histSearchRenderStrings) string {
	if s.Found() {
		return termkit.SanitizeDisplay(tr.MatchCount)
	}
	if s.HistoryEmpty && len(s.Query) == 0 && tr.EmptyHistory != "" {
		return termkit.SanitizeDisplay(tr.EmptyHistory)
	}
	return termkit.SanitizeDisplay(tr.NoMatch)
}

func buildScrolledQueryLine(promptEmpty string, query []rune, maxW int) string {
	prompt := termkit.SanitizeDisplay(promptEmpty)
	promptW := termkit.StringWidth(prompt)
	qRunes := []rune(termkit.SanitizeDisplay(string(query)))
	if len(qRunes) == 0 {
		return termkit.TruncateCols(prompt, maxW)
	}
	if promptW < maxW {
		return prompt + tailWithEllipsis(qRunes, maxW-promptW)
	}
	return tailWithEllipsis(qRunes, maxW)
}

func tailWithEllipsis(runes []rune, maxCols int) string {
	if maxCols <= 0 || len(runes) == 0 {
		return ""
	}
	if termkit.DisplayWidth(runes) <= maxCols {
		return string(runes)
	}
	if maxCols == 1 {
		start := scanBackwardClusters(runes, len(runes), 1)
		return string(runes[start:])
	}
	start := scanBackwardClusters(runes, len(runes), maxCols-1)
	return ellipsisStr + string(runes[start:])
}

func computePageNumWidth(page []histSearchCandidate) int {
	maxNum := 0
	for _, c := range page {
		if c.EntryNum > maxNum {
			maxNum = c.EntryNum
		}
	}
	if maxNum <= 0 {
		return 1
	}
	return len(strconv.Itoa(maxNum))
}

func formatCandidateRow(cand histSearchCandidate, selected bool, cols, numW int, st termstyle.Styler) string {
	maxW := safeLineCols(max(cols, 1))
	prefix := "  "
	if selected {
		prefix = "> "
	}
	if maxW <= prefixCols {
		cell := termkit.TruncateCols(prefix, maxW)
		if selected {
			return st.Highlight(cell)
		}
		return cell
	}

	numCol := buildNumberColumn(cand.EntryNum, numW, maxW)
	textBudget := maxW - prefixCols - len(numCol)
	runes := []rune(cand.Text)
	win := windowCandidate(runes, cand.Spans, textBudget)
	if !selected || !st.Enabled() {
		return prefix + numCol + renderWindowedPlainOrUnselected(win, selected, st)
	}
	return renderSelectedRowStyled(prefix+numCol, win, textBudget, st)
}

func buildNumberColumn(entryNum, numW, maxW int) string {
	gap := 2
	if maxW < prefixCols+numW+gap+minTextColsWithNum {
		gap = 1
	}
	if maxW < prefixCols+numW+gap+minTextColsWithNum {
		return ""
	}
	raw := strconv.Itoa(entryNum)
	pad := strings.Repeat(" ", max(numW-len(raw), 0))
	return pad + raw + strings.Repeat(" ", gap)
}

type textWindow struct {
	runes         []rune
	spans         []histSearchSpan
	leftEllipsis  bool
	rightEllipsis bool
}

func windowCandidate(runes []rune, spans []histSearchSpan, maxCols int) textWindow {
	if maxCols <= 0 || len(runes) == 0 {
		return textWindow{}
	}
	if termkit.DisplayWidth(runes) <= maxCols {
		return textWindow{runes: runes, spans: spans}
	}
	if maxCols == 1 {
		end := scanForwardClusters(runes, 0, 1)
		return textWindow{runes: runes[:end], spans: rebaseSpans(spans, 0, end)}
	}
	if len(spans) == 0 || termkit.DisplayWidth(runes[:spans[0].End]) <= maxCols-1 {
		end := scanForwardClusters(runes, 0, maxCols-1)
		return textWindow{
			runes:         runes[:end],
			spans:         rebaseSpans(spans, 0, end),
			rightEllipsis: true,
		}
	}
	return windowAroundFirstMatch(runes, spans, maxCols)
}

func windowAroundFirstMatch(runes []rune, spans []histSearchSpan, maxCols int) textWindow {
	matchStart := spans[0].Start
	tailStart := scanBackwardClusters(runes, len(runes), maxCols-1)
	if tailStart <= matchStart {
		return textWindow{
			runes:        runes[tailStart:],
			spans:        rebaseSpans(spans, tailStart, len(runes)),
			leftEllipsis: true,
		}
	}
	if maxCols == 2 {
		end := scanForwardClusters(runes, matchStart, 1)
		return textWindow{
			runes:        runes[matchStart:end],
			spans:        rebaseSpans(spans, matchStart, end),
			leftEllipsis: true,
		}
	}
	budget := maxCols - 2
	start := scanBackwardClusters(runes, matchStart, budget/3)
	if start == 0 {
		end := scanForwardClusters(runes, 0, maxCols-1)
		return textWindow{
			runes:         runes[:end],
			spans:         rebaseSpans(spans, 0, end),
			rightEllipsis: end < len(runes),
		}
	}
	end := scanForwardClusters(runes, start, budget)
	return textWindow{
		runes:         runes[start:end],
		spans:         rebaseSpans(spans, start, end),
		leftEllipsis:  true,
		rightEllipsis: end < len(runes),
	}
}

func rebaseSpans(spans []histSearchSpan, start, end int) []histSearchSpan {
	if len(spans) == 0 || start >= end {
		return nil
	}
	var out []histSearchSpan
	for _, sp := range spans {
		s := max(sp.Start, start)
		e := min(sp.End, end)
		if s < e {
			out = append(out, histSearchSpan{Start: s - start, End: e - start})
		}
	}
	return out
}

func renderWindowedPlainOrUnselected(win textWindow, selected bool, st termstyle.Styler) string {
	var b strings.Builder
	if win.leftEllipsis {
		b.WriteString(ellipsisStr)
	}
	if selected || !st.Enabled() {
		b.WriteString(string(win.runes))
	} else {
		b.WriteString(st.PaintSpans(win.runes, toTermSpans(win.spans, 0), termstyle.RoleNone, termstyle.RoleMatch))
	}
	if win.rightEllipsis {
		b.WriteString(ellipsisStr)
	}
	return b.String()
}

func renderSelectedRowStyled(lead string, win textWindow, textBudget int, st termstyle.Styler) string {
	textW := termkit.DisplayWidth(win.runes)
	if win.leftEllipsis {
		lead += ellipsisStr
		textW++
	}
	tail := ""
	if win.rightEllipsis {
		tail = ellipsisStr
		textW++
	}
	if pad := max(textBudget-textW, 0); pad > 0 {
		tail += strings.Repeat(" ", pad)
	}
	leadRunes := []rune(lead)
	tailRunes := []rune(tail)
	rowRunes := make([]rune, 0, len(leadRunes)+len(win.runes)+len(tailRunes))
	rowRunes = append(rowRunes, leadRunes...)
	rowRunes = append(rowRunes, win.runes...)
	rowRunes = append(rowRunes, tailRunes...)
	return st.PaintSpans(rowRunes, toTermSpans(win.spans, len(leadRunes)), termstyle.RoleHighlight, termstyle.RoleMatchSel)
}

func toTermSpans(spans []histSearchSpan, offset int) []termstyle.Span {
	if len(spans) == 0 {
		return nil
	}
	out := make([]termstyle.Span, len(spans))
	for i, sp := range spans {
		out[i] = termstyle.Span{Start: sp.Start + offset, End: sp.End + offset}
	}
	return out
}

func formatSearchFooter(
	cols, page, totalPages, count int,
	footerFn func(page, totalPages, count int) (full, medium, compact string),
) string {
	maxW := safeLineCols(max(cols, 1))
	full, medium, compact := footerFn(page, totalPages, count)
	for _, raw := range []string{full, medium} {
		clean := termkit.SanitizeDisplay(raw)
		if clean != "" && termkit.StringWidth(clean) <= maxW {
			return clean
		}
	}
	return termkit.TruncateCols(termkit.SanitizeDisplay(compact), maxW)
}

func scanForwardClusters(runes []rune, start, maxCols int) int {
	pos := start
	used := 0
	for pos < len(runes) {
		next := termkit.NextCluster(runes, pos)
		cw := termkit.ClusterWidth(runes[pos:next])
		if used+cw > maxCols {
			break
		}
		used += cw
		pos = next
	}
	return pos
}

func scanBackwardClusters(runes []rune, end, maxCols int) int {
	pos := end
	used := 0
	for pos > 0 {
		prev := termkit.PrevCluster(runes, pos)
		cw := termkit.ClusterWidth(runes[prev:pos])
		if used+cw > maxCols {
			break
		}
		used += cw
		pos = prev
	}
	return pos
}
