package lineedit

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	maxMenuRows    = 6
	menuColGap     = 2
	menuPrefixCols = 2
)

type menuLayout struct {
	numCols    int
	menuRows   int
	cellW      int
	pageSize   int
	totalPages int
	curPage    int
	showFooter bool
}

type compMenuState struct {
	Active       bool
	ReplaceStart int
	ReplaceEnd   int

	items      []complete.Candidate
	selected   int
	origBuf    []rune
	origCursor int
}

func (m *compMenuState) Open(res complete.Result, appliedEnd int, origBuf []rune, origCursor int) {
	items := buildMenuItems(res)
	if len(items) == 0 {
		m.Close()
		return
	}
	m.Active = true
	m.items = items
	m.ReplaceStart = res.ReplaceStart
	m.ReplaceEnd = appliedEnd
	m.selected = 0
	m.origBuf = slices.Clone(origBuf)
	m.origCursor = origCursor
}

func (m *compMenuState) RestoreSnapshot() ([]rune, int, bool) {
	if !m.Active {
		return nil, 0, false
	}
	return slices.Clone(m.origBuf), m.origCursor, true
}

func buildMenuItems(res complete.Result) []complete.Candidate {
	if len(res.Items) == len(res.Candidates) && len(res.Items) > 0 {
		out := make([]complete.Candidate, len(res.Items))
		copy(out, res.Items)
		return out
	}
	out := make([]complete.Candidate, len(res.Candidates))
	for i, c := range res.Candidates {
		out[i] = complete.Candidate{
			Display:     c,
			Replacement: c,
			IsDir:       strings.HasSuffix(c, "/"),
		}
	}
	return out
}

func (m *compMenuState) Close() {
	m.Active = false
	m.items = nil
	m.ReplaceStart = 0
	m.ReplaceEnd = 0
	m.selected = 0
	m.origBuf = nil
	m.origCursor = 0
}

func (m *compMenuState) CurrentItem() (complete.Candidate, bool) {
	if !m.Active || m.selected < 0 || m.selected >= len(m.items) {
		return complete.Candidate{}, false
	}
	return m.items[m.selected], true
}

func (m *compMenuState) StepForward() {
	if !m.Active || len(m.items) == 0 {
		return
	}
	m.selected = (m.selected + 1) % len(m.items)
}

func (m *compMenuState) StepBackward() {
	if !m.Active || len(m.items) == 0 {
		return
	}
	m.selected = (m.selected - 1 + len(m.items)) % len(m.items)
}

func (m *compMenuState) PageDown(cols, availRows int) {
	if !m.Active || len(m.items) == 0 {
		return
	}
	lay := m.computeLayout(cols, availRows)
	if lay.curPage+1 >= lay.totalPages {
		return
	}
	slot := m.selected % lay.pageSize
	nextIdx := min((lay.curPage+1)*lay.pageSize+slot, len(m.items)-1)
	m.selected = nextIdx
}

func (m *compMenuState) PageUp(cols, availRows int) {
	if !m.Active || len(m.items) == 0 {
		return
	}
	lay := m.computeLayout(cols, availRows)
	if lay.curPage <= 0 {
		return
	}
	slot := m.selected % lay.pageSize
	m.selected = (lay.curPage-1)*lay.pageSize + slot
}

func (m *compMenuState) computeLayout(cols, availRows int) menuLayout {
	maxW := safeLineCols(max(cols, 1))
	if availRows <= 0 {
		return menuLayout{numCols: 1, cellW: maxW, pageSize: 1, totalPages: 1}
	}
	showFooter := availRows >= 2
	rows := 1
	if showFooter {
		rows = min(maxMenuRows, availRows-1)
	}
	maxDispW := 1
	for _, it := range m.items {
		if w := termkit.StringWidth(termkit.SanitizeDisplay(it.Display)); w > maxDispW {
			maxDispW = w
		}
	}
	cellW := min(maxDispW+menuPrefixCols, maxW)
	numCols := max(1, (maxW+menuColGap)/(cellW+menuColGap))
	if numCols == 1 {
		cellW = maxW
	}
	pageSize := max(numCols*rows, 1)
	totalPages := max((len(m.items)+pageSize-1)/pageSize, 1)
	curPage := 0
	if len(m.items) > 0 {
		curPage = clampIndex(m.selected, len(m.items)-1) / pageSize
	}
	return menuLayout{
		numCols:    numCols,
		menuRows:   rows,
		cellW:      cellW,
		pageSize:   pageSize,
		totalPages: totalPages,
		curPage:    curPage,
		showFooter: showFooter,
	}
}

func (m *compMenuState) RenderLines(
	cols, availRows int,
	st termstyle.Styler,
	footerFn func(page, totalPages, count int, compact bool) string,
) []string {
	if !m.Active || len(m.items) == 0 || availRows <= 0 {
		return nil
	}
	lay := m.computeLayout(cols, availRows)
	start := lay.curPage * lay.pageSize
	end := min(start+lay.pageSize, len(m.items))
	pageCount := end - start
	rowCount := min(lay.menuRows, (pageCount+lay.numCols-1)/lay.numCols)

	lines := make([]string, 0, rowCount+1)
	for r := range rowCount {
		lines = append(lines, m.formatMenuRow(start+r*lay.numCols, end, lay, st))
	}
	if lay.showFooter {
		lines = append(lines, st.Muted(formatMenuFooter(cols, lay.curPage+1, lay.totalPages, len(m.items), footerFn)))
	}
	return lines
}

func (m *compMenuState) formatMenuRow(rowStart, pageEnd int, lay menuLayout, st termstyle.Styler) string {
	var b strings.Builder
	for c := range lay.numCols {
		idx := rowStart + c
		if idx >= pageEnd {
			break
		}
		if c > 0 {
			b.WriteString("  ")
		}
		b.WriteString(formatMenuCell(m.items[idx].Display, idx == m.selected, lay.cellW, st))
	}
	return b.String()
}

func formatMenuCell(rawDisplay string, selected bool, cellW int, st termstyle.Styler) string {
	clean := termkit.SanitizeDisplay(rawDisplay)
	if cellW <= menuPrefixCols {
		prefix := "  "
		if selected {
			prefix = "> "
		}
		cell := termkit.TruncateCols(prefix, cellW)
		if selected {
			return st.Highlight(cell)
		}
		return cell
	}
	textW := cellW - menuPrefixCols
	label := termkit.TruncateCols(clean, textW)
	pad := strings.Repeat(" ", max(textW-termkit.StringWidth(label), 0))
	if !selected {
		return "  " + label + pad
	}
	return st.Highlight("> " + label + pad)
}

func formatMenuFooter(
	cols, page, totalPages, count int,
	footerFn func(page, totalPages, count int, compact bool) string,
) string {
	maxW := safeLineCols(max(cols, 1))
	full := termkit.SanitizeDisplay(footerFn(page, totalPages, count, false))
	if termkit.StringWidth(full) <= maxW {
		return full
	}
	compact := termkit.SanitizeDisplay(footerFn(page, totalPages, count, true))
	return termkit.TruncateCols(compact, maxW)
}
