package termkit

import (
	"io"
	"strings"

	"github.com/wentf9/xops-cli/internal/termstyle"
)

const defaultTableGap = 2

type Table struct {
	headers []string
	rows    [][]string
	style   termstyle.Styler
	indent  string
	gap     int
}

func NewTable(headers ...string) *Table {
	hdrs := make([]string, len(headers))
	copy(hdrs, headers)
	return &Table{
		headers: hdrs,
		gap:     defaultTableGap,
	}
}

func (t *Table) SetStyle(s termstyle.Styler) *Table {
	t.style = s
	return t
}

func (t *Table) SetIndent(indent string) *Table {
	t.indent = indent
	return t
}

func (t *Table) SetGap(gap int) *Table {
	if gap < 1 {
		gap = 1
	}
	t.gap = gap
	return t
}

func (t *Table) AddRow(cols ...string) {
	row := make([]string, len(cols))
	copy(row, cols)
	t.rows = append(t.rows, row)
}

func (t *Table) Len() int {
	return len(t.rows)
}

func (t *Table) RenderTo(w io.Writer) {
	if t == nil || w == nil {
		return
	}
	if len(t.headers) == 0 && len(t.rows) == 0 {
		return
	}
	widths := t.computeColumnWidths()
	gapStr := strings.Repeat(" ", t.effectiveGap())
	if len(t.headers) > 0 {
		t.writeLine(w, t.headers, widths, gapStr, true)
	}
	for _, row := range t.rows {
		t.writeLine(w, row, widths, gapStr, false)
	}
}

func (t *Table) String() string {
	var b strings.Builder
	t.RenderTo(&b)
	return b.String()
}

func (t *Table) effectiveGap() int {
	if t.gap < 1 {
		return defaultTableGap
	}
	return t.gap
}

func (t *Table) computeColumnWidths() []int {
	numCols := len(t.headers)
	for _, row := range t.rows {
		if len(row) > numCols {
			numCols = len(row)
		}
	}
	widths := make([]int, numCols)
	for i, h := range t.headers {
		if w := VisibleWidth(h); w > widths[i] {
			widths[i] = w
		}
	}
	for _, row := range t.rows {
		for i, cell := range row {
			if w := VisibleWidth(cell); w > widths[i] {
				widths[i] = w
			}
		}
	}
	return widths
}

func (t *Table) writeLine(w io.Writer, cols []string, widths []int, gapStr string, isHeader bool) {
	lastNonEmpty := len(cols) - 1
	for lastNonEmpty >= 0 && cols[lastNonEmpty] == "" {
		lastNonEmpty--
	}
	if lastNonEmpty < 0 {
		_, _ = io.WriteString(w, "\n")
		return
	}
	var b strings.Builder
	b.WriteString(t.indent)
	for i := 0; i <= lastNonEmpty; i++ {
		if i > 0 {
			b.WriteString(gapStr)
		}
		cell := cols[i]
		rendered := cell
		if isHeader && t.style.Enabled() {
			rendered = t.style.TableHeader(cell)
		}
		if i == lastNonEmpty {
			b.WriteString(rendered)
			continue
		}
		b.WriteString(PadRightVisible(rendered, widths[i]))
	}
	b.WriteByte('\n')
	_, _ = io.WriteString(w, b.String())
}
