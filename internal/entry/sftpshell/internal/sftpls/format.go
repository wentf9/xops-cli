// Package sftpls 提供交互式 SFTP Shell 的列优先终端对齐排版、人类可读大小与语义着色格式化。
package sftpls

import (
	"cmp"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	defaultTermCols = 80
	columnGap       = 2
)

type FileKind uint8

const (
	KindRegular FileKind = iota
	KindDir
	KindSymlink
	KindOther
)

type Item struct {
	Name        string
	DisplayName string
	Kind        FileKind
	Mode        fs.FileMode
	Size        int64
	ModTime     time.Time
}

type LayoutMode uint8

const (
	LayoutOneCol LayoutMode = iota
	LayoutLong
	LayoutMultiCol
)

type RenderOptions struct {
	Layout   LayoutMode
	ShowAll  bool
	TermCols int
	Now      time.Time
	Style    termstyle.Styler
}

func ItemNameRole(it Item) termstyle.Role {
	switch it.Kind {
	case KindDir:
		return termstyle.RoleDir
	case KindSymlink:
		return termstyle.RoleSymlink
	case KindRegular:
		if it.Mode&0o111 != 0 {
			return termstyle.RoleExecutable
		}
		return termstyle.RoleNone
	case KindOther:
		return termstyle.RoleSpecial
	default:
		return termstyle.RoleNone
	}
}

func FormatStyledItemName(it Item, st termstyle.Styler) string {
	return st.Paint(ItemNameRole(it), FormatItemName(it))
}

func FormatItemName(it Item) string {
	raw := it.DisplayName
	if raw == "" {
		raw = it.Name
	}
	clean := lineedit.SanitizeDisplay(raw)
	switch it.Kind {
	case KindDir:
		if !strings.HasSuffix(clean, "/") {
			return clean + "/"
		}
		return clean
	case KindSymlink:
		return clean + "@"
	default:
		return clean
	}
}

func FormatItemMode(it Item) string {
	if it.Mode != 0 {
		return it.Mode.String()
	}
	switch it.Kind {
	case KindDir:
		return "drwxr-xr-x"
	case KindSymlink:
		return "lrwxrwxrwx"
	default:
		return "-rw-r--r--"
	}
}

func FormatHumanSize(size int64) string {
	return termkit.FormatIEC(size)
}

const (
	compactTimeRecentMonths  = 6
	compactTimeFutureSkewMax = time.Hour
)

func FormatCompactTime(t, now time.Time) string {
	if t.IsZero() {
		return "-"
	}
	if now.IsZero() {
		now = time.Now()
	}
	localT := t.Local()
	localNow := now.Local()
	sixMonthsAgo := localNow.AddDate(0, -compactTimeRecentMonths, 0)
	if !localT.Before(sixMonthsAgo) && !localT.After(localNow.Add(compactTimeFutureSkewMax)) {
		return localT.Format("Jan 02 15:04")
	}
	return localT.Format("Jan 02  2006")
}

func RenderItems(raw []Item, opts RenderOptions) string {
	filtered := filterAndSortItems(raw, opts.ShowAll)
	if len(filtered) == 0 {
		return ""
	}
	if opts.Layout == LayoutLong {
		return FormatLongStyled(filtered, opts.Now, opts.Style)
	}
	names := make([]string, len(filtered))
	for i, it := range filtered {
		names[i] = FormatStyledItemName(it, opts.Style)
	}
	if opts.Layout == LayoutMultiCol {
		return FormatMultiColumnVertical(names, opts.TermCols)
	}
	return strings.Join(names, "\n") + "\n"
}

func filterAndSortItems(raw []Item, showAll bool) []Item {
	out := make([]Item, 0, len(raw))
	for _, it := range raw {
		if !showAll && strings.HasPrefix(it.Name, ".") {
			continue
		}
		out = append(out, it)
	}
	slices.SortFunc(out, func(a, b Item) int {
		if c := cmp.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return cmp.Compare(a.DisplayName, b.DisplayName)
	})
	return out
}

type longRow struct {
	mode     string
	size     string
	time     string
	name     string
	nameRole termstyle.Role
}

func FormatLong(items []Item, now time.Time) string {
	return FormatLongStyled(items, now, termstyle.Disabled())
}

func FormatLongStyled(items []Item, now time.Time, st termstyle.Styler) string {
	if len(items) == 0 {
		return ""
	}
	rows := make([]longRow, len(items))
	var modeW, sizeW, timeW int
	for i, it := range items {
		r := longRow{
			mode:     FormatItemMode(it),
			size:     FormatHumanSize(it.Size),
			time:     FormatCompactTime(it.ModTime, now),
			name:     FormatItemName(it),
			nameRole: ItemNameRole(it),
		}
		modeW = max(modeW, termkit.VisibleWidth(r.mode))
		sizeW = max(sizeW, termkit.VisibleWidth(r.size))
		timeW = max(timeW, termkit.VisibleWidth(r.time))
		rows[i] = r
	}
	var b strings.Builder
	for _, r := range rows {
		modePad := strings.Repeat(" ", max(modeW-termkit.VisibleWidth(r.mode), 0))
		sizePad := strings.Repeat(" ", max(sizeW-termkit.VisibleWidth(r.size), 0))
		timePad := strings.Repeat(" ", max(timeW-termkit.VisibleWidth(r.time), 0))
		b.WriteString(st.Muted(r.mode))
		b.WriteString(modePad)
		b.WriteString("  ")
		b.WriteString(sizePad)
		b.WriteString(r.size)
		b.WriteString("  ")
		b.WriteString(timePad)
		b.WriteString(st.Muted(r.time))
		b.WriteString("  ")
		b.WriteString(st.Paint(r.nameRole, r.name))
		b.WriteByte('\n')
	}
	return b.String()
}

func FormatMultiColumnVertical(items []string, termCols int) string {
	n := len(items)
	if n == 0 {
		return ""
	}
	if termCols <= 0 {
		termCols = defaultTermCols
	}
	widths := make([]int, n)
	for i, it := range items {
		widths[i] = termkit.VisibleWidth(it)
	}
	rows, colWidths := solveVerticalLayout(widths, termCols)
	if rows >= n {
		return strings.Join(items, "\n") + "\n"
	}
	return renderVerticalGrid(items, widths, rows, colWidths)
}

func solveVerticalLayout(widths []int, termCols int) (int, []int) {
	n := len(widths)
	if n <= 1 {
		return n, nil
	}
	minW := widths[0]
	for _, w := range widths[1:] {
		minW = min(minW, w)
	}
	minColStep := max(minW, 1) + columnGap
	maxCols := min(n, max(1, (termCols+columnGap)/minColStep))
	for cols := maxCols; cols >= 2; cols-- {
		rows := (n + cols - 1) / cols
		if rows >= n {
			continue
		}
		colWidths, totalW := measureVerticalColumns(widths, rows)
		if totalW <= termCols {
			return rows, colWidths
		}
	}
	return n, nil
}

func measureVerticalColumns(widths []int, rows int) ([]int, int) {
	n := len(widths)
	cols := (n + rows - 1) / rows
	colWidths := make([]int, cols)
	totalW := 0
	for c := range cols {
		start := c * rows
		end := min(start+rows, n)
		maxW := 0
		for i := start; i < end; i++ {
			maxW = max(maxW, widths[i])
		}
		colWidths[c] = maxW
		totalW += maxW
		if c > 0 {
			totalW += columnGap
		}
	}
	return colWidths, totalW
}

func renderVerticalGrid(items []string, widths []int, rows int, colWidths []int) string {
	n := len(items)
	cols := len(colWidths)
	var b strings.Builder
	for r := range rows {
		for c := range cols {
			idx := c*rows + r
			if idx >= n {
				break
			}
			b.WriteString(items[idx])
			hasNextInRow := c+1 < cols && (c+1)*rows+r < n
			if hasNextInRow {
				pad := max(colWidths[c]-widths[idx]+columnGap, 1)
				b.WriteString(strings.Repeat(" ", pad))
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}
