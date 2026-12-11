package lineedit

import (
	"io"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	defaultTermCols     = 80
	defaultTermRows     = 24
	showCursorSeq       = "\x1b[?25h"
	hideCursorSeq       = "\x1b[?25l"
	enableBracketPaste  = "\x1b[?2004h"
	disableBracketPaste = "\x1b[?2004l"
	clearScreenAndHome  = "\x1b[2J\x1b[H"
	clearToEndOfScreen  = "\x1b[J"
	bellSeq             = "\a"
	carriageNewline     = "\r\n"
)

type renderState struct {
	prevRenderedLines int
	prevCursorRow     int
	prevCursorCol     int
	prevCols          int
	prevLines         []string
	viewOffset        int
	suppressOutput    bool
}

type frameCursorOverride struct {
	active   bool
	belowIdx int
	col      int
}

func writeTermSessionToggle(
	//xops:borrowed
	term TermHandle,
	enter bool,
	suppressOutput bool,
) {
	if suppressOutput {
		return
	}
	if enter {
		_, _ = io.WriteString(term, showCursorSeq+enableBracketPaste)
		return
	}
	_, _ = io.WriteString(term, disableBracketPaste)
}

func buildFrameSeq(
	rs *renderState,
	sz termSize,
	plainPrompt string,
	buf []rune,
	cursor int,
	belowLines []string,
	cursorOverride frameCursorOverride,
	st termstyle.Styler,
	confirmMode bool,
) string {
	if rs.suppressOutput {
		return ""
	}
	cols := normalizeCols(sz.cols)
	rows := normalizeRows(sz.rows)
	plainPrefix, plainInputPrompt := fitPromptLines(plainPrompt, cols, rows)
	maxBelow := max(rows-len(plainPrefix)-1, 0)
	if len(belowLines) > maxBelow {
		belowLines = belowLines[:maxBelow]
	}

	prefixLines, inputPrompt := styleFittedPrompt(plainPrefix, plainInputPrompt, st, confirmMode)
	safeBuf, safeCursor := sanitizeCursorBuf(buf, cursor)
	visible, nextOffset, cursorCol := computeViewport(safeBuf, safeCursor, rs.viewOffset, termkit.VisibleWidth(inputPrompt), cols)
	rs.viewOffset = nextOffset

	lines := make([]string, 0, len(prefixLines)+1+len(belowLines))
	lines = append(lines, prefixLines...)
	lines = append(lines, inputPrompt+string(visible))
	lines = append(lines, belowLines...)

	targetRow, targetCol := resolveFrameCursorTarget(len(prefixLines), len(belowLines), cursorCol, cols, cursorOverride)
	lastRow := len(lines) - 1
	multiRow := len(lines) > 1 || rs.prevRenderedLines > 1

	var seq strings.Builder
	if multiRow {
		seq.WriteString(hideCursorSeq)
	}
	writeRewindAndClear(&seq, physicalRewindRows(rs, cols))
	for i, line := range lines {
		if i > 0 {
			seq.WriteString(carriageNewline)
		}
		seq.WriteString(line)
	}
	if lastRow > targetRow {
		writeCursorUp(&seq, lastRow-targetRow)
	}
	seq.WriteByte('\r')
	if targetCol > 0 {
		writeCursorRight(&seq, targetCol)
	}
	if multiRow {
		seq.WriteString(showCursorSeq)
	}

	recordFrameState(rs, cols, lines, targetRow, targetCol)
	return seq.String()
}

func sanitizeCursorBuf(buf []rune, cursor int) ([]rune, int) {
	cursor = clampIndex(cursor, len(buf))
	safeBefore := []rune(SanitizeDisplay(string(buf[:cursor])))
	safeAfter := []rune(SanitizeDisplay(string(buf[cursor:])))
	safeBuf := make([]rune, 0, len(safeBefore)+len(safeAfter))
	safeBuf = append(safeBuf, safeBefore...)
	safeBuf = append(safeBuf, safeAfter...)
	return safeBuf, len(safeBefore)
}

func resolveFrameCursorTarget(prefixLen, belowLen, inputCol, cols int, ov frameCursorOverride) (row, col int) {
	if ov.active && ov.belowIdx >= 0 && ov.belowIdx < belowLen {
		return prefixLen + 1 + ov.belowIdx, min(max(ov.col, 0), max(cols-1, 0))
	}
	return prefixLen, inputCol
}

func recordFrameState(rs *renderState, cols int, lines []string, targetRow, targetCol int) {
	prev := make([]string, len(lines))
	for i, line := range lines {
		prev[i] = SanitizeDisplay(line)
	}
	rs.prevRenderedLines = len(lines)
	rs.prevCursorRow = targetRow
	rs.prevCursorCol = targetCol
	rs.prevCols = cols
	rs.prevLines = prev
}

// physicalRewindRows 在终端缩窄时按字素簇模拟宽字符不可拆行与 xenl 右边界延迟换行，防止奇数窄列宽遇 CJK 低估回退行或整倍列宽多退一行。
func physicalRewindRows(rs *renderState, curCols int) int {
	if rs.prevRenderedLines == 0 {
		return 0
	}
	if curCols <= 0 || rs.prevCols <= 0 || curCols >= rs.prevCols {
		return rs.prevCursorRow
	}
	up := 0
	for i := 0; i < rs.prevCursorRow && i < len(rs.prevLines); i++ {
		rows, _ := simulateWrappedLine(rs.prevLines[i], curCols, 0)
		up += rows
	}
	if rs.prevCursorRow >= 0 && rs.prevCursorRow < len(rs.prevLines) {
		_, subRow := simulateWrappedLine(rs.prevLines[rs.prevCursorRow], curCols, rs.prevCursorCol)
		up += subRow
	}
	return up
}

func simulateWrappedLine(sanitized string, cols, targetCol int) (rows, cursorSubRow int) {
	if cols <= 0 {
		return 1, 0
	}
	runes := []rune(sanitized)
	row, col, logCol := 0, 0, 0
	cursorFound := false
	for pos := 0; pos < len(runes); {
		next := NextCluster(runes, pos)
		w := clusterWidth(runes[pos:next])
		pos = next
		if w == 0 {
			continue
		}
		if col == cols || (col > 0 && col+w > cols) {
			row++
			col = 0
		}
		if !cursorFound && logCol >= targetCol {
			cursorSubRow = row
			cursorFound = true
		}
		col += min(w, cols)
		logCol += w
	}
	if !cursorFound {
		cursorSubRow = row
	}
	return row + 1, cursorSubRow
}

func resetRenderFrameState(rs *renderState) {
	*rs = renderState{viewOffset: rs.viewOffset, suppressOutput: rs.suppressOutput}
}

func buildClearFrameSeq(rs *renderState) string {
	if rs.suppressOutput {
		resetRenderFrameState(rs)
		return ""
	}
	var seq strings.Builder
	writeRewindAndClear(&seq, rs.prevCursorRow)
	resetRenderFrameState(rs)
	return seq.String()
}

func buildTranscriptSeq(rs *renderState, plainPrompt string, buf []rune, suffix string, st termstyle.Styler, confirmMode bool) string {
	if rs.suppressOutput {
		resetRenderFrameState(rs)
		rs.viewOffset = 0
		return ""
	}
	var seq strings.Builder
	writeRewindAndClear(&seq, rs.prevCursorRow)
	seq.WriteString(stylePromptLine(plainPrompt, st, confirmMode))
	seq.WriteString(SanitizeDisplay(string(buf)))
	if suffix != "" {
		seq.WriteString(st.Muted(suffix))
	}
	seq.WriteString(carriageNewline)
	resetRenderFrameState(rs)
	rs.viewOffset = 0
	return seq.String()
}

func styleFittedPrompt(plainPrefix []string, plainInputPrompt string, st termstyle.Styler, confirmMode bool) ([]string, string) {
	if !st.Enabled() {
		return plainPrefix, plainInputPrompt
	}
	if len(plainPrefix) == 0 {
		return nil, stylePromptLine(plainInputPrompt, st, confirmMode)
	}
	styledPrefix := make([]string, len(plainPrefix))
	prefixRole := termstyle.RoleAccent
	if confirmMode {
		prefixRole = termstyle.RoleWarn
	}
	for i, line := range plainPrefix {
		styledPrefix[i] = st.Paint(prefixRole, line)
	}
	styledInput := plainInputPrompt
	if styledInput != "" {
		styledInput = st.Muted(styledInput)
	}
	return styledPrefix, styledInput
}

func stylePromptLine(plain string, st termstyle.Styler, confirmMode bool) string {
	if !st.Enabled() || plain == "" {
		return plain
	}
	if confirmMode {
		return st.Warn(plain)
	}
	if plain == "sftp> " {
		return st.Accent("sftp") + st.Muted("> ")
	}
	if plain == foldedInputPrompt {
		return st.Muted(plain)
	}
	if strings.HasPrefix(plain, "sftp:") && strings.HasSuffix(plain, "> ") {
		dir := plain[len("sftp:") : len(plain)-len("> ")]
		return st.Accent("sftp") + st.Muted(":") + st.Dir(dir) + st.Muted("> ")
	}
	if strings.HasPrefix(plain, "sftp ") && strings.HasSuffix(plain, "> ") {
		middle := plain[len("sftp ") : len(plain)-len("> ")]
		if host, dir, ok := splitPromptHostDir(middle); ok {
			return st.Heading("sftp") + " " + st.Accent(host) + st.Muted(":") + st.Dir(dir) + st.Muted("> ")
		}
		return st.Heading("sftp") + " " + st.Accent(middle) + st.Muted("> ")
	}
	return st.Accent(plain)
}

func splitPromptHostDir(middle string) (host, dir string, ok bool) {
	firstColon := strings.IndexByte(middle, ':')
	if firstColon < 0 {
		return "", "", false
	}
	if openIdx := strings.IndexByte(middle, '['); openIdx >= 0 && openIdx < firstColon {
		rel := strings.Index(middle[openIdx:], "]:")
		if rel <= 0 {
			return "", "", false
		}
		colonIdx := openIdx + rel + 1
		return middle[:colonIdx], middle[colonIdx+1:], colonIdx > 0
	}
	host, dir, ok = strings.Cut(middle, ":")
	return host, dir, ok && host != ""
}

func writeRewindAndClear(seq *strings.Builder, prevCursorRow int) {
	if prevCursorRow > 0 {
		writeCursorUp(seq, prevCursorRow)
	}
	seq.WriteByte('\r')
	seq.WriteString(clearToEndOfScreen)
}

func writeCursorUp(seq *strings.Builder, n int) {
	seq.WriteString("\x1b[")
	seq.WriteString(strconv.Itoa(n))
	seq.WriteByte('A')
}

func writeCursorRight(seq *strings.Builder, n int) {
	seq.WriteString("\x1b[")
	seq.WriteString(strconv.Itoa(n))
	seq.WriteByte('C')
}

func normalizeCols(cols int) int {
	if cols <= 0 {
		return defaultTermCols
	}
	return cols
}

func normalizeRows(rows int) int {
	if rows <= 0 {
		return defaultTermRows
	}
	return rows
}

func (st *editState) redraw(tc *termChannel, sz termSize) {
	st.redrawSeq++
	if st.suppressOutput {
		return
	}
	cols := normalizeCols(sz.cols)
	lineCols := safeLineCols(cols)
	buf, cursor := st.buf, st.cursor
	var below []string
	var cursorOverride frameCursorOverride

	switch {
	case st.search.Active:
		buf = st.searchDisplayLine()
		cursor = len(buf)
		var queryCol int
		below, queryCol = st.search.RenderLines(cols, st.menuAvailRows(sz), st.style, st.searchRenderStrings())
		if len(below) > 0 {
			cursorOverride = frameCursorOverride{active: true, belowIdx: 0, col: queryCol}
		}
	case st.menu.Active:
		below = st.menu.RenderLines(cols, st.menuAvailRows(sz), st.style, st.formatPageFooter)
	case st.compLoadingShown:
		below = []string{st.style.Muted(truncateDisplayWidth(SanitizeDisplay(st.tr(i18n.KeySFTPLineEditCompleting)), lineCols))}
	case st.compStatus != "":
		below = []string{st.style.Muted(truncateDisplayWidth(SanitizeDisplay(st.compStatus), lineCols))}
	}

	tc.write(buildFrameSeq(&st.rs, sz, st.prompt, buf, cursor, below, cursorOverride, st.style, st.confirmMode))
}

func (st *editState) menuAvailRows(sz termSize) int {
	cols := normalizeCols(sz.cols)
	rows := normalizeRows(sz.rows)
	prefix, _ := fitPromptLines(st.prompt, cols, rows)
	return max(rows-len(prefix)-1, 0)
}
