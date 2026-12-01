package lineedit

import (
	"io"
	"strconv"
	"strings"
)

const (
	defaultTermCols      = 80
	enableBracketPaste   = "\x1b[?2004h"
	disableBracketPaste  = "\x1b[?2004l"
	clearScreenAndHome   = "\x1b[2J\x1b[H"
	clearToEndOfScreen   = "\x1b[J"
	bellSeq              = "\a"
	carriageNewline      = "\r\n"
	minColumnPadding     = 2
	maxDisplayedRowCount = 24
)

// renderState 仅保存渲染游标所在逻辑行偏移（零终端句柄存储，严守 linearlease 不变量）。
type renderState struct {
	cursorRow int
}

// writeBracketPasteToggle 向裸终端写入开启或关闭括号粘贴模式的 CSI 序列。
func writeBracketPasteToggle(
	//xops:borrowed
	term TermHandle,
	enable bool,
) {
	if enable {
		_, _ = io.WriteString(term, enableBracketPaste)
		return
	}
	_, _ = io.WriteString(term, disableBracketPaste)
}

// clearLineForCookedHandoff 在退场 raw 模式交由 cooked 模式执行远端补全前清理当前提示符行并复位游标偏移。
func clearLineForCookedHandoff(
	//xops:borrowed
	term TermHandle,
	rs *renderState,
) {
	var seq strings.Builder
	if rs.cursorRow > 0 {
		seq.WriteString("\x1b[")
		seq.WriteString(strconv.Itoa(rs.cursorRow))
		seq.WriteByte('A')
	}
	seq.WriteByte('\r')
	seq.WriteString(clearToEndOfScreen)
	rs.cursorRow = 0
	_, _ = io.WriteString(term, seq.String())
}

// renderPromptAndBuffer 依据当前提示符、编辑缓冲与光标位置计算精确列宽与折行偏移，并刷新终端行显示。
func renderPromptAndBuffer(
	//xops:borrowed
	term TermHandle,
	rs *renderState,
	prompt string,
	buf []rune,
	cursor int,
) {
	cols := queryTermCols(term)
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(buf) {
		cursor = len(buf)
	}
	// 纵深防御：在写终端前再次清洗光标前后缓冲，杜绝任何未清洗 ANSI/C1/Bidi 逃逸序列直出终端。
	safeBefore := []rune(SanitizeDisplay(string(buf[:cursor])))
	safeAfter := []rune(SanitizeDisplay(string(buf[cursor:])))
	promptWidth := StringWidth(prompt)
	beforeWidth := DisplayWidth(safeBefore)
	totalWidth := promptWidth + beforeWidth + DisplayWidth(safeAfter)

	var seq strings.Builder
	// 回到上次渲染起点行并清除到屏底，防止折行编辑残留重影。
	if rs.cursorRow > 0 {
		seq.WriteString("\x1b[")
		seq.WriteString(strconv.Itoa(rs.cursorRow))
		seq.WriteByte('A')
	}
	seq.WriteByte('\r')
	seq.WriteString(clearToEndOfScreen)
	seq.WriteString(prompt)
	seq.WriteString(string(safeBefore))
	seq.WriteString(string(safeAfter))

	// 若总宽度刚好占满整行，补充空格并回退以强制终端稳定换行坐标。
	if totalWidth > 0 && totalWidth%cols == 0 {
		seq.WriteString(" \r")
	}

	endRow := totalWidth / cols
	targetPos := promptWidth + beforeWidth
	targetRow := targetPos / cols
	targetCol := targetPos % cols

	if endRow > targetRow {
		seq.WriteString("\x1b[")
		seq.WriteString(strconv.Itoa(endRow - targetRow))
		seq.WriteByte('A')
	}
	seq.WriteByte('\r')
	if targetCol > 0 {
		seq.WriteString("\x1b[")
		seq.WriteString(strconv.Itoa(targetCol))
		seq.WriteByte('C')
	}
	rs.cursorRow = targetRow
	_, _ = io.WriteString(term, seq.String())
}

// renderSearchPrompt 渲染 Ctrl+R 增量反向历史搜索视图。
func renderSearchPrompt(
	//xops:borrowed
	term TermHandle,
	rs *renderState,
	query []rune,
	matched string,
	found bool,
) {
	label := "(reverse-i-search)'"
	if !found && len(query) > 0 {
		label = "(failed reverse-i-search)'"
	}
	prefix := label + SanitizeDisplay(string(query)) + "': "
	display := []rune(SanitizeDisplay(matched))
	renderPromptAndBuffer(term, rs, prefix, display, len(display))
}

// renderCandidates 在当前行下方按终端列宽分列打印清洗后的 Tab 补全候选项，并复位渲染行状态供主提示符重绘。
func renderCandidates(
	//xops:borrowed
	term TermHandle,
	rs *renderState,
	candidates []string,
) {
	if len(candidates) == 0 {
		return
	}
	cols := queryTermCols(term)
	cleaned := make([]string, len(candidates))
	maxW := 1
	for i, c := range candidates {
		s := SanitizeDisplay(c)
		cleaned[i] = s
		if w := StringWidth(s); w > maxW {
			maxW = w
		}
	}
	cellW := maxW + minColumnPadding
	perRow := max(cols/cellW, 1)

	var b strings.Builder
	b.WriteString(carriageNewline)
	for i, s := range cleaned {
		row := i / perRow
		if row >= maxDisplayedRowCount {
			break
		}
		b.WriteString(s)
		if (i+1)%perRow == 0 || i == len(cleaned)-1 {
			b.WriteString(carriageNewline)
		} else {
			pad := max(cellW-StringWidth(s), 1)
			b.WriteString(strings.Repeat(" ", pad))
		}
	}
	rs.cursorRow = 0
	_, _ = io.WriteString(term, b.String())
}

// finishLineOutput 将光标移至当前缓冲末尾并输出 CRLF，确保后续命令输出从干净新行开始。
func finishLineOutput(
	//xops:borrowed
	term TermHandle,
	rs *renderState,
	prompt string,
	buf []rune,
) {
	renderPromptAndBuffer(term, rs, prompt, buf, len(buf))
	rs.cursorRow = 0
	_, _ = io.WriteString(term, carriageNewline)
}

func queryTermCols(
	//xops:borrowed
	term TermHandle,
) int {
	cols, _, ok := term.Size()
	if !ok || cols <= 0 {
		return defaultTermCols
	}
	return cols
}
