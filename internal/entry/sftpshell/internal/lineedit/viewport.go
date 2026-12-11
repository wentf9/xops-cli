package lineedit

import (
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
)

const (
	foldedInputPrompt       = "> "
	foldedInputPromptCols   = 2
	minWideGlyphCols        = 2
	minFoldedPromptLineCols = foldedInputPromptCols + minWideGlyphCols
)

func safeLineCols(cols int) int {
	return termkit.SafeLineCols(cols)
}

func fitPromptLines(prompt string, cols, rows int) (prefixLines []string, inputPrompt string) {
	prefixLines, inputPrompt = wrapPromptLines(prompt, cols)
	maxPrefix := max(rows-1, 0)
	if len(prefixLines) > maxPrefix {
		prefixLines = prefixLines[len(prefixLines)-maxPrefix:]
	}
	return prefixLines, inputPrompt
}

func wrapPromptLines(prompt string, cols int) (prefixLines []string, inputPrompt string) {
	maxW := safeLineCols(max(cols, 1))
	if maxW < minFoldedPromptLineCols {
		return wrapTextHard(prompt, maxW), ""
	}
	if StringWidth(prompt) > maxW-minWideGlyphCols {
		return wrapTextHard(prompt, maxW), foldedInputPrompt
	}
	return nil, prompt
}

func wrapTextHard(s string, maxCols int) []string {
	if s == "" {
		return nil
	}
	maxCols = max(maxCols, 1)
	runes := []rune(s)
	var lines []string
	var cur strings.Builder
	curW := 0
	for pos := 0; pos < len(runes); {
		next := NextCluster(runes, pos)
		cluster := runes[pos:next]
		cw := clusterWidth(cluster)
		if curW > 0 && curW+cw > maxCols {
			lines = append(lines, cur.String())
			cur.Reset()
			curW = 0
		}
		if cw > maxCols {
			// 极端 1 列宽下跳过/占位替换 2 列宽字素，绝不突破 maxCols 引发意外换行。
			cur.WriteByte('.')
			curW++
			pos = next
			continue
		}
		cur.WriteString(string(cluster))
		curW += cw
		pos = next
	}
	if cur.Len() > 0 {
		lines = append(lines, cur.String())
	}
	return lines
}

func truncateDisplayWidth(s string, maxCols int) string {
	return termkit.TruncateCols(s, maxCols)
}

func computeViewport(buf []rune, cursor, viewOffset, promptW, cols int) (visible []rune, nextOffset, cursorCol int) {
	cols = max(cols, 1)
	cursor = termkit.AlignClusterStart(buf, cursor)
	maxTextCols := max(safeLineCols(cols)-promptW, 0)
	off := termkit.AlignClusterStart(buf, viewOffset)
	if cursor < off {
		off = cursor
	}
	maxCursorW := maxTextCols
	if cursor < len(buf) {
		curW := max(clusterWidth(buf[cursor:NextCluster(buf, cursor)]), 1)
		maxCursorW = maxTextCols - 1
		if curW <= maxTextCols {
			maxCursorW = maxTextCols - curW
		}
	}
	visCursorW := DisplayWidth(buf[off:cursor])
	for off < cursor && visCursorW > maxCursorW {
		next := NextCluster(buf, off)
		if next <= off || next > cursor {
			off = cursor
			visCursorW = 0
			break
		}
		visCursorW -= clusterWidth(buf[off:next])
		off = next
	}
	end := scanViewportEnd(buf, off, maxTextCols)
	col := min(promptW+visCursorW, max(cols-1, 0))
	return buf[off:end], off, col
}

func scanViewportEnd(buf []rune, start, maxCols int) int {
	pos := start
	width := 0
	for pos < len(buf) {
		next := NextCluster(buf, pos)
		cw := clusterWidth(buf[pos:next])
		if width+cw > maxCols {
			break
		}
		width += cw
		pos = next
	}
	return pos
}

func clampIndex(v, n int) int {
	if v < 0 {
		return 0
	}
	return min(v, n)
}
