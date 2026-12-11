package wirecodec

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
)

func ValidateFileReadLines(startOpt, endOpt algebraic.Option[int]) (startLine, endLine int, hasRange bool, err error) {
	sVal, hasS := startOpt.Get()
	eVal, hasE := endOpt.Get()
	if hasS && sVal < 1 {
		return 0, 0, false, fmt.Errorf("%w: start_line must be positive", protocol.ErrInvalidParams)
	}
	if hasE && eVal < 1 {
		return 0, 0, false, fmt.Errorf("%w: end_line must be positive", protocol.ErrInvalidParams)
	}
	if !hasS && !hasE {
		return 0, 0, false, nil
	}
	startLine = 1
	if hasS {
		startLine = sVal
	}
	endLine = eVal
	if hasE && endLine < startLine {
		return 0, 0, false, fmt.Errorf("%w: end_line (%d) must be greater than or equal to start_line (%d)", protocol.ErrInvalidParams, endLine, startLine)
	}
	return startLine, endLine, true, nil
}

type FileLineSliceResult struct {
	Content           string
	TotalLines        int
	ReturnedStartLine int
	ReturnedEndLine   int
	Truncated         bool
}

func SliceUTF8Lines(content string, startLine, endLine int, hasRange, lineNumbers bool) FileLineSliceResult {
	lines := splitLogicalLines(content)
	total := len(lines)
	if !hasRange && !lineNumbers {
		retStart := 0
		if total > 0 {
			retStart = 1
		}
		return FileLineSliceResult{
			Content:           content,
			TotalLines:        total,
			ReturnedStartLine: retStart,
			ReturnedEndLine:   total,
			Truncated:         false,
		}
	}
	if total == 0 {
		return FileLineSliceResult{Content: "", TotalLines: 0}
	}
	effStart := 1
	if startLine > 0 {
		effStart = startLine
	}
	effEnd := total
	if endLine > 0 && endLine < effEnd {
		effEnd = endLine
	}
	if effStart > total {
		return FileLineSliceResult{
			Content:           "",
			TotalLines:        total,
			ReturnedStartLine: 0,
			ReturnedEndLine:   0,
			Truncated:         true,
		}
	}
	slice := lines[effStart-1 : effEnd]
	rendered := renderLines(slice, effStart, lineNumbers)
	return FileLineSliceResult{
		Content:           rendered,
		TotalLines:        total,
		ReturnedStartLine: effStart,
		ReturnedEndLine:   effEnd,
		Truncated:         effStart > 1 || effEnd < total,
	}
}

func splitLogicalLines(s string) []string {
	if s == "" {
		return nil
	}
	trimmed := strings.TrimSuffix(s, "\n")
	if trimmed == "" {
		return []string{""}
	}
	lines := strings.Split(trimmed, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

func renderLines(lines []string, startLine int, lineNumbers bool) string {
	var b strings.Builder
	for i, line := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		if lineNumbers {
			b.WriteString(strconv.Itoa(startLine + i))
			b.WriteString(": ")
		}
		b.WriteString(line)
	}
	return b.String()
}

func CapUTF8LinesResult(res FileLineSliceResult, maxBytes int) FileLineSliceResult {
	if maxBytes <= 0 || len(res.Content) <= maxBytes {
		return res
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(res.Content[cut]) {
		cut--
	}
	capped := res.Content[:cut]
	res.Content = capped
	res.Truncated = true
	if capped == "" {
		res.ReturnedStartLine = 0
		res.ReturnedEndLine = 0
		return res
	}
	nLines := countLogicalLines(capped)
	if res.ReturnedStartLine <= 0 {
		res.ReturnedStartLine = 1
	}
	newEnd := res.ReturnedStartLine + nLines - 1
	if res.ReturnedEndLine <= 0 || newEnd < res.ReturnedEndLine {
		res.ReturnedEndLine = newEnd
	}
	return res
}

func countLogicalLines(s string) int {
	if s == "" {
		return 0
	}
	trimmed := strings.TrimSuffix(s, "\n")
	if trimmed == "" {
		return 1
	}
	return 1 + strings.Count(trimmed, "\n")
}
