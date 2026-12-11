package codebudget

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
)

type markerMatch struct {
	name     string
	startOff int
	endOff   int
}

func checkFileCommentMarkers(file *ast.File) []vetutil.Diag {
	if file == nil {
		return nil
	}
	var diags []vetutil.Diag
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			for _, m := range scanCommentMarkers(c.Text) {
				diags = append(diags, vetutil.Diag{
					Pos: c.Pos() + token.Pos(m.startOff),
					End: c.Pos() + token.Pos(m.endOff),
					Msg: formatMarkerDiag(m.name),
				})
			}
		}
	}
	return diags
}

func scanCommentMarkers(raw string) []markerMatch {
	if strings.HasPrefix(raw, "//") {
		if isMachineDirectiveLine(raw) {
			return nil
		}
		return scanCommentLine(raw, 2, len(raw))
	}
	if !strings.HasPrefix(raw, "/*") || len(raw) < 4 {
		return nil
	}
	return scanBlockComment(raw)
}

func isMachineDirectiveLine(raw string) bool {
	return strings.HasPrefix(raw, "//go:") ||
		strings.HasPrefix(raw, "//xops:") ||
		strings.HasPrefix(raw, "// +build") ||
		strings.HasPrefix(raw, "//+build")
}

func scanBlockComment(raw string) []markerMatch {
	limit := len(raw)
	if strings.HasSuffix(raw, "*/") {
		limit -= 2
	}
	var out []markerMatch
	for lineStart := 2; lineStart < limit; {
		lineEnd := limit
		if nl := strings.IndexByte(raw[lineStart:limit], '\n'); nl >= 0 {
			lineEnd = lineStart + nl
		}
		out = append(out, scanCommentLine(raw, lineStart, lineEnd)...)
		lineStart = lineEnd + 1
	}
	return out
}

func scanCommentLine(raw string, start, end int) []markerMatch {
	bodyStart, bodyEnd := trimCommentLineBounds(raw, start, end)
	if bodyStart >= bodyEnd {
		return nil
	}
	body := raw[bodyStart:bodyEnd]
	var out []markerMatch
	for i := 0; i < len(body); {
		if next, skipped := skipQuotedOrURL(body, i); skipped {
			i = next
			continue
		}
		if name, kwLen, ok := matchMarkerAt(body, i); ok {
			out = append(out, markerMatch{
				name:     name,
				startOff: bodyStart + i,
				endOff:   bodyStart + i + kwLen,
			})
			i += kwLen
			continue
		}
		i++
	}
	return out
}

func trimCommentLineBounds(raw string, start, end int) (int, int) {
	s, e := start, end
	for s < e && (raw[s] == ' ' || raw[s] == '\t' || raw[s] == '\r') {
		s++
	}
	for s < e && (raw[s] == '*' || raw[s] == '/') {
		s++
	}
	for s < e && (raw[s] == ' ' || raw[s] == '\t') {
		s++
	}
	for e > s && (raw[e-1] == ' ' || raw[e-1] == '\t' || raw[e-1] == '\r') {
		e--
	}
	return s, e
}

func skipQuotedOrURL(body string, i int) (int, bool) {
	if body[i] == '"' || body[i] == '`' {
		return skipQuotedSpan(body, i), true
	}
	if hasURLSchemeAt(body, i) {
		j := i
		for j < len(body) && body[j] < utf8.RuneSelf && body[j] != ' ' && body[j] != '\t' && body[j] != ')' && body[j] != ']' {
			j++
		}
		return j, true
	}
	return i, false
}

func skipQuotedSpan(body string, start int) int {
	quote := body[start]
	for j := start + 1; j < len(body); j++ {
		if quote == '"' && body[j] == '\\' && j+1 < len(body) {
			j++
			continue
		}
		if body[j] == quote {
			return j + 1
		}
	}
	return start + 1
}

func hasURLSchemeAt(body string, i int) bool {
	if i > 0 && !isLeftMarkerBoundary(body, i) {
		return false
	}
	rest := body[i:]
	for _, scheme := range []string{"https://", "http://", "ftp://", "file://"} {
		if len(rest) >= len(scheme) && strings.EqualFold(rest[:len(scheme)], scheme) {
			return true
		}
	}
	return false
}

func formatMarkerDiag(name string) string {
	if name == "TODO" {
		return "codebudget: 禁止残留 TODO 注释标记，请完成处理或使用带追踪号的 TODO(#123)"
	}
	return fmt.Sprintf("codebudget: 禁止残留 %s 注释标记，请完成处理或转为明确约束", name)
}

func matchMarkerAt(body string, i int) (string, int, bool) {
	if i > 0 && !isLeftMarkerBoundary(body, i) {
		return "", 0, false
	}
	rest := body[i:]
	for _, kw := range []string{"TODO", "FIXME", "HACK", "XXX"} {
		if len(rest) < len(kw) || !strings.EqualFold(rest[:len(kw)], kw) {
			continue
		}
		upper := rest[:len(kw)] == kw
		after := rest[len(kw):]
		if kw == "TODO" && upper && hasTrackedIssueRef(after) {
			return "", 0, false
		}
		if isMarkerSuffix(after, i == 0, upper) {
			return kw, len(kw), true
		}
	}
	return "", 0, false
}

func hasTrackedIssueRef(after string) bool {
	if !strings.HasPrefix(after, "(#") {
		return false
	}
	i := 2
	for i < len(after) && after[i] >= '0' && after[i] <= '9' {
		i++
	}
	return i > 2 && i < len(after) && after[i] == ')'
}

func isLeftMarkerBoundary(body string, i int) bool {
	r, _ := utf8.DecodeLastRuneInString(body[:i])
	return r == ' ' || r == '\t' || r == '(' || r == '[' || r == '（' || r == '【'
}

func isMarkerSuffix(after string, atLineStart, upper bool) bool {
	if after == "" {
		return atLineStart && upper
	}
	r, _ := utf8.DecodeRuneInString(after)
	if r == ':' || r == '：' {
		return true
	}
	if upper && (r == '(' || r == '（') {
		return true
	}
	return atLineStart && upper && (r == ' ' || r == '\t' || r == '-')
}
